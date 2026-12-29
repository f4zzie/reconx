"""Nmap XML ingestion adapter.

This adapter parses Nmap XML output from authorized scans and emits normalized
Host, Port, and Service assets with provenance evidence.
"""

from __future__ import annotations

import logging
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from reconx.adapters.base import AdapterContext, AdapterInput, BaseAdapter
from reconx.core.assets import Host, Port, Service
from reconx.core.evidence import Evidence, EvidenceBag
from reconx.core.relations import Relation
from reconx.core.scope import NAME_BY_DNS, NAME_BY_OPERATOR, NAME_BY_PTR
from reconx.core.service_identity import PROBED, read_port
from reconx.utils.normalization import normalize_ip

logger = logging.getLogger(__name__)

# Ways a name can be known that show where it points: evidence source,
# confidence and explanation. Any other name stays an alias of the address.
_FORWARD_BASES = {
    "nmap": ("nmap", 0.90, "nmap was given this name and resolved it to the address"),
    NAME_BY_DNS: ("scope", 0.90, "ReconX resolved the name to this address before scanning"),
    NAME_BY_OPERATOR: ("scope", 0.80, "The operator stated this address for the name"),
}


class NmapAdapter(BaseAdapter):
    """Adapter for nmap XML outputs."""

    name = "nmap"
    accepted_file_patterns = (".xml", ".nmap.xml")

    async def run(self, item: AdapterInput, context: AdapterContext) -> int:
        if item.kind != "path":
            return 0

        path = Path(str(item.value))
        tree = ET.parse(path)
        root = tree.getroot()
        emitted = 0

        for host_node in root.findall("host"):
            status_node = host_node.find("status")
            if status_node is not None and status_node.attrib.get("state", "").lower() == "down":
                continue

            host_asset, names = self._parse_host(host_node, path, context.metadata.get("host_names"))
            if host_asset is None:
                continue
            await self.emit(context, host_asset)
            emitted += 1
            for name, basis in names.items():
                if host_asset.ip and basis in _FORWARD_BASES:
                    source, confidence, note = _FORWARD_BASES[basis]
                    await self.emit_resolution(context, name, host_asset.ip, Evidence(
                        source=source, raw={"path": str(path), "name": name, "address": host_asset.ip, "basis": basis},
                        confidence=confidence, note=note))

            relation_candidates: list[Relation] = []

            for port_node in host_node.findall("./ports/port"):
                state_node = port_node.find("state")
                state = state_node.attrib.get("state", "unknown") if state_node is not None else "unknown"
                if state not in {"open", "open|filtered", "filtered", "closed"}:
                    continue

                protocol = port_node.attrib.get("protocol", "tcp")
                port_id = int(port_node.attrib.get("portid", "0"))
                port_evidence = Evidence(
                    source="nmap",
                    raw={
                        "path": str(path),
                        "port": port_id,
                        "protocol": protocol,
                        "state": state,
                    },
                    confidence=0.90,
                    note="Parsed from nmap XML port entry",
                )
                port_asset = Port(
                    host_id=host_asset.id,
                    number=port_id,
                    protocol=protocol,
                    state=state,
                    confidence=0.80,
                    evidence=EvidenceBag([port_evidence]),
                    metadata={"source_file": str(path)},
                )
                await self.emit(context, port_asset)
                emitted += 1

                service_node = port_node.find("service")
                reading = read_port(port_node)
                # "open|filtered" is nmap's word for silence, usual for UDP.
                # Only an answer shows that something listens there.
                if state != "open" and not (state == "open|filtered" and reading.identified):
                    continue

                relation_candidates.append(
                    Relation(
                        source_id=host_asset.id,
                        relation_type="exposes",
                        target_id=port_asset.id,
                        confidence=0.85,
                        evidence=port_asset.evidence,
                    )
                )

                if service_node is None:
                    continue

                service_name = service_node.attrib.get("name", "unknown")
                service_product = service_node.attrib.get("product")
                service_version = service_node.attrib.get("version")
                service_banner_parts = [
                    service_node.attrib.get("extrainfo"),
                    service_node.attrib.get("ostype"),
                    service_node.attrib.get("method"),
                ]
                service_banner = " | ".join(part for part in service_banner_parts if part)
                cpe_values = [cpe_node.text for cpe_node in service_node.findall("cpe") if cpe_node.text]

                confidence = 0.83 if reading.basis == PROBED else 0.30
                service_evidence = Evidence(
                    source="nmap",
                    raw={
                        "path": str(path),
                        "port": port_id,
                        "service": service_name,
                        "product": service_product,
                        "version": service_version,
                        "extrainfo": service_node.attrib.get("extrainfo"),
                        "ostype": service_node.attrib.get("ostype"),
                        "method": service_node.attrib.get("method"),
                        "conf": service_node.attrib.get("conf"),
                        "tunnel": service_node.attrib.get("tunnel"),
                        "cpe": [value.strip() for value in cpe_values],
                    },
                    confidence=confidence,
                    note="Parsed from nmap XML service entry" if reading.basis == PROBED
                    else "Usual service of this port number; nmap got no answer that shows it",
                )
                service_asset = Service(
                    host_id=host_asset.id,
                    port_id=port_asset.id,
                    name=reading.name or "unknown",
                    basis=reading.basis,
                    tls=reading.tls,
                    protocol=protocol,
                    product=service_product,
                    version=service_version,
                    banner=service_banner or None,
                    cpe=[value.strip() for value in cpe_values],
                    confidence=0.72 if reading.basis == PROBED else 0.27,
                    evidence=EvidenceBag([service_evidence]),
                    metadata={"source_file": str(path)},
                )
                await self.emit(context, service_asset)
                emitted += 1

                relation_candidates.append(
                    Relation(
                        source_id=port_asset.id,
                        relation_type="runs",
                        target_id=service_asset.id,
                        confidence=min(0.82, confidence),
                        evidence=service_asset.evidence,
                    )
                )

            for relation in relation_candidates:
                await self.emit_relation(context, relation)

        logger.debug("NmapAdapter emitted %s assets from %s", emitted, path)
        return emitted

    def _parse_host(
        self, host_node: ET.Element, path: Path, known_names: dict[str, Any] | None = None
    ) -> tuple[Host | None, dict[str, str]]:
        """Parse one nmap <host> node into a Host asset and its names with their basis.

        ``known_names`` maps addresses to names ReconX already holds. Live scans
        run nmap without DNS, so the XML itself carries no host names.
        """

        addresses = host_node.findall("address")
        ip_value: str | None = None
        mac_value: str | None = None
        for address in addresses:
            addr_type = address.attrib.get("addrtype", "").lower()
            addr = address.attrib.get("addr")
            if not addr:
                continue
            if addr_type in {"ipv4", "ipv6"} and ip_value is None:
                ip_value = addr
            elif addr_type == "mac":
                mac_value = addr

        names: dict[str, str] = {}
        for node in host_node.findall("./hostnames/hostname"):
            if name := node.attrib.get("name"):
                # nmap looked a "user" name up itself; "PTR" is reverse DNS.
                basis = {"user": "nmap", "PTR": NAME_BY_PTR}.get(node.attrib.get("type", ""), "unknown")
                if names.get(name) != "nmap":
                    names[name] = basis
        known = (known_names or {}).get(normalize_ip(ip_value) if ip_value else "", {})
        for name in known:
            basis = known[name] if isinstance(known, dict) else "unknown"
            if name not in names or (basis in _FORWARD_BASES and names[name] not in _FORWARD_BASES):
                names[name] = basis
        hostnames = list(names)
        primary_hostname = hostnames[0] if hostnames else None
        identity = ip_value or primary_hostname
        if not identity:
            return None, {}

        host_evidence = Evidence(
            source="nmap",
            raw={
                "path": str(path),
                "identity": identity,
                "ip": ip_value,
                "hostname": primary_hostname,
                "names": names,
                "mac": mac_value,
            },
            confidence=0.92,
            note="Parsed host identity from nmap XML",
        )
        return Host(
            value=identity,
            ip=ip_value,
            hostname=primary_hostname,
            aliases=hostnames,
            confidence=0.76,
            evidence=EvidenceBag([host_evidence]),
            metadata={"mac": mac_value, "source_file": str(path)},
        ), names
