"""HTTP probe output ingestion adapter.

Supports JSON and JSONL records similar to httpx output and emits Endpoint
assets plus related host/service records when needed.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from reconx.adapters.base import AdapterContext, AdapterInput, BaseAdapter
from reconx.adapters.utils import is_ffuf_record, iter_json_lines, load_json_file, pick_first, safe_int
from reconx.core.assets import Endpoint, Host
from reconx.core.evidence import Evidence, EvidenceBag
from reconx.core.relations import Relation
from reconx.utils.normalization import (
    canonical_host,
    extract_host_from_url,
    extract_port_from_url,
    extract_scheme_from_url,
    format_url,
    is_ip,
    normalize_url,
    split_host_port,
)

logger = logging.getLogger(__name__)


class HttpAdapter(BaseAdapter):
    """Adapter ingesting authorized HTTP probe scanner output files."""

    name = "http"
    accepted_file_patterns = (".http.json", ".http.jsonl", ".json", ".jsonl")
    accepted_asset_types = {"service", "endpoint"}

    async def run(self, item: AdapterInput, context: AdapterContext) -> int:
        if item.kind == "path":
            return await self._run_from_path(Path(str(item.value)), context)
        if item.kind == "asset":
            return await self._run_from_asset(item.value, context)
        return 0

    async def _run_from_path(self, path: Path, context: AdapterContext) -> int:
        emitted = 0
        records = list(self._iter_records(path))
        for record in records:
            emitted += await self._emit_from_record(record, context, source_path=path)
        return emitted

    async def _run_from_asset(self, asset: Any, context: AdapterContext) -> int:
        # Defensive ingestion flow does not actively probe. This path supports
        # downstream workflows where another component passes already normalized
        # endpoint-like dictionaries as metadata attached to Service assets.
        metadata_records = asset.metadata.get("http_observations", []) if hasattr(asset, "metadata") else []
        emitted = 0
        for record in metadata_records:
            if not isinstance(record, dict):
                continue
            emitted += await self._emit_from_record(record, context, source_path=None)
        return emitted

    def _iter_records(self, path: Path) -> list[dict[str, Any]]:
        suffix = path.suffix.lower()
        if suffix == ".jsonl" or path.name.lower().endswith(".http.jsonl"):
            return list(iter_json_lines(path))

        data = load_json_file(path)
        if isinstance(data, list):
            return [row for row in data if isinstance(row, dict)]
        if isinstance(data, dict):
            return [data]
        return []

    @staticmethod
    def _addresses(record: dict[str, Any]) -> dict[str, str]:
        """Addresses httpx reports for the host of the URL, with the field naming each.

        ``host_ip`` (older versions: ``host``) is the address it connected to;
        ``a`` and ``aaaa`` are the DNS records. The connected address is first.
        """

        found: dict[str, str] = {}
        for field in ("host_ip", "host", "a", "aaaa"):
            values = record.get(field)
            for value in values if isinstance(values, list) else [values]:
                if isinstance(value, str) and is_ip(value.strip("[]")):
                    found.setdefault(canonical_host(value).value, field)
        return found

    async def _emit_from_record(
        self,
        record: dict[str, Any],
        context: AdapterContext,
        *,
        source_path: Path | None,
    ) -> int:
        if is_ffuf_record(record) or record.get("failed") is True:
            return 0
        source_file = str(source_path) if source_path else None
        # wafw00f files arrive here too: any answer shows a web server.
        source = "wafw00f" if {"firewall", "detected"} <= record.keys() else "http"

        try:
            requested, address = self._requested_url(record, context.metadata.get("request_origins", {}), source_file)
        except ValueError as exc:
            logger.warning("Skipped a record of %s: %s", source_file or "an asset", exc)
            return 0
        if requested is None:
            return 0
        host_name = extract_host_from_url(requested) or ""
        scheme, port = extract_scheme_from_url(requested), extract_port_from_url(requested) or 0

        host_asset = Host(
            value=host_name,
            confidence=0.62,
            evidence=EvidenceBag([Evidence(
                source=source,
                raw={"url": requested, "source_file": source_file},
                confidence=0.75,
                note="Host inferred from HTTP probe URL",
            )]),
            metadata={"source_file": source_file},
        )
        await self.emit(context, host_asset)

        for resolved, field in self._addresses(record).items():
            await self.emit_resolution(context, host_name, resolved, Evidence(
                source=source, raw={"name": host_name, "address": resolved, "field": field, "source_file": source_file},
                confidence=0.85, note="httpx resolved the name to this address"))

        # The service belongs to the address that answered. Without one it stays
        # with the name until something shows where the name points.
        server = host_asset
        if address and address != host_asset.value:
            server = Host(value=address, confidence=0.62, evidence=EvidenceBag([Evidence(
                source=source, raw={"address": address, "url": requested, "source_file": source_file},
                confidence=0.75, note="Address that answered the HTTP probe")]))
            await self.emit(context, server)

        product = pick_first(record, ["webserver", "server"])
        service_asset = await self.emit_web_service(
            context, server, port, tls=scheme == "https", product=product if isinstance(product, str) else None,
            source_file=source_file,
            evidence=Evidence(
                source=source,
                raw={"url": requested, "scheme": scheme, "port": port, "address": address, "webserver": product},
                confidence=0.70,
                note="Service inferred from HTTP probe metadata",
            ))

        technologies = record.get("tech") or record.get("technologies") or []
        if isinstance(technologies, str):
            technologies = [part.strip() for part in technologies.split(",") if part.strip()]

        endpoint_asset = Endpoint(
            host_id=host_asset.id,
            service_id=service_asset.id,
            url=requested,
            status_code=safe_int(pick_first(record, ["status_code", "status"])),
            title=pick_first(record, ["title"]),
            technologies=technologies if isinstance(technologies, list) else [],
            confidence=0.68,
            evidence=EvidenceBag([Evidence(
                source=source,
                raw=record,
                confidence=0.80,
                note="Endpoint parsed from HTTP probe output",
            )]),
            metadata={
                "source_file": source_file,
                "content_type": pick_first(record, ["content_type", "content-type"]),
                "content_length": safe_int(pick_first(record, ["content_length", "length"])),
            },
        )
        await self.emit(context, endpoint_asset)

        for source_id, kind, confidence in (
            (host_asset.id, "exposes", 0.72), (service_asset.id, "contains", 0.70),
        ):
            await self.emit_relation(context, Relation(
                source_id=source_id, relation_type=kind, target_id=endpoint_asset.id,
                confidence=confidence, evidence=endpoint_asset.evidence))
        return 3

    def _requested_url(
        self, record: dict[str, Any], origins: dict[str, str], source_file: str | None
    ) -> tuple[str | None, str | None]:
        """The URL that was asked for, and the address that answered if known."""

        url = pick_first(record, ["url", "input", "host"])
        if not isinstance(url, str) or not url.strip():
            return None, None
        if "://" not in url:
            # A bare host: the scheme and port are in fields of their own.
            scheme = str(record.get("scheme") or "http").lower()
            host, port = split_host_port(url.split("/", 1)[0])
            path = f"/{url.split('/', 1)[1]}" if "/" in url else "/"
            port = port or safe_int(pick_first(record, ["port", "url_port", "host_port"]))
            url = format_url(scheme, host, port, path)
        url = normalize_url(url)
        host = extract_host_from_url(url) or ""
        if is_ip(host):
            # Tools that connect by address and name the virtual host in a
            # header only report the address. ReconX knows what it asked them.
            origin = origins.get(source_file or "")
            if origin:
                parts = urlsplit(url)
                url = normalize_url(f"{origin}{parts.path}{'?' + parts.query if parts.query else ''}")
            return url, host
        addresses = self._addresses(record)
        connected = [a for a, field in addresses.items() if field in ("host_ip", "host")]
        if connected:
            return url, connected[0]
        return url, next(iter(addresses)) if len(addresses) == 1 else None
