"""Keeping the identity of assets consistent across tools, runs and versions.

Nothing here compares names, banners or products. Two records become one only
when they name the same address, protocol and port, directly or through a name
that is known to resolve to exactly one address.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any

from reconx.adapters.utils import is_ffuf_record
from reconx.core.assets import (
    EMPTY_VALUES,
    BaseAsset,
    Endpoint,
    Finding,
    Host,
    Port,
    Service,
    asset_from_dict,
    is_ffuf_key,
)
from reconx.core.evidence import EvidenceBag
from reconx.core.relations import Relation
from reconx.utils.hashing import stable_json
from reconx.utils.normalization import extract_port_from_url

_ORDER = {kind: rank for rank, kind in enumerate(("host", "port", "service", "endpoint", "finding"))}
NOT_LISTENING = frozenset({"closed", "filtered"})


# ── Between runs ────────────────────────────────────────────────────


def carry_over(fresh: BaseAsset | Relation, earlier: BaseAsset | Relation) -> None:
    """Add to a record of this run what other tools said in earlier runs.

    A tool that ran again replaces its own earlier evidence: its old answer is
    out of date, and repeating a scan corroborates nothing.
    """

    fresh.first_seen = min(fresh.first_seen, earlier.first_seen)
    again = set(fresh.evidence.by_source())
    data = earlier.to_dict()
    data["evidence"] = [item for item in data["evidence"] if item["source"] not in again]
    if not data["evidence"]:
        return
    data["confidence"] = 0.0  # what remains is computed from the evidence kept
    if isinstance(fresh, Relation):
        fresh.merge_from(Relation.from_dict(data))
        return

    assert isinstance(earlier, BaseAsset)
    data["metadata"] = {
        key: value for key, value in data["metadata"].items()
        if fresh.metadata.get(key) in EMPTY_VALUES and not ("ffuf" in again and is_ffuf_key(key))
    }
    if isinstance(fresh, Service):
        data["observations"] = [
            o for o in data["observations"] if not again & set(str(o["source"]).split(", "))
        ] or fresh.observations
    if isinstance(fresh, Endpoint):
        raws = [item["raw"] for item in data["evidence"] if isinstance(item["raw"], dict)]
        data["technologies"] = [t for raw in raws for t in raw.get("tech") or [] if isinstance(t, str)]
        data["title"] = None if fresh.title else data["title"]
        data["service_id"] = None if fresh.service_id else data["service_id"]
    fresh.merge_from(asset_from_dict(data))


# ── Changing identities ─────────────────────────────────────────────


def rekey(
    assets: Iterable[BaseAsset], relations: Iterable[Relation], moves: dict[str, str],
) -> tuple[list[BaseAsset], list[Relation], dict[str, str]]:
    """Rebuild records under their current identity.

    Ports and services of the hosts in ``moves`` are put on the host given
    there. Everything that refers to a rebuilt asset follows it. Returns the
    records, which may contain duplicates to merge, and the old and new IDs.
    """

    ids: dict[str, str] = {}
    rebuilt: list[BaseAsset] = []
    ports: dict[str, Port] = {}
    for asset in sorted(assets, key=lambda a: _ORDER[a.asset_type]):
        data = asset.to_dict()
        old = data.pop("id")
        del data["canonical_key"]
        for field in ("host_id", "port_id", "service_id", "target_asset_id"):
            if data.get(field):
                data[field] = ids.get(data[field], data[field])
        if isinstance(asset, (Port, Service)):
            data["host_id"] = moves.get(data["host_id"], data["host_id"])
        new = asset_from_dict(data)
        ids[old] = new.id
        rebuilt.append(new)
        if isinstance(new, Port):
            ports[new.id] = new

    edges: list[Relation] = []
    for relation in relations:
        data = relation.to_dict()
        del data["id"]
        data["source_id"] = ids.get(relation.source_id, relation.source_id)
        data["target_id"] = ids.get(relation.target_id, relation.target_id)
        if relation.relation_type == "exposes" and data["target_id"] in ports:
            data["source_id"] = ports[data["target_id"]].host_id
        edges.append(Relation.from_dict(data))
    return rebuilt, edges, ids


def single_addresses(relations: Iterable[Relation]) -> dict[str, str]:
    """Names that resolve to exactly one address, as host IDs.

    With several addresses nothing shows which one answered.
    """

    found: dict[str, set[str]] = {}
    for relation in relations:
        if relation.relation_type == "resolves_to":
            found.setdefault(relation.source_id, set()).add(relation.target_id)
    return {name: next(iter(addresses)) for name, addresses in found.items() if len(addresses) == 1}


def contradiction(relation: Relation, asset: Callable[[str], BaseAsset | None]) -> str | None:
    """Why a relation cannot be true for the assets it joins, or None."""

    source, target = asset(relation.source_id), asset(relation.target_id)
    if source is None or target is None:
        return "one of its assets does not exist"
    kind = relation.relation_type
    if kind == "resolves_to" and not (
        isinstance(source, Host) and isinstance(target, Host) and (source.kind, target.kind) == ("domain", "ip")
    ):
        return "only a name resolves to an address"
    if kind == "exposes" and getattr(target, "host_id", None) != source.id:
        return "the port or endpoint belongs to another host"
    if kind == "runs" and getattr(target, "port_id", None) != source.id:
        return "the service belongs to another port"
    port = target if kind == "exposes" else source if kind == "runs" else None
    if isinstance(port, Port) and port.state in NOT_LISTENING:
        return f"the port is {port.state}"
    return None


# ── Databases of older versions ─────────────────────────────────────


def upgrade(
    assets: list[BaseAsset], relations: list[Relation]
) -> tuple[list[BaseAsset], list[Relation]]:
    """Bring records written before identities were based on ports up to date.

    Services were keyed by name, HTTP services had no port, and endpoints were
    keyed by service. HTTP services are put on the port their evidence names. A
    finding about one that covered several ports cannot be attributed and is
    left out; the next scan computes it again.
    """

    assets, relations = _name_sources(assets, relations)
    kept: list[BaseAsset] = []
    by_port: dict[tuple[str, int], str] = {}
    split: dict[str, dict[int, str]] = {}
    edges = list(relations)
    for asset in assets:
        numbers = _ports_in_evidence(asset) if isinstance(asset, Service) and not asset.port_id else {}
        if not numbers:
            kept.append(asset)
            continue
        assert isinstance(asset, Service)
        split[asset.id] = {}
        for number, evidence in numbers.items():
            data = asset.to_dict()
            data["evidence"] = evidence
            port = Port(host_id=asset.host_id, number=number, confidence=0.70,
                        evidence=asset_from_dict(data).evidence, first_seen=asset.first_seen, last_seen=asset.last_seen)
            del data["id"], data["canonical_key"], data["observations"]
            data["port_id"] = port.id
            data["tls"] = asset.name == "https"
            if len(numbers) > 1:
                data["product"] = data["version"] = None  # known for one of them only
            service = asset_from_dict(data)
            kept += [port, service]
            by_port[asset.id, number] = split[asset.id][number] = service.id
            edges += [
                Relation(asset.host_id, "exposes", port.id, 0.70, evidence=port.evidence),
                Relation(port.id, "runs", service.id, 0.70, evidence=port.evidence),
            ]

    endpoint_ports = {a.id: a.port for a in kept if isinstance(a, Endpoint)}

    def successor(service_id: str, number: int | None) -> str | None:
        ports = split[service_id]
        return ports.get(number or 0) or (next(iter(ports.values())) if len(ports) == 1 else None)

    current: list[BaseAsset] = []
    for asset in kept:
        if isinstance(asset, Endpoint) and asset.service_id and asset.service_id in split:
            asset.service_id = successor(asset.service_id, asset.port)
        elif isinstance(asset, Finding) and asset.target_asset_id in split:
            target = successor(asset.target_asset_id, None)
            if target is None:
                continue
            asset.target_asset_id = target
        current.append(asset)
    usable: list[Relation] = []
    for edge in edges:
        ends = [edge.source_id, edge.target_id]
        if any(end in split for end in ends):
            url_port = endpoint_ports.get(edge.target_id)
            moved = [successor(end, url_port) if end in split else end for end in ends]
            if None in moved:
                continue
            edge = Relation.from_dict({**edge.to_dict(), "id": None, "source_id": moved[0], "target_id": moved[1]})
        usable.append(edge)

    rebuilt, usable, _ = rekey(current, usable, {})
    merged: dict[str, BaseAsset] = {}
    for asset in rebuilt:
        if asset.id in merged:
            merged[asset.id].merge_from(asset)
        else:
            merged[asset.id] = asset
    joined: dict[str, Relation] = {}
    for edge in usable:
        if contradiction(edge, merged.get):
            continue
        if edge.id in joined:
            joined[edge.id].merge_from(edge)
        else:
            joined[edge.id] = edge
    records: list[BaseAsset | Relation] = [*merged.values(), *joined.values()]
    for record in records:
        _drop_misread(record)
    return list(merged.values()), list(joined.values())


def _name_sources(
    assets: list[BaseAsset], relations: list[Relation]
) -> tuple[list[BaseAsset], list[Relation]]:
    """Attribute wafw00f's output to wafw00f, and compute confidence from evidence.

    Its files were stored as those of an HTTP probe. Confidence used to grow
    with every repetition.
    """

    def from_wafw00f(raw: Any) -> bool:
        if not isinstance(raw, dict):
            return False
        name = str(raw.get("source_file") or "").rsplit("/", 1)[-1]
        return {"firewall", "detected"} <= raw.keys() or name.startswith("wafw00f_")

    probed: dict[bool, set[str]] = {True: set(), False: set()}
    for asset in assets:
        if isinstance(asset, Endpoint):
            for item in asset.evidence.items:
                if item.source == "http":
                    probed[from_wafw00f(item.raw)].add(asset.url)
    only_wafw00f = probed[True] - probed[False]

    def renamed(record: BaseAsset | Relation) -> dict[str, Any]:
        data = record.to_dict()
        for item in data["evidence"]:
            raw = item["raw"]
            url = raw.get("url") if isinstance(raw, dict) else None
            if item["source"] == "http" and (from_wafw00f(raw) or url in only_wafw00f):
                item["source"] = "wafw00f"
        if data["evidence"]:
            data["confidence"] = 0.0
            data.pop("observations", None)
        return data

    return (
        [a if isinstance(a, Finding) else asset_from_dict(renamed(a)) for a in assets],
        [Relation.from_dict(renamed(r)) for r in relations],
    )


def _drop_misread(record: BaseAsset | Relation) -> None:
    """Remove the second reading of a record that both file adapters had read."""

    items = record.evidence.items
    others = {stable_json(item.raw) for item in items if item.source != "ffuf"}
    kept = [
        item for item in items
        if item.source != "ffuf" or stable_json(item.raw) not in others
        or (isinstance(item.raw, dict) and is_ffuf_record(item.raw))
    ]
    if len(kept) == len(items):
        return
    record.evidence = EvidenceBag(kept)
    record.confidence = record.evidence.combined_confidence()
    if "ffuf" not in record.evidence.by_source():
        record.metadata = {key: value for key, value in record.metadata.items() if not is_ffuf_key(key)}


def _ports_in_evidence(service: Service) -> dict[int, list[dict[str, Any]]]:
    """Evidence of a service without a port, by the port in its URLs."""

    found: dict[int, list[dict[str, Any]]] = {}
    for item in service.evidence.items:
        url = item.raw.get("url") if isinstance(item.raw, dict) else None
        try:
            number = extract_port_from_url(url) if isinstance(url, str) else None
        except ValueError:
            number = None
        if number:
            found.setdefault(number, []).append(item.to_dict())
    return dict(sorted(found.items()))
