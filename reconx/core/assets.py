"""Typed asset schema for ReconX.

This module defines the canonical graph entities handled by the orchestration
engine. The core design goal is deterministic identity and reproducible merges:
the same real-world fact should map to the same ID regardless of scanner source.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, ClassVar, Iterable, Type, Union
from urllib.parse import urlsplit

from reconx.core.evidence import Evidence, EvidenceBag, utc_now_iso
from reconx.core.service_identity import PROBED, UNIDENTIFIED
from reconx.utils.hashing import deterministic_id, stable_json
from reconx.utils.normalization import (
    CanonicalHost,
    canonical_host,
    choose_higher_severity,
    clamp_confidence,
    extract_port_from_url,
    extract_scheme_from_url,
    normalize_cve_id,
    normalize_hostname,
    normalize_path,
    normalize_protocol,
    normalize_severity,
    normalize_service_name,
    normalize_tech_list,
    normalize_url,
)


FINDING_TIER_ORDER: dict[str, int] = {
    "raw": 0,
    "probable": 1,
    "validated": 2,
}


# What a finding claims, from the weakest to the strongest statement.
OBSERVATION = "observation"
UNVERIFIED_INTELLIGENCE = "unverified_intelligence"
POTENTIAL_EXPOSURE = "potential_exposure"
CONFIRMED = "confirmed"

FINDING_STATUS_LABELS: dict[str, str] = {
    OBSERVATION: "Observation",
    UNVERIFIED_INTELLIGENCE: "Unverified intelligence",
    POTENTIAL_EXPOSURE: "Potential exposure",
    CONFIRMED: "Confirmed",
}
FINDING_STATUS_ORDER: dict[str, int] = {status: rank for rank, status in enumerate(FINDING_STATUS_LABELS)}


def normalize_tier(value: str | None) -> str:
    """Normalize finding output tier into a known finite set."""

    if not value:
        return "raw"
    cleaned = value.strip().lower()
    if cleaned in FINDING_TIER_ORDER:
        return cleaned
    return "raw"


def stronger_tier(first: str | None, second: str | None) -> str:
    """Return the stronger of two finding tiers."""

    first_norm = normalize_tier(first)
    second_norm = normalize_tier(second)
    if FINDING_TIER_ORDER[first_norm] >= FINDING_TIER_ORDER[second_norm]:
        return first_norm
    return second_norm


EMPTY_VALUES: tuple[Any, ...] = (None, "", [], {})
# What an ffuf classification of an endpoint rests on, besides the "ffuf_" keys.
_FFUF_KEYS = frozenset({"length", "words", "lines", "redirect_location", "final_url", "input_fuzz"})


def is_ffuf_key(key: str) -> bool:
    """Whether endpoint metadata under this key belongs to the ffuf classification."""

    return key.startswith("ffuf_") or key in _FFUF_KEYS


def _merge_metadata(current: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    """Merge metadata, filling empty values.

    Of two different values the smaller one is kept. Which one hardly matters,
    since the evidence has both, but it must not depend on which tool's file
    happened to be read first.
    """

    merged = dict(current)
    for key, value in incoming.items():
        if key not in merged or merged[key] in EMPTY_VALUES:
            merged[key] = value
        elif isinstance(merged[key], dict) and isinstance(value, dict):
            merged[key] = _merge_metadata(merged[key], value)
        elif value not in EMPTY_VALUES:
            merged[key] = min(merged[key], value, key=stable_json)
    return merged


def _status_of(evidence: Evidence) -> int | None:
    """The HTTP status in a scanner record."""

    if not isinstance(evidence.raw, dict):
        return None
    text = str(evidence.raw.get("status_code") or evidence.raw.get("status") or "")
    return int(text) if text.isdigit() and int(text) else None


@dataclass(kw_only=True)
class BaseAsset:
    """Base class for all assets in the graph."""

    first_seen: str = field(default_factory=utc_now_iso)
    last_seen: str = field(default_factory=utc_now_iso)
    confidence: float = 0.5
    evidence: EvidenceBag = field(default_factory=EvidenceBag)
    tags: set[str] = field(default_factory=set)
    metadata: dict[str, Any] = field(default_factory=dict)
    id: str = field(init=False)
    canonical_key: str = field(init=False)

    ASSET_TYPE: ClassVar[str] = "asset"

    def __post_init__(self) -> None:
        self.confidence = clamp_confidence(self.confidence)
        self.tags = {tag.strip().lower() for tag in self.tags if tag and tag.strip()}
        self.metadata = dict(self.metadata)
        # Adapters give one bag to several objects; each must grow on its own.
        self.evidence = EvidenceBag(list(self.evidence.items))
        self.canonical_key = self.compute_canonical_key()
        self.id = deterministic_id(self.ASSET_TYPE, self.canonical_key)
        self._recompute_confidence()

    @property
    def asset_type(self) -> str:
        """Stable string identifier for event routing and persistence."""

        return self.ASSET_TYPE

    @classmethod
    def event_topic(cls) -> str:
        """Event topic for this asset class in the event bus."""

        return f"asset.{cls.ASSET_TYPE}"

    def canonical_parts(self) -> tuple[str, ...]:
        """Subclass override point for deterministic identity fields."""

        raise NotImplementedError

    def compute_canonical_key(self) -> str:
        """Compute canonical key string from type-specific identity fields."""

        return stable_json(self.canonical_parts())

    def add_evidence(self, evidence: Evidence) -> bool:
        """Attach evidence and recompute confidence when inserted."""

        inserted = self.evidence.add(evidence)
        if inserted:
            self._recompute_confidence()
            self.last_seen = max(self.last_seen, evidence.timestamp)
            if self.first_seen > evidence.timestamp:
                self.first_seen = evidence.timestamp
        return inserted

    def merge_from(self, incoming: "BaseAsset") -> bool:
        """Merge another asset with the same concrete type and identity.

        Returns True when any field changed.
        """

        if type(self) is not type(incoming):
            raise TypeError(f"Cannot merge {type(incoming)} into {type(self)}")

        changed = False
        if incoming.first_seen < self.first_seen:
            self.first_seen = incoming.first_seen
            changed = True
        if incoming.last_seen > self.last_seen:
            self.last_seen = incoming.last_seen
            changed = True

        before_tags = set(self.tags)
        self.tags.update(incoming.tags)
        if self.tags != before_tags:
            changed = True

        merged_metadata = _merge_metadata(self.metadata, incoming.metadata)
        if merged_metadata != self.metadata:
            self.metadata = merged_metadata
            changed = True

        inserted = self.evidence.extend(incoming.evidence.items)
        if inserted:
            changed = True

        if incoming.confidence > self.confidence:
            self.confidence = incoming.confidence
            changed = True

        before_confidence = self.confidence
        self._recompute_confidence()
        if self.confidence != before_confidence:
            changed = True

        return changed

    def _recompute_confidence(self) -> None:
        """Raise the confidence to what the independent sources support together."""

        self.confidence = clamp_confidence(max(self.confidence, self.evidence.combined_confidence()))

    def to_dict(self) -> dict[str, Any]:
        """Serialize as JSON-safe dict for storage/export."""

        return {
            "asset_type": self.asset_type,
            "id": self.id,
            "canonical_key": self.canonical_key,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "confidence": self.confidence,
            "tags": sorted(self.tags),
            "metadata": self.metadata,
            "evidence": self.evidence.dump(),
            **self._type_payload(),
        }

    def _type_payload(self) -> dict[str, Any]:
        """Subclass payload for serialization."""

        raise NotImplementedError


@dataclass(kw_only=True)
class Host(BaseAsset):
    """An IP address or a host name.

    These stay separate assets: a name may move to another address, and an
    address may serve many names. ``resolves_to`` relations connect them.
    ``hostname`` and ``aliases`` of an address are names some tool gave for it,
    which can be mere reverse DNS and prove no connection.
    """

    value: str
    kind: str = "domain"
    ip: str | None = None
    hostname: str | None = None
    aliases: list[str] = field(default_factory=list)

    ASSET_TYPE: ClassVar[str] = "host"

    def __post_init__(self) -> None:
        parsed: CanonicalHost = canonical_host(self.value)
        self.value = parsed.value
        self.kind = parsed.kind
        if parsed.ip:
            self.ip = parsed.ip
        if parsed.hostname:
            self.hostname = parsed.hostname
        self.aliases = sorted({normalize_hostname(alias) for alias in self.aliases if alias})
        super().__post_init__()

    def canonical_parts(self) -> tuple[str, ...]:
        return (self.kind, self.value)

    def merge_from(self, incoming: BaseAsset) -> bool:
        changed = super().merge_from(incoming)
        assert isinstance(incoming, Host)

        if incoming.ip and not self.ip:
            self.ip = incoming.ip
            changed = True
        names = [name for name in (self.hostname, incoming.hostname) if name]
        if names and min(names) != self.hostname:
            self.hostname = min(names)  # the same choice in any order; all names are in aliases
            changed = True

        merged_aliases = set(self.aliases).union(incoming.aliases)
        if merged_aliases != set(self.aliases):
            self.aliases = sorted(merged_aliases)
            changed = True

        return changed

    def _type_payload(self) -> dict[str, Any]:
        return {
            "value": self.value,
            "kind": self.kind,
            "ip": self.ip,
            "hostname": self.hostname,
            "aliases": self.aliases,
        }


@dataclass(kw_only=True)
class Port(BaseAsset):
    """A transport-level open/observed port on a host."""

    host_id: str
    number: int
    protocol: str = "tcp"
    state: str = "open"

    ASSET_TYPE: ClassVar[str] = "port"

    def __post_init__(self) -> None:
        self.protocol = normalize_protocol(self.protocol)
        self.state = self.state.strip().lower() if self.state else "unknown"
        super().__post_init__()

    def canonical_parts(self) -> tuple[str, ...]:
        return (self.host_id, self.protocol, str(self.number))

    def merge_from(self, incoming: BaseAsset) -> bool:
        changed = super().merge_from(incoming)
        assert isinstance(incoming, Port)

        state_priority = {"open": 3, "filtered": 2, "closed": 1, "unknown": 0}
        if state_priority.get(incoming.state, 0) > state_priority.get(self.state, 0):
            self.state = incoming.state
            changed = True
        return changed

    def _type_payload(self) -> dict[str, Any]:
        return {
            "host_id": self.host_id,
            "number": self.number,
            "protocol": self.protocol,
            "state": self.state,
        }


@dataclass(kw_only=True)
class Service(BaseAsset):
    """The service on one port of a host.

    Its identity is the port; what runs there is what tools say about it, and
    they may disagree. ``observations`` keeps each statement with its source.
    The other fields are the best supported one, chosen the same way in
    whatever order the statements arrive.
    """

    host_id: str
    name: str
    protocol: str = "tcp"
    port_id: str | None = None
    product: str | None = None
    version: str | None = None
    banner: str | None = None
    cpe: list[str] = field(default_factory=list)
    basis: str = PROBED
    tls: bool | None = None
    observations: list[dict[str, Any]] = field(default_factory=list)

    ASSET_TYPE: ClassVar[str] = "service"

    def __post_init__(self) -> None:
        self.name = normalize_service_name(self.name)
        self.protocol = normalize_protocol(self.protocol)
        self.product = self.product.strip() if self.product else None
        self.version = self.version.strip() if self.version else None
        self.banner = self.banner.strip() if self.banner else None
        self.cpe = sorted({item.strip().lower() for item in self.cpe if item})
        super().__post_init__()
        if not self.observations:
            self.observations = [{
                "source": ", ".join(sorted(self.evidence.by_source())) or None,
                "name": self.name, "basis": self.basis, "tls": self.tls, "product": self.product,
                "version": self.version, "banner": self.banner, "cpe": self.cpe, "confidence": self.confidence,
            }]
        self._settle()

    def canonical_parts(self) -> tuple[str, ...]:
        if self.port_id:  # stands for host, protocol and number
            return (self.host_id, self.port_id)
        return (self.host_id, "no-port", self.protocol, self.name)

    def _settle(self) -> None:
        """Choose the fields from the observations."""

        seen = sorted(self.observations, key=lambda o: (-o["confidence"], stable_json(o)))
        self.observations = seen

        def certainty(observation: dict[str, Any]) -> int:
            if observation["name"] in UNIDENTIFIED:
                return 0
            return 2 if observation["basis"] == PROBED else 1

        best = max(seen, key=certainty)  # the first, most confident one of equals
        self.name, self.basis = best["name"], best["basis"]
        tls = {o["tls"] for o in seen}
        self.tls = True if True in tls else False if False in tls else None
        if self.tls and self.name in ("http", "http-alt", "https-alt"):
            self.name = "https"

        named = next((o for o in seen if o["product"]), None) or next((o for o in seen if o["version"]), seen[0])
        self.product, self.version = named["product"], named["version"]
        same = [o for o in seen if (o["product"] or "").lower() == (self.product or "").lower()]
        self.version = self.version or next((o["version"] for o in same if o["version"]), None)
        self.banner = named["banner"] or next((o["banner"] for o in seen if o["banner"]), None)
        self.cpe = sorted({cpe for o in seen for cpe in o["cpe"]})

    def merge_from(self, incoming: BaseAsset) -> bool:
        changed = super().merge_from(incoming)
        assert isinstance(incoming, Service)

        # A tool that says the same thing about several URLs says it once.
        merged: dict[str, dict[str, Any]] = {}
        for observation in [*self.observations, *incoming.observations]:
            key = stable_json({k: v for k, v in observation.items() if k != "confidence"})
            if key not in merged or observation["confidence"] > merged[key]["confidence"]:
                merged[key] = observation
        before = self._type_payload()
        self.observations = list(merged.values())
        self._settle()
        return changed or self._type_payload() != before

    def _type_payload(self) -> dict[str, Any]:
        return {
            "host_id": self.host_id,
            "name": self.name,
            "protocol": self.protocol,
            "port_id": self.port_id,
            "product": self.product,
            "version": self.version,
            "banner": self.banner,
            "cpe": self.cpe,
            "basis": self.basis,
            "tls": self.tls,
            "observations": self.observations,
        }


@dataclass(kw_only=True)
class Endpoint(BaseAsset):
    """A URL on one (virtual) host.

    Scheme, host name, port, path and query are its identity. Which service
    answered is not: it is learned later or not at all, and one name can be
    served by several. ``contains`` relations hold every service.
    """

    host_id: str
    url: str
    service_id: str | None = None
    scheme: str | None = None
    port: int | None = None
    path: str | None = None
    status_code: int | None = None
    title: str | None = None
    technologies: list[str] = field(default_factory=list)

    ASSET_TYPE: ClassVar[str] = "endpoint"

    def __post_init__(self) -> None:
        normalized_url = normalize_url(self.url)
        split = urlsplit(normalized_url)

        self.url = normalized_url
        self.scheme = extract_scheme_from_url(normalized_url)
        self.port = extract_port_from_url(normalized_url) or self.port
        self.path = normalize_path(self.path if self.path is not None else split.path)
        self.title = self.title.strip() if self.title else None
        self.technologies = normalize_tech_list(self.technologies)
        super().__post_init__()

    def canonical_parts(self) -> tuple[str, ...]:
        return (self.host_id, self.url)

    def _classification(self) -> tuple[float, str]:
        """How well the ffuf classification in the metadata is supported."""

        own = {key: value for key, value in self.metadata.items() if is_ffuf_key(key)}
        return float(self.metadata.get("ffuf_confidence") or 0.0), stable_json(own)

    def merge_from(self, incoming: BaseAsset) -> bool:
        assert isinstance(incoming, Endpoint)
        before = self._type_payload()
        # The label, its reasons and the sizes it rests on belong together.
        best = max((self, incoming), key=lambda endpoint: endpoint._classification())
        whole = {k: v for k, v in best.metadata.items() if is_ffuf_key(k)}
        own_metadata = dict(self.metadata)
        status = self.status_code
        changed = super().merge_from(incoming)
        self.metadata.update(whole)
        changed = changed or self.metadata != own_metadata

        for name in ("service_id", "title"):
            values = [value for value in (getattr(self, name), getattr(incoming, name)) if value]
            if values:
                setattr(self, name, min(values))
        # The response of the most reliable observation; all stay in the evidence.
        seen = [(-item.confidence, code) for item in self.evidence.items if (code := _status_of(item)) is not None]
        self.status_code = min(seen)[1] if seen else status if status is not None else incoming.status_code
        changed = changed or self._type_payload() != before

        merged_tech = set(self.technologies).union(incoming.technologies)
        if merged_tech != set(self.technologies):
            self.technologies = sorted(merged_tech)
            changed = True

        return changed

    def _type_payload(self) -> dict[str, Any]:
        return {
            "host_id": self.host_id,
            "url": self.url,
            "service_id": self.service_id,
            "scheme": self.scheme,
            "port": self.port,
            "path": self.path,
            "status_code": self.status_code,
            "title": self.title,
            "technologies": self.technologies,
        }


@dataclass(kw_only=True)
class Finding(BaseAsset):
    """A normalized security or exposure finding."""

    target_asset_id: str
    title: str
    severity: str = "info"
    category: str = "general"
    description: str | None = None
    cve_ids: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    external_id: str | None = None
    tier: str = "raw"
    reasoning: str | None = None
    # Findings that do not say what they claim are unverified.
    status: str = UNVERIFIED_INTELLIGENCE

    ASSET_TYPE: ClassVar[str] = "finding"

    def __post_init__(self) -> None:
        self.title = self.title.strip()
        self.category = self.category.strip().lower() if self.category else "general"
        self.severity = normalize_severity(self.severity)
        self.description = self.description.strip() if self.description else None
        self.cve_ids = sorted({normalize_cve_id(item) for item in self.cve_ids if item})
        self.references = sorted({item.strip() for item in self.references if item and item.strip()})
        self.tier = normalize_tier(self.tier)
        self.reasoning = self.reasoning.strip() if self.reasoning else None
        self.status = self._supported_status(self.status)
        super().__post_init__()

    def _supported_status(self, status: str) -> str:
        """The claimed status, unless it needs evidence that is not there."""

        if status not in FINDING_STATUS_ORDER:
            return UNVERIFIED_INTELLIGENCE
        if status == CONFIRMED and not any(item.is_direct for item in self.evidence.items):
            return UNVERIFIED_INTELLIGENCE if self.cve_ids else POTENTIAL_EXPOSURE
        return status

    def canonical_parts(self) -> tuple[str, ...]:
        external = self.external_id or "no-external"
        cve_key = ",".join(self.cve_ids)
        return (self.target_asset_id, self.category, self.title.lower(), external, cve_key)

    def merge_from(self, incoming: BaseAsset) -> bool:
        changed = super().merge_from(incoming)
        assert isinstance(incoming, Finding)

        stronger = choose_higher_severity(self.severity, incoming.severity)
        if stronger != self.severity:
            self.severity = stronger
            changed = True

        if incoming.description and not self.description:
            self.description = incoming.description
            changed = True
        if incoming.external_id and not self.external_id:
            self.external_id = incoming.external_id
            changed = True
        if incoming.reasoning and not self.reasoning:
            self.reasoning = incoming.reasoning
            changed = True

        merged_cves = set(self.cve_ids).union(incoming.cve_ids)
        if merged_cves != set(self.cve_ids):
            self.cve_ids = sorted(merged_cves)
            changed = True

        merged_refs = set(self.references).union(incoming.references)
        if merged_refs != set(self.references):
            self.references = sorted(merged_refs)
            changed = True

        # The evidence is merged already, so a confirmation brings its proof along.
        status = max(self.status, incoming.status, key=lambda s: FINDING_STATUS_ORDER.get(s, 0))
        status = self._supported_status(status)
        if status != self.status:
            self.status = status
            self.reasoning = incoming.reasoning or self.reasoning
            changed = True

        next_tier = stronger_tier(self.tier, incoming.tier)
        if next_tier != self.tier:
            self.tier = next_tier
            changed = True

        return changed

    def _type_payload(self) -> dict[str, Any]:
        return {
            "target_asset_id": self.target_asset_id,
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "description": self.description,
            "cve_ids": self.cve_ids,
            "references": self.references,
            "external_id": self.external_id,
            "tier": self.tier,
            "status": self.status,
            "reasoning": self.reasoning,
        }


Asset = Union[Host, Port, Service, Endpoint, Finding]


ASSET_REGISTRY: dict[str, Type[BaseAsset]] = {
    Host.ASSET_TYPE: Host,
    Port.ASSET_TYPE: Port,
    Service.ASSET_TYPE: Service,
    Endpoint.ASSET_TYPE: Endpoint,
    Finding.ASSET_TYPE: Finding,
}


def asset_from_dict(data: dict[str, Any]) -> BaseAsset:
    """Deserialize concrete asset from a dictionary payload."""

    asset_type = str(data.get("asset_type", "")).lower()
    cls = ASSET_REGISTRY.get(asset_type)
    if cls is None:
        raise ValueError(f"Unsupported asset_type '{asset_type}'")

    common = {
        "first_seen": str(data.get("first_seen", utc_now_iso())),
        "last_seen": str(data.get("last_seen", utc_now_iso())),
        "confidence": float(data.get("confidence", 0.5)),
        "evidence": EvidenceBag.load(list(data.get("evidence", []))),
        "tags": set(data.get("tags", [])),
        "metadata": dict(data.get("metadata", {})),
    }

    if cls is Host:
        asset = Host(
            value=str(data.get("value", "")),
            kind=str(data.get("kind", "domain")),
            ip=data.get("ip"),
            hostname=data.get("hostname"),
            aliases=list(data.get("aliases", [])),
            **common,
        )
    elif cls is Port:
        asset = Port(
            host_id=str(data.get("host_id", "")),
            number=int(data.get("number", 0)),
            protocol=str(data.get("protocol", "tcp")),
            state=str(data.get("state", "open")),
            **common,
        )
    elif cls is Service:
        asset = Service(
            host_id=str(data.get("host_id", "")),
            name=str(data.get("name", "unknown")),
            protocol=str(data.get("protocol", "tcp")),
            port_id=data.get("port_id"),
            product=data.get("product"),
            version=data.get("version"),
            banner=data.get("banner"),
            cpe=list(data.get("cpe", [])),
            basis=str(data.get("basis", PROBED)),
            tls=data.get("tls"),
            observations=list(data.get("observations", [])),
            **common,
        )
    elif cls is Endpoint:
        asset = Endpoint(
            host_id=str(data.get("host_id", "")),
            url=str(data.get("url", "")),
            service_id=data.get("service_id"),
            scheme=data.get("scheme"),
            port=data.get("port"),
            path=data.get("path"),
            status_code=data.get("status_code"),
            title=data.get("title"),
            technologies=list(data.get("technologies", [])),
            **common,
        )
    elif cls is Finding:
        asset = Finding(
            target_asset_id=str(data.get("target_asset_id", "")),
            title=str(data.get("title", "untitled finding")),
            severity=str(data.get("severity", "info")),
            category=str(data.get("category", "general")),
            description=data.get("description"),
            cve_ids=list(data.get("cve_ids", [])),
            references=list(data.get("references", [])),
            external_id=data.get("external_id"),
            tier=str(data.get("tier", "raw")),
            reasoning=data.get("reasoning"),
            status=str(data.get("status", UNVERIFIED_INTELLIGENCE)),
            **common,
        )
    else:
        raise ValueError(f"No deserializer implemented for asset type '{asset_type}'")

    # Preserve original IDs/keys when loading persisted state.
    incoming_id = data.get("id")
    if isinstance(incoming_id, str) and incoming_id:
        asset.id = incoming_id
    incoming_key = data.get("canonical_key")
    if isinstance(incoming_key, str) and incoming_key:
        asset.canonical_key = incoming_key

    return asset


def group_assets_by_type(assets: Iterable[BaseAsset]) -> dict[str, list[BaseAsset]]:
    """Group asset list by concrete asset type."""

    grouped: dict[str, list[BaseAsset]] = {}
    for asset in assets:
        grouped.setdefault(asset.asset_type, []).append(asset)
    return grouped
