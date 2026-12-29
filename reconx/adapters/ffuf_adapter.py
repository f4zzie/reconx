"""FFUF result ingestion adapter.

FFUF records (from live execution or imported JSON/CSV) are classified with the
same rules in ``reconx.core.ffuf_classification`` before any Endpoint asset is
created. Hard 404s, probable soft 404s and probable wildcard responses are
never turned into confirmed endpoints; authentication-restricted endpoints are
preserved. Raw ffuf output is retained on the evidence for debugging.

This adapter is defensive: it parses existing ffuf output files from authorized
scans and converts them into Endpoint, Host and Finding assets.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from reconx.adapters.base import AdapterContext, AdapterInput, BaseAdapter
from reconx.adapters.utils import is_ffuf_record, iter_csv_rows, load_json_file, pick_first
from reconx.core.assets import OBSERVATION, UNVERIFIED_INTELLIGENCE, Endpoint, Finding, Host
from reconx.core.evidence import Evidence, EvidenceBag
from reconx.core.ffuf_classification import (
    BaselineProfile,
    BodyEvidence,
    Classification,
    ClassificationResult,
    HttpFingerprint,
    ResponseClassifier,
    fingerprint_from_record,
)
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


class FfufAdapter(BaseAdapter):
    """Adapter ingesting ffuf results for endpoint discovery."""

    name = "ffuf"
    accepted_file_patterns: tuple[str, ...] = (".ffuf.json", ".ffuf.csv", ".json", ".csv")
    accepted_asset_types: set[str] = {"endpoint"}  # noqa: RUF012

    # Status codes ffuf's default matcher reports on. A 404 that leaks through
    # (e.g. imported output produced with different filters) is never a valid
    # discovery.
    HARD_404_CODES: set[int] = {404}  # noqa: RUF012

    def __init__(self) -> None:
        super().__init__()
        # Optional baselines injected via context.metadata["ffuf_baselines"],
        # keyed by source file path. When absent for a given file, classification
        # falls back to status-code heuristics.
        self._baselines: dict[str, BaselineProfile] = {}
        # Derived body evidence of the same runs, from context.metadata["ffuf_bodies"].
        self._bodies: dict[str, dict[str, BodyEvidence]] = {}

    async def run(self, item: AdapterInput, context: AdapterContext) -> int:
        self._baselines = self._baselines_from_context(context)
        self._bodies = self._bodies_from_context(context)
        if item.kind == "path":
            return await self._run_from_path(Path(str(item.value)), context)
        if item.kind == "asset":
            return await self._run_from_asset(item.value, context)
        return 0

    @staticmethod
    def _baselines_from_context(context: AdapterContext) -> dict[str, BaselineProfile]:
        raw = context.metadata.get("ffuf_baselines") if context.metadata else None
        baselines: dict[str, BaselineProfile] = {}
        if isinstance(raw, dict):
            for key, value in raw.items():
                profile: BaselineProfile | None = None
                if isinstance(value, BaselineProfile):
                    profile = value
                elif isinstance(value, dict):
                    profile = BaselineProfile.from_dict(value)
                if profile is not None:
                    baselines[str(key)] = profile
        return baselines

    @staticmethod
    def _bodies_from_context(context: AdapterContext) -> dict[str, dict[str, BodyEvidence]]:
        raw = context.metadata.get("ffuf_bodies") if context.metadata else None
        if not isinstance(raw, dict):
            return {}
        return {
            str(path): {str(name): BodyEvidence.from_dict(item) for name, item in bodies.items()}
            for path, bodies in raw.items() if isinstance(bodies, dict)
        }

    def _baseline_for(self, source_path: Path | None) -> BaselineProfile | None:
        if source_path is None:
            return None
        return self._baselines.get(str(source_path)) or self._baselines.get(source_path.name)

    async def _run_from_asset(self, asset: Any, context: AdapterContext) -> int:
        records = asset.metadata.get("ffuf_results", []) if hasattr(asset, "metadata") else []
        emitted = 0
        servers: dict[str, str] = {}
        for record in records:
            if not isinstance(record, dict):
                continue
            emitted += await self._emit_record(record, context, servers, source_path=None)
        return emitted

    async def _run_from_path(self, path: Path, context: AdapterContext) -> int:
        emitted = 0
        if path.suffix.lower() == ".csv" or path.name.lower().endswith(".ffuf.csv"):
            records = list(iter_csv_rows(path))
        else:
            records = self._load_ffuf_json_records(path)

        baseline = self._baseline_for(path)
        bodies = self._bodies.get(str(path))
        # Service IDs by server. Not on self: files are read at the same time.
        servers: dict[str, str] = {}
        for record in self._one_per_url(records, baseline, bodies):
            emitted += await self._emit_record(
                record, context, servers, source_path=path, baseline=baseline, bodies=bodies)
        return emitted

    def _one_per_url(
        self, records: list[dict[str, Any]], baseline: BaselineProfile | None,
        bodies: dict[str, BodyEvidence] | None,
    ) -> list[dict[str, Any]]:
        """Keep the best-supported record for each URL.

        Words such as ``admin`` and ``/admin`` normalise to one endpoint. Two
        results of one tool are not independent evidence, and merging them
        would raise the confidence as if they were.
        """

        best: dict[str, tuple[tuple[bool, float], dict[str, Any]]] = {}
        for index, record in enumerate(records):
            if not self._looks_like_ffuf_record(record):
                continue
            _, result, fingerprint = self._classify_record(record, baseline, bodies)
            try:
                key = normalize_url(fingerprint.url) if fingerprint.url.strip() else f"#{index}"
            except ValueError as exc:
                logger.warning("Skipped an ffuf record: %s", exc)
                continue
            rank = (not result.is_false_positive, result.confidence)
            if key not in best or rank > best[key][0]:
                best[key] = (rank, record)
        return [record for _, record in best.values()]

    def _load_ffuf_json_records(self, path: Path) -> list[dict[str, Any]]:
        data = load_json_file(path)
        if isinstance(data, dict):
            if isinstance(data.get("results"), list):
                return [item for item in data["results"] if isinstance(item, dict)]
            data = [data]
        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict) and is_ffuf_record(item)]
        return []

    def _looks_like_ffuf_record(self, record: dict[str, Any]) -> bool:
        keys = set(record.keys())
        return bool(
            {"url", "input", "position", "status", "status_code", "length", "words", "lines"}.intersection(keys)
        )

    # ── Classification ──────────────────────────────────────────────

    def _classify_record(
        self, record: dict[str, Any], baseline: BaselineProfile | None,
        bodies: dict[str, BodyEvidence] | None = None,
    ) -> tuple[str, ClassificationResult, HttpFingerprint]:
        """Classify one ffuf record, returning (classification, result, fingerprint).

        Runtime and imported records use identical rules.
        """
        fingerprint = fingerprint_from_record(record, self._logical_url(record) or "", bodies)
        result = ResponseClassifier(baseline=baseline).classify(fingerprint)
        return result.classification, result, fingerprint

    @staticmethod
    def _tier(confidence: float) -> str:
        """The tier the correlation engine gives a single-source finding."""

        return "probable" if confidence >= 0.60 else "raw"

    @staticmethod
    def _logical_url(record: dict[str, Any]) -> str | None:
        """URL of the virtual host that answered.

        ffuf's ``url`` holds the address it connected to and ``host`` holds the
        Host header. Without combining them, every virtual host on one address
        would collapse into the same endpoint. The port is always the one that
        was connected to. The unmodified record stays on the evidence.
        """

        url = pick_first(record, ["url", "input"])
        if not isinstance(url, str):
            return None
        host = record.get("host")
        if not isinstance(host, str) or not host or "://" not in url:
            return url
        try:
            name, _ = split_host_port(host.strip())
            parts = urlsplit(url)
            if not re.fullmatch(r"[A-Za-z0-9._-]+", name) and not is_ip(name):
                return url
            return format_url(parts.scheme, name, extract_port_from_url(url), parts.path, parts.query)
        except ValueError:
            return url

    # ── Emission ────────────────────────────────────────────────────

    async def _emit_service(
        self, record: dict[str, Any], context: AdapterContext, servers: dict[str, str],
        named: Host, url: str, source_file: str | None,
    ) -> str:
        """Record the web server that answered, even if the path does not exist.

        It is the one at the address ffuf connected to, which many virtual
        hosts may share.
        """

        contacted = extract_host_from_url(str(pick_first(record, ["url", "input"]))) or named.value
        port, tls = extract_port_from_url(url) or 0, extract_scheme_from_url(url) == "https"
        address = format_url("https" if tls else "http", contacted, port)
        if address in servers:
            return servers[address]
        evidence = Evidence(
            source="ffuf",
            raw={"server": address, "source_file": source_file},
            confidence=0.70,
            note="Answered ffuf's HTTP requests",
        )
        server = named
        if contacted != named.value:
            server = Host(value=contacted, confidence=0.55, evidence=EvidenceBag([evidence]))
            await self.emit(context, server)
        service = await self.emit_web_service(
            context, server, port, tls=tls, evidence=evidence, source_file=source_file)
        servers[address] = service.id
        return service.id

    async def _emit_record(
        self,
        record: dict[str, Any],
        context: AdapterContext,
        servers: dict[str, str],
        *,
        source_path: Path | None,
        baseline: BaselineProfile | None = None,
        bodies: dict[str, BodyEvidence] | None = None,
    ) -> int:
        classification, classification_result, fingerprint = self._classify_record(record, baseline, bodies)

        url_value = self._logical_url(record)
        if not isinstance(url_value, str) or not url_value.strip():
            return 0
        url = normalize_url(url_value)

        host_info = canonical_host(extract_host_from_url(url) or "")

        # Always record the host (cheap, useful for graph context).
        host_asset = Host(
            value=host_info.value,
            ip=host_info.ip,
            hostname=host_info.hostname,
            confidence=0.55,
            evidence=EvidenceBag(
                [
                    Evidence(
                        source="ffuf",
                        raw={"url": url, "source_file": str(source_path) if source_path else None},
                        confidence=0.65,
                        note="Host inferred from ffuf discovered URL",
                    )
                ]
            ),
            metadata={"source_file": str(source_path) if source_path else None},
        )
        await self.emit(context, host_asset)

        status = fingerprint.status_code or 0
        source_file = str(source_path) if source_path else None
        service_id = None
        if status:
            service_id = await self._emit_service(record, context, servers, host_asset, url, source_file)

        # Hard 404 / probable soft 404 / probable wildcard are never promoted
        # to a confirmed Endpoint. They remain observable via the raw ffuf
        # output preserved on the host evidence and in the workspace.
        if Classification.is_false_positive(classification):
            return 1  # host only; no endpoint, no finding

        # The classifier's confidence is the only one used from here on.
        confidence = classification_result.confidence
        endpoint_asset = Endpoint(
            host_id=host_asset.id,
            service_id=service_id,
            url=url,
            status_code=status,
            title=fingerprint.title,
            technologies=[],
            confidence=confidence,
            evidence=EvidenceBag(
                [
                    Evidence(
                        source="ffuf",
                        raw=record,
                        confidence=confidence,
                        note=f"Endpoint discovered via ffuf output ({classification})",
                    )
                ]
            ),
            metadata={
                "source_file": str(source_path) if source_path else None,
                "length": fingerprint.length,
                "words": fingerprint.words,
                "lines": fingerprint.lines,
                "redirect_location": fingerprint.redirect_location,
                "final_url": fingerprint.final_url,
                "content_type": fingerprint.content_type,
                "server": fingerprint.server,
                "ffuf_classification": classification,
                "ffuf_classification_reasons": classification_result.reasons,
                "ffuf_confidence": confidence,
                # The body itself is gone; this is what the label was based on.
                "ffuf_body_evidence": {
                    "sha256": fingerprint.body_sha256,
                    "comparison": fingerprint.comparison.to_dict() if fingerprint.comparison else None,
                    "note": fingerprint.body_note,
                },
                "input_fuzz": (
                    record["input"]["FUZZ"]
                    if isinstance(record.get("input"), dict) and record["input"].get("FUZZ")
                    else None
                ),
            },
        )
        await self.emit(context, endpoint_asset)

        for source_id, kind in ((host_asset.id, "exposes"), (service_id, "contains")):
            if source_id:
                await self.emit_relation(context, Relation(
                    source_id=source_id,
                    relation_type=kind,
                    target_id=endpoint_asset.id,
                    confidence=confidence,
                    evidence=endpoint_asset.evidence,
                ))

        finding_emitted = 0
        # Only genuine / probable discoveries and auth-restricted endpoints get
        # a finding. Soft-404s and wildcards produce no finding.
        if Classification.is_endpoint_worthy(classification) and status not in self.HARD_404_CODES:
            if 200 <= status < 400:
                unsure = classification == Classification.INCONCLUSIVE
                what = "Unverified endpoint candidate" if unsure else "Discovered reachable endpoint"
                finding = Finding(
                    target_asset_id=endpoint_asset.id,
                    title=f"{what} from ffuf dataset ({classification})",
                    severity="info",
                    category="discovery",
                    status=UNVERIFIED_INTELLIGENCE if unsure else OBSERVATION,
                    description=f"Endpoint classified as {classification} in ffuf output.",
                    tier=self._tier(confidence),
                    reasoning=f"HTTP status {status}; {'; '.join(classification_result.reasons)}",
                    confidence=confidence,
                    evidence=endpoint_asset.evidence,
                    metadata={"status_code": status, "classification": classification, "ffuf_confidence": confidence},
                )
                await self.emit(context, finding)
                finding_emitted = 1
            elif status in (401, 403):
                # Auth-restricted endpoint: preserved as an observation but not
                # presented as a reachable discovery.
                finding = Finding(
                    target_asset_id=endpoint_asset.id,
                    title=f"Authentication-restricted endpoint (HTTP {status})",
                    severity="info",
                    category="discovery",
                    status=OBSERVATION,
                    description=f"Endpoint returned HTTP {status}; access requires authentication.",
                    tier=self._tier(confidence),
                    reasoning=f"HTTP {status} refuses access, which is not a vulnerability.",
                    confidence=confidence,
                    evidence=endpoint_asset.evidence,
                    metadata={"status_code": status, "classification": classification, "ffuf_confidence": confidence},
                )
                await self.emit(context, finding)
                finding_emitted = 1

        return 1 + finding_emitted
