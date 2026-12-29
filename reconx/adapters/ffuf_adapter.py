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

import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from reconx.adapters.base import AdapterContext, AdapterInput, BaseAdapter
from reconx.adapters.utils import iter_csv_rows, load_json_file, pick_first, safe_int
from reconx.core.assets import Endpoint, Finding, Host
from reconx.core.evidence import Evidence, EvidenceBag
from reconx.core.ffuf_classification import (
    BaselineProfile,
    Classification,
    ClassificationResult,
    HttpFingerprint,
    ResponseClassifier,
    build_fingerprint,
)
from reconx.core.relations import Relation
from reconx.utils.normalization import canonical_host, normalize_url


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

    async def run(self, item: AdapterInput, context: AdapterContext) -> int:
        self._baselines = self._baselines_from_context(context)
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
                    profile = BaselineProfile(
                        sample_count=int(value.get("sample_count", 0)),
                        median_length=value.get("median_length"),
                        median_words=value.get("median_words"),
                        median_lines=value.get("median_lines"),
                        min_length=value.get("min_length"),
                        max_length=value.get("max_length"),
                        statuses=set(value.get("statuses", [])),
                        titles=set(value.get("titles", [])),
                        body_hashes=set(value.get("body_hashes", [])),
                        sample_urls=list(value.get("sample_urls", [])),
                    )
                if profile is not None:
                    baselines[str(key)] = profile
        return baselines

    def _baseline_for(self, source_path: Path | None) -> BaselineProfile | None:
        if source_path is None:
            return None
        return self._baselines.get(str(source_path)) or self._baselines.get(source_path.name)

    async def _run_from_asset(self, asset: Any, context: AdapterContext) -> int:
        records = asset.metadata.get("ffuf_results", []) if hasattr(asset, "metadata") else []
        emitted = 0
        for record in records:
            if not isinstance(record, dict):
                continue
            emitted += await self._emit_record(record, context, source_path=None)
        return emitted

    async def _run_from_path(self, path: Path, context: AdapterContext) -> int:
        emitted = 0
        if path.suffix.lower() == ".csv" or path.name.lower().endswith(".ffuf.csv"):
            records = list(iter_csv_rows(path))
        else:
            records = self._load_ffuf_json_records(path)

        for record in records:
            if not self._looks_like_ffuf_record(record):
                continue
            baseline = self._baseline_for(path)
            emitted += await self._emit_record(record, context, source_path=path, baseline=baseline)
        return emitted

    def _load_ffuf_json_records(self, path: Path) -> list[dict[str, Any]]:
        data = load_json_file(path)
        if isinstance(data, dict):
            if isinstance(data.get("results"), list):
                return [item for item in data["results"] if isinstance(item, dict)]
            return [data]
        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict)]
        return []

    def _looks_like_ffuf_record(self, record: dict[str, Any]) -> bool:
        keys = set(record.keys())
        return bool(
            {"url", "input", "position", "status", "status_code", "length", "words", "lines"}.intersection(keys)
        )

    # ── Classification ──────────────────────────────────────────────

    def _classify_record(
        self, record: dict[str, Any], baseline: BaselineProfile | None
    ) -> tuple[str, ClassificationResult, HttpFingerprint]:
        """Classify one ffuf record, returning (classification, result, fingerprint).

        Runtime and imported records use identical rules.
        """
        status = safe_int(pick_first(record, ["status", "status_code"])) or 0
        url = self._logical_url(record) or ""
        length = safe_int(pick_first(record, ["length"]))
        words = safe_int(pick_first(record, ["words"]))
        lines = safe_int(pick_first(record, ["lines"]))
        redirect_location = pick_first(record, ["redirectlocation", "redirect_location"])
        content_type = pick_first(record, ["content-type", "content_type"])

        body_sha256 = None
        raw_body = record.get("body")
        if isinstance(raw_body, str) and raw_body:
            import hashlib

            body_sha256 = hashlib.sha256(raw_body.encode("utf-8")).hexdigest()
        elif isinstance(raw_body, bytes):
            import hashlib

            body_sha256 = hashlib.sha256(raw_body).hexdigest()

        fingerprint = build_fingerprint(
            status_code=status,
            url=url,
            final_url=url,
            redirect_location=redirect_location,
            length=length,
            words=words,
            lines=lines,
            headers={"Content-Type": content_type} if content_type else {},
        )
        # Override derived body hash when ffuf captured one (note: ordinary ffuf
        # JSON output does not contain a body; this path is for enriched input).
        fingerprint.body_sha256 = body_sha256
        fingerprint.title = None  # title not available from ffuf JSON alone

        classifier = ResponseClassifier(baseline=baseline)
        result = classifier.classify(fingerprint)
        return result.classification, result, fingerprint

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
        name = re.sub(r":\d+$", "", host.strip())
        if not re.fullmatch(r"[A-Za-z0-9._-]+", name):
            return url  # includes IPv6 literals, where both fields agree anyway
        try:
            parts = urlsplit(url)
            port = f":{parts.port}" if parts.port else ""
        except ValueError:
            return url
        return urlunsplit((parts.scheme, f"{name}{port}", parts.path, parts.query, ""))

    # ── Emission ────────────────────────────────────────────────────

    async def _emit_record(
        self,
        record: dict[str, Any],
        context: AdapterContext,
        *,
        source_path: Path | None,
        baseline: BaselineProfile | None = None,
    ) -> int:
        classification, classification_result, fingerprint = self._classify_record(record, baseline)

        url_value = self._logical_url(record)
        if not isinstance(url_value, str) or not url_value.strip():
            return 0
        url = normalize_url(url_value)

        host_text = url.split("//", 1)[-1].split("/", 1)[0].split(":", 1)[0]
        host_info = canonical_host(host_text)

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

        # Hard 404 / probable soft 404 / probable wildcard are never promoted
        # to a confirmed Endpoint. They remain observable via the raw ffuf
        # output preserved on the host evidence and in the workspace.
        if Classification.is_false_positive(classification):
            return 1  # host only; no endpoint, no finding

        endpoint_asset = Endpoint(
            host_id=host_asset.id,
            url=url,
            status_code=status,
            title=None,
            technologies=[],
            confidence=0.66,
            evidence=EvidenceBag(
                [
                    Evidence(
                        source="ffuf",
                        raw=record,
                        confidence=0.75,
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
                "input_fuzz": (
                    record["input"]["FUZZ"]
                    if isinstance(record.get("input"), dict) and record["input"].get("FUZZ")
                    else None
                ),
            },
        )
        await self.emit(context, endpoint_asset)

        relation = Relation(
            source_id=host_asset.id,
            relation_type="exposes",
            target_id=endpoint_asset.id,
            confidence=0.70,
            evidence=endpoint_asset.evidence,
        )
        await context.event_bus.emit(
            "relation.created",
            relation,
            metadata={"run_id": context.run_id, "source": self.name},
        )

        finding_emitted = 0
        # Only genuine / probable discoveries and auth-restricted endpoints get
        # a finding. Soft-404s and wildcards produce no finding.
        if Classification.is_endpoint_worthy(classification) and status not in self.HARD_404_CODES:
            if 200 <= status < 400:
                tier = "validated" if classification == Classification.VALID_DISCOVERY else "probable"
                finding = Finding(
                    target_asset_id=endpoint_asset.id,
                    title=f"Discovered reachable endpoint from ffuf dataset ({classification})",
                    severity="info",
                    category="exposure",
                    description=f"Endpoint classified as {classification} in ffuf output.",
                    tier=tier,
                    reasoning=f"HTTP status {status}; {'; '.join(classification_result.reasons)}",
                    confidence=0.58,
                    evidence=endpoint_asset.evidence,
                    metadata={"status_code": status, "classification": classification},
                )
                await self.emit(context, finding)
                finding_emitted = 1

                vuln_relation = Relation(
                    source_id=endpoint_asset.id,
                    relation_type="vulnerable_to",
                    target_id=finding.id,
                    confidence=0.55,
                    evidence=finding.evidence,
                )
                await context.event_bus.emit(
                    "relation.created",
                    vuln_relation,
                    metadata={"run_id": context.run_id, "source": self.name},
                )
            elif status in (401, 403):
                # Auth-restricted endpoint: preserved as an observation but not
                # presented as a reachable discovery.
                finding = Finding(
                    target_asset_id=endpoint_asset.id,
                    title=f"Authentication-restricted endpoint (HTTP {status})",
                    severity="info",
                    category="exposure",
                    description=f"Endpoint returned HTTP {status}; access requires authentication.",
                    tier="raw",
                    reasoning=f"HTTP {status} indicates authentication is required.",
                    confidence=0.60,
                    evidence=endpoint_asset.evidence,
                    metadata={"status_code": status, "classification": Classification.AUTH_RESTRICTED},
                )
                await self.emit(context, finding)
                finding_emitted = 1

        return 1 + finding_emitted
