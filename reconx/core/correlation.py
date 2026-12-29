"""Correlation and enrichment logic for defensive ASM findings.

The correlator turns scanner observations into findings that say what they claim
(status) and how certain they are (confidence, and the tier derived from it). It
also holds the lookup of affected versions in the local CVE dataset.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from reconx.core.assets import (
    CONFIRMED,
    OBSERVATION,
    POTENTIAL_EXPOSURE,
    UNVERIFIED_INTELLIGENCE,
    Endpoint,
    Finding,
    Host,
    Service,
)
from reconx.core.evidence import Evidence, EvidenceBag
from reconx.enrichment.dataset import CVERecord, Dataset, DatasetError, DatasetInfo, load_dataset
from reconx.enrichment.versions import VersionRange, VersionReading


ENDPOINT_PATTERN_SOURCE = "correlation.endpoint-pattern"

# Paths worth a look, by what they usually are.
HIGH_VALUE_PATTERNS: list[tuple[str, str]] = [
    (r"/(admin|administrator|control-panel|cpanel)($|/)", "admin-panel"),
    (r"/(login|signin|auth)($|/)", "login-page"),
    (r"/(\.env|config\.php|backup|dump\.sql|\.git)($|/)", "sensitive-file"),
]
_KIND_NAMES = {"admin-panel": "an admin panel", "login-page": "a login page", "sensitive-file": "a sensitive file"}
# Files whose content is never an HTML page. Directories may show a listing.
_NEVER_HTML = re.compile(r"/(\.env|config\.php|dump\.sql)$", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class Assessment:
    """What one response says about a high-value path."""

    label: str
    status: str
    severity: str
    confidence: float
    reason: str


def _outcome(status: int | None) -> str:
    """Reduce an HTTP status to what it means for access to the path."""

    if status is None:
        return "unknown"
    if 200 <= status < 300 and status not in (204, 205):
        return "served"
    if 300 <= status < 400:
        return "redirected"
    if status in (401, 403, 407):
        return "refused"
    return "absent"


@dataclass(frozen=True, slots=True)
class CVEMatch:
    """One CVE whose affected range contains the reported version."""

    record: CVERecord
    range: VersionRange


class CVEProvider:
    """Looks up CVEs by exact vendor, product and version range.

    Without a path the provider is empty. ``load`` never raises: a dataset that
    cannot be used leaves the reason in ``problem`` for the caller to report.
    """

    def __init__(self, dataset_path: Path | None = None) -> None:
        self.info: DatasetInfo | None = None
        self.problem: str | None = None
        self._records: tuple[CVERecord, ...] = ()
        if dataset_path:
            self._use(load_dataset(dataset_path))

    @classmethod
    def load(cls, configured_path: str | Path | None = None) -> CVEProvider:
        """Open the configured dataset, or the bundled one if none is configured."""

        provider = cls()
        try:
            provider._use(load_dataset(configured_path))
        except DatasetError as exc:
            provider.problem = str(exc)
        return provider

    def _use(self, dataset: Dataset) -> None:
        self.info, self._records = dataset.info, dataset.records

    def __len__(self) -> int:
        return len(self._records)

    def knows(self, vendor: str, product: str) -> bool:
        """Whether the dataset holds any CVE for this product."""

        return any((a.vendor, a.product) == (vendor, product) for r in self._records for a in r.affected)

    def match(
        self, vendor: str, product: str, reading: VersionReading
    ) -> tuple[list[CVEMatch], list[CVERecord]]:
        """Return the CVEs that apply to a version, and those that cannot be decided."""

        matches: list[CVEMatch] = []
        undecided: list[CVERecord] = []
        for record in self._records:
            ranges = [r for a in record.affected if (a.vendor, a.product) == (vendor, product) for r in a.ranges]
            verdicts = [(candidate, candidate.verdict(reading)) for candidate in ranges]
            hit = next((candidate for candidate, verdict in verdicts if verdict), None)
            if hit is not None:
                matches.append(CVEMatch(record, hit))
            elif any(verdict is None for _, verdict in verdicts):
                undecided.append(record)
        return matches, undecided


class CorrelationEngine:
    """Cross-asset correlation and enrichment routines."""

    def classify_finding_tier(self, finding: Finding) -> str:
        """Classify output tier from confidence, evidence diversity and status.

        Version matches, exposures and discoveries are never ``validated`` by
        confidence alone: that takes evidence of the flaw itself.
        """

        if finding.status == CONFIRMED:
            return "validated"
        source_count = finding.evidence.source_count()
        needs_proof = bool(finding.cve_ids) or finding.category in {"cve", "exposure", "discovery"}
        if finding.confidence >= 0.85 and source_count >= 2 and not needs_proof:
            return "validated"
        if finding.confidence >= 0.60:
            return "probable"
        return "raw"

    def analyze_endpoint(self, endpoint: Endpoint) -> list[Finding]:
        """Assess endpoints with a high-value path by how the server answered."""

        findings: list[Finding] = []
        statuses = _observed_statuses(endpoint)
        for pattern, kind in HIGH_VALUE_PATTERNS:
            if not re.search(pattern, endpoint.path or "/", flags=re.IGNORECASE):
                continue
            assessment = _assess(kind, endpoint, statuses)
            if assessment is None:
                continue
            # A finding about an endpoint cannot be more certain than the endpoint.
            confidence = min(assessment.confidence, endpoint.confidence)
            evidence = Evidence(
                source=ENDPOINT_PATTERN_SOURCE,
                raw={
                    "url": endpoint.url,
                    "pattern": pattern,
                    "status_codes": statuses,
                    "content_type": _content_types(endpoint) or None,
                    "content_length": _length(endpoint),
                    "ffuf_classification": endpoint.metadata.get("ffuf_classification"),
                    "observed_by": endpoint.evidence.provenance(),
                },
                confidence=confidence,
                note=assessment.reason,
            )
            findings.append(Finding(
                target_asset_id=endpoint.id,
                title=f"High-value endpoint pattern detected: {assessment.label}",
                severity=assessment.severity,
                category="discovery" if assessment.status == OBSERVATION else "exposure",
                description=(
                    "The path name suggests a sensitive resource. "
                    "Requires analyst validation before remediation decisions."
                ),
                status=assessment.status,
                tier="probable" if confidence >= 0.60 else "raw",
                reasoning=f"Path '{endpoint.path}' is named like {_KIND_NAMES[kind]}; {assessment.reason}",
                evidence=EvidenceBag([evidence]),
                confidence=confidence,
                metadata={"endpoint_url": endpoint.url, "status_codes": statuses},
            ))
        return findings

    def correlate_findings(
        self,
        findings: list[Finding],
        hosts: list[Host],
        endpoints: list[Endpoint],
        services: list[Service],
    ) -> list[Finding]:
        """Set the tags and tiers of merged findings.

        The result depends only on the findings, so repeating it changes nothing.
        """

        endpoint_ids = {endpoint.id for endpoint in endpoints}
        service_ids = {service.id for service in services}
        host_ids = {host.id for host in hosts}

        for finding in findings:
            if finding.target_asset_id in endpoint_ids:
                finding.tags.add("web-surface")
            if finding.target_asset_id in service_ids:
                finding.tags.add("service-surface")
            if finding.target_asset_id in host_ids:
                finding.tags.add("host-surface")

            finding.tags.discard("vulnerability")
            finding.tags.discard("priority")
            if finding.status == CONFIRMED:
                finding.tags.add("vulnerability")
            if finding.severity in {"high", "critical"} and finding.status in {CONFIRMED, POTENTIAL_EXPOSURE}:
                finding.tags.add("priority")

            finding.tier = self.classify_finding_tier(finding)

        findings.sort(
            key=lambda f: (
                {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}.get(f.severity, 0),
                f.confidence,
            ),
            reverse=True,
        )
        return findings


def _length(endpoint: Endpoint) -> int | None:
    """The largest size any tool reported; one empty answer does not outweigh a full one."""

    sizes = [endpoint.metadata.get(key) for key in ("content_length", "length")]
    return max((size for size in sizes if isinstance(size, int)), default=None)


def _content_types(endpoint: Endpoint) -> str:
    """Every content type reported for this URL, by any tool."""

    raws = [item.raw for item in endpoint.evidence.items if isinstance(item.raw, dict)]
    found = {str(raw.get(key) or "") for raw in [endpoint.metadata, *raws] for key in ("content_type", "content-type")}
    return ", ".join(sorted(found - {""}))


def _observed_statuses(endpoint: Endpoint) -> list[int]:
    """Every HTTP status recorded for this URL, by any tool."""

    found = {str(endpoint.status_code)}
    for item in endpoint.evidence.items:
        if isinstance(item.raw, dict):
            found.add(str(item.raw.get("status_code", item.raw.get("status"))))
    return sorted({int(status) for status in found if status.isdigit()} - {0})


def _assess(kind: str, endpoint: Endpoint, statuses: list[int]) -> Assessment | None:
    """Judge a high-value path; None when the responses show nothing there."""

    outcomes = {_outcome(status) for status in statuses} or {"unknown"}
    label = "possibly exposed file" if kind == "sensitive-file" else kind
    seen = " and ".join(f"HTTP {status}" for status in statuses)
    if outcomes == {"absent"}:
        return None
    if len(outcomes) > 1:
        return Assessment(label, UNVERIFIED_INTELLIGENCE, "low", 0.40, f"the responses disagree ({seen})")
    if outcomes == {"unknown"}:
        return Assessment(label, UNVERIFIED_INTELLIGENCE, "low", 0.50,
                          "no HTTP response was recorded, only the name of the path matched")
    if outcomes == {"refused"}:
        return Assessment(f"access-restricted {kind}", OBSERVATION, "info", 0.70,
                          f"{seen} refuses access, so nothing is exposed by this response")
    unsure = endpoint.metadata.get("ffuf_classification") == "inconclusive"
    if outcomes == {"redirected"}:
        status = UNVERIFIED_INTELLIGENCE if kind == "sensitive-file" or unsure else OBSERVATION
        return Assessment(label, status, "low" if kind == "sensitive-file" else "info", 0.50,
                          f"{seen} only redirects, the target was not examined")
    if unsure:
        return Assessment(label, UNVERIFIED_INTELLIGENCE, "low", 0.50,
                          f"{seen}, but the response could not be told apart from an error page")
    if kind == "login-page":
        return Assessment(label, OBSERVATION, "info", 0.70, f"{seen}; login pages are meant to be reachable")
    if kind == "admin-panel":
        return Assessment(label, POTENTIAL_EXPOSURE, "medium", 0.70,
                          f"{seen}, reachable; whether it asks for credentials was not checked")
    if _length(endpoint) == 0:
        return None
    if _NEVER_HTML.search(endpoint.path or ""):
        content_type = _content_types(endpoint).lower()
        if "html" in content_type:
            return Assessment(label, UNVERIFIED_INTELLIGENCE, "low", 0.40,
                              f"{seen}, but as an HTML page, which is not what this file contains")
        if not content_type and (endpoint.path or "").lower().endswith(".php"):
            return Assessment(label, UNVERIFIED_INTELLIGENCE, "low", 0.40,
                              f"{seen}, which a PHP script also returns when it runs without showing its source")
    return Assessment(label, POTENTIAL_EXPOSURE, "high", 0.70, f"{seen}, reachable; its content was not checked")
