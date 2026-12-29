"""Standalone CVE enrichment pipeline.

Looks up the identified software of a service in the CVE dataset. A match says
that the reported upstream version lies in an affected range. It does not say
that the service is vulnerable: packages get fixes without a new version number,
and most CVEs depend on configuration. Every finding made here is therefore
unverified intelligence.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from reconx.core.assets import UNVERIFIED_INTELLIGENCE, Finding, Service
from reconx.core.correlation import CVEMatch, CVEProvider
from reconx.core.evidence import Evidence, EvidenceBag
from reconx.enrichment.cpe import parse_cpe
from reconx.enrichment.cpe_generator import (
    CPECandidate,
    generate_cpe_candidates,
)
from reconx.enrichment.versions import find_distribution

logger = logging.getLogger(__name__)

EVIDENCE_SOURCE = "enrichment.cve-pipeline"

# A distribution may have fixed the flaw already, and a client flaw is not
# reachable through the scanned service. Either halves the confidence.
_DISTRIBUTION_FACTOR = 0.5
_CLIENT_FACTOR = 0.5


@dataclass(slots=True)
class EnrichmentResult:
    """Result of enriching one service with CVE data."""
    service_id: str
    product: str | None
    version: str | None
    cpe_candidates: list[CPECandidate] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    enrichment_notes: list[str] = field(default_factory=list)

    def to_metadata(self) -> dict[str, Any]:
        """What was identified and why, kept on the service for review."""

        return {
            "identified_as": [
                {
                    "cpe23": c.cpe23, "source": c.source, "original": c.original,
                    "confidence": c.confidence, "used_for_matching": c.matchable,
                }
                for c in self.cpe_candidates
            ],
            "candidate_cves": sorted({cve for f in self.findings for cve in f.cve_ids}),
            "notes": list(self.enrichment_notes),
        }


class CVEEnrichmentPipeline:
    """End-to-end CVE enrichment for service assets.

    Flow:
    1. Identify vendor, product and version of the service
    2. Compare them with the affected ranges of the local CVE dataset
    3. Produce Finding assets with evidence and reasoning
    """

    def __init__(self, cve_provider: CVEProvider | None = None) -> None:
        self._provider = cve_provider or CVEProvider()

    def enrich_service(self, service: Service) -> EnrichmentResult:
        """Enrich a single service with CVE findings."""

        result = EnrichmentResult(
            service_id=service.id,
            product=service.product,
            version=service.version,
        )

        if not service.product and not service.cpe:
            result.enrichment_notes.append("No product fingerprint available")
            return result

        result.cpe_candidates = generate_cpe_candidates(
            product=service.product,
            version=service.version,
            existing_cpes=service.cpe,
            banner=service.banner,
        ).candidates
        host_distribution = self._distribution(service)

        reported: set[str] = set()
        for candidate in result.cpe_candidates:
            name = f"{candidate.vendor}:{candidate.product}"
            if not candidate.matchable:
                result.enrichment_notes.append(f"Not looked up: {candidate.reasoning}")
                continue
            if not self._provider.knows(candidate.vendor, candidate.product):
                result.enrichment_notes.append(f"{name} is not covered by the CVE dataset")
                continue
            if candidate.reading.low is None:
                result.enrichment_notes.append(f"{name} not compared: {candidate.reading.problem}")
                continue
            matches, undecided = self._provider.match(candidate.vendor, candidate.product, candidate.reading)
            for record in undecided:
                result.enrichment_notes.append(
                    f"{record.cve_id} undecided: version '{candidate.reading.raw}' is not precise enough"
                )
            for match in matches:
                if match.record.cve_id not in reported:
                    reported.add(match.record.cve_id)
                    distribution = candidate.reading.distribution or host_distribution
                    result.findings.append(self._finding(service, candidate, match, distribution))

        if not result.findings:
            result.enrichment_notes.append("No CVE matches found")
        return result

    @staticmethod
    def _distribution(service: Service) -> str | None:
        """Distribution named by the banner or by an operating system CPE."""

        systems = [cpe.vendor for raw in service.cpe if (cpe := parse_cpe(raw)) and cpe.part == "o"]
        return find_distribution(service.version, service.product, service.banner, *systems)

    def _finding(
        self, service: Service, candidate: CPECandidate, match: CVEMatch, distribution: str | None
    ) -> Finding:
        record, reading = match.record, candidate.reading
        confidence = service.confidence * candidate.confidence
        reasons = [
            f"{candidate.source} '{candidate.original}' identifies {candidate.vendor}:{candidate.product}",
            f"version {reading.text} is in the affected range {match.range.label}",
            "only the version was compared, the flaw itself was not tested",
        ]
        if distribution:
            confidence *= _DISTRIBUTION_FACTOR
            reasons.append(
                f"packaged by {distribution}, where fixes are backported without a new upstream version: "
                "check the package version"
            )
        if record.component == "client":
            confidence *= _CLIENT_FACTOR
        if record.conditions:
            reasons.append(record.conditions)
        confidence = round(confidence, 2)

        evidence = Evidence(
            source=EVIDENCE_SOURCE,
            raw={
                "matched_cve": record.cve_id,
                "basis": "upstream version comparison",
                "matched_version": reading.text,
                "affected_range": match.range.label,
                "identification": {
                    "source": candidate.source,
                    "original": candidate.original,
                    "vendor": candidate.vendor,
                    "product": candidate.product,
                    "confidence": candidate.confidence,
                },
                "distribution": distribution,
                "component": record.component,
                "conditions": record.conditions,
                "service": {
                    "id": service.id,
                    "name": service.name,
                    "product": service.product,
                    "version": service.version,
                    "banner": service.banner,
                    "cpe": list(service.cpe),
                },
                "observed_by": service.evidence.provenance(),
                "dataset": self._provider.info.to_dict() if self._provider.info else None,
                "cvss": dict(record.cvss),
            },
            confidence=confidence,
            note="Reported version lies in an affected range; not verified",
        )
        return Finding(
            target_asset_id=service.id,
            title=f"{record.cve_id} may affect {candidate.product} {reading.text}",
            severity=record.severity,
            category="cve",
            description=record.description,
            cve_ids=[record.cve_id],
            references=list(record.references),
            reasoning="; ".join(reasons),
            evidence=EvidenceBag([evidence]),
            confidence=confidence,
            tier="probable" if confidence >= 0.60 else "raw",
            status=UNVERIFIED_INTELLIGENCE,
            metadata={"product": service.product, "version": service.version, "distribution": distribution},
        )

    def enrich_services(self, services: list[Service]) -> list[EnrichmentResult]:
        """Batch enrich multiple services."""

        results: list[EnrichmentResult] = []
        for service in services:
            try:
                results.append(self.enrich_service(service))
            except Exception:
                logger.exception("Failed to enrich service %s", service.id)
        return results
