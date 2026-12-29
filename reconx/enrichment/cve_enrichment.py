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
from reconx.core.service_identity import PROBED, UNIDENTIFIED, WEB_SERVICES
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


def identify(service: Service) -> list[tuple[dict[str, Any], CPECandidate]]:
    """The software each tool saw on a service, best supported first."""

    found = [
        (observation, candidate)
        for observation in service.observations if observation["product"] or observation["cpe"]
        for candidate in generate_cpe_candidates(
            product=observation["product"], version=observation["version"],
            existing_cpes=observation["cpe"], banner=observation["banner"],
        ).candidates
    ]
    return sorted(found, key=lambda item: -item[0]["confidence"] * item[1].confidence)


def _contradicting_versions(
    candidate: CPECandidate, identified: list[tuple[dict[str, Any], CPECandidate]]
) -> str:
    """The versions of one product, if two tools give versions that cannot both be true."""

    readings = {
        (other.reading.low, other.reading.high): f"{other.reading.raw} ({observation['source']})"
        for observation, other in identified
        if (other.vendor, other.product) == (candidate.vendor, candidate.product) and other.matchable
    }
    known = [(low, high) for low, high in readings if low is not None and high is not None]
    if any(a[1] < b[0] for a in known for b in known):
        return ", ".join(sorted(readings[pair] for pair in known))
    return ""


def conflicts(service: Service) -> list[str]:
    """Where tools contradict each other about one service.

    Nothing is dropped because of a conflict: the port may have changed between
    the scans, or a proxy may answer some tools and pass others on.
    """

    if len(service.observations) < 2:
        return []
    found: list[str] = []

    def said(label: str, values: dict[str, set[str]]) -> None:
        if len(values) > 1:
            found.append(f"{label}: " + " / ".join(
                f"{value} ({', '.join(sorted(who))})" for value, who in sorted(values.items())))

    names: dict[str, set[str]] = {}
    for observation in service.observations:
        if observation["basis"] == PROBED and observation["name"] not in UNIDENTIFIED:
            name = "http" if observation["name"] in WEB_SERVICES else observation["name"]
            names.setdefault(name, set()).add(str(observation["source"]))
    said("service", names)

    identified = identify(service)
    products: dict[str, set[str]] = {}
    for observation in service.observations:
        # The best candidate of this tool; the others come from banners and
        # name further components of the same software.
        own = [candidate for source, candidate in identified if source is observation]
        if own and own[0].source != "ambiguous name":
            products.setdefault(f"{own[0].vendor}:{own[0].product}", set()).add(str(observation["source"]))
    said("product", products)
    for product in products:
        candidate = next(c for _, c in identified if f"{c.vendor}:{c.product}" == product)
        if versions := _contradicting_versions(candidate, identified):
            found.append(f"version of {product}: {versions}")
    return found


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

        identified = identify(service)
        if not identified:
            result.enrichment_notes.append("No product fingerprint available")
            return result

        for _, candidate in identified:
            if all((c.cpe23, c.source, c.original) != (candidate.cpe23, candidate.source, candidate.original)
                   for c in result.cpe_candidates):
                result.cpe_candidates.append(candidate)
        host_distribution = self._distribution(service)

        reported: set[str] = set()
        for observation, candidate in identified:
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
            if versions := _contradicting_versions(candidate, identified):
                result.enrichment_notes.append(f"{name} not compared: tools report different versions: {versions}")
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
                    result.findings.append(self._finding(service, observation, candidate, match, distribution))

        result.enrichment_notes = list(dict.fromkeys(result.enrichment_notes))
        if not result.findings:
            result.enrichment_notes.append("No CVE matches found")
        return result

    @staticmethod
    def _distribution(service: Service) -> str | None:
        """Distribution named by the banner or by an operating system CPE."""

        systems = [cpe.vendor for raw in service.cpe if (cpe := parse_cpe(raw)) and cpe.part == "o"]
        texts = [o[key] for o in service.observations for key in ("version", "product", "banner")]
        return find_distribution(*texts, *systems)

    def _finding(
        self, service: Service, observation: dict[str, Any], candidate: CPECandidate, match: CVEMatch,
        distribution: str | None,
    ) -> Finding:
        record, reading = match.record, candidate.reading
        # What the tool that identified the product is worth. That other tools
        # reached the same port says nothing about its version.
        confidence = observation["confidence"] * candidate.confidence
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
                    # As the tool that identified the product reported it.
                    "product": observation["product"],
                    "version": observation["version"],
                    "banner": observation["banner"],
                    "cpe": list(observation["cpe"]),
                    "reported_by": observation["source"],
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
            metadata={
                "product": observation["product"], "version": observation["version"], "distribution": distribution,
            },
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
