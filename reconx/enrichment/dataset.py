"""The local CVE dataset: location, schema and validation.

The dataset ships inside the package, so it is found wherever ReconX is started
from or installed. A file that breaks any rule is refused as a whole: a partly
loaded dataset would silently miss vulnerabilities.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import date
from importlib import resources
from pathlib import Path
from typing import Any

from reconx.enrichment.versions import Version, VersionRange

SCHEMA_VERSION = 2
SEVERITIES = ("critical", "high", "medium", "low")
COMPONENTS = ("service", "client", "library")
_BOUNDARIES = ("version_start_including", "version_start_excluding", "version_end_including", "version_end_excluding")
_CPE_NAME = re.compile(r"[a-z0-9][a-z0-9._+-]*\Z")


class DatasetError(ValueError):
    """The CVE dataset is missing, unreadable or breaks the schema."""


@dataclass(frozen=True, slots=True)
class DatasetInfo:
    """Where the CVE facts came from; copied into the evidence of every match."""

    path: str
    source: str
    retrieved: str
    sha256: str

    def to_dict(self) -> dict[str, str]:
        return {"source": self.source, "retrieved": self.retrieved, "sha256": self.sha256, "file": self.path}


@dataclass(frozen=True, slots=True)
class AffectedProduct:
    vendor: str
    product: str
    ranges: tuple[VersionRange, ...]


@dataclass(frozen=True, slots=True)
class CVERecord:
    """One CVE with the products and version ranges its sources list."""

    cve_id: str
    severity: str
    cvss: dict[str, Any]
    description: str
    references: tuple[str, ...]
    affected: tuple[AffectedProduct, ...]
    component: str = "service"
    conditions: str | None = None


@dataclass(frozen=True, slots=True)
class Dataset:
    info: DatasetInfo
    records: tuple[CVERecord, ...] = field(default_factory=tuple)


def load_dataset(path: str | Path | None = None) -> Dataset:
    """Load and validate a dataset; the bundled one when no path is given."""

    if path is None or not str(path).strip():
        source: Any = resources.files("reconx") / "data" / "cve_dataset.json"
    else:
        source = Path(path).expanduser()
    try:
        content = source.read_bytes()
    except FileNotFoundError:
        raise DatasetError(f"CVE dataset not found: {source}") from None
    except OSError as exc:
        raise DatasetError(f"CVE dataset cannot be read: {source} ({exc.strerror or exc})") from exc
    try:
        data = json.loads(content.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise DatasetError(f"CVE dataset is not valid JSON: {source} ({exc})") from exc
    try:
        return _parse(data, str(source), hashlib.sha256(content).hexdigest())
    except DatasetError as exc:
        raise DatasetError(f"CVE dataset is invalid: {source} ({exc})") from None


def _parse(data: Any, path: str, sha256: str) -> Dataset:
    if isinstance(data, list):
        raise DatasetError("old list format with version_pattern; affected version ranges are required")
    top = _object(data, "dataset", {"schema_version", "source", "retrieved", "records"})
    if top["schema_version"] != SCHEMA_VERSION:
        raise DatasetError(f"schema_version {top['schema_version']!r}, expected {SCHEMA_VERSION}")
    try:
        date.fromisoformat(_text(top, "retrieved", "dataset"))
    except ValueError:
        raise DatasetError(f"retrieved: {top['retrieved']!r} is not a YYYY-MM-DD date") from None
    info = DatasetInfo(path, _text(top, "source", "dataset"), top["retrieved"], sha256)
    records = tuple(_record(item, f"record {n}") for n, item in enumerate(_list(top, "records", "dataset"), 1))
    seen: set[str] = set()
    for record in records:
        if record.cve_id in seen:
            raise DatasetError(f"{record.cve_id} is listed twice")
        seen.add(record.cve_id)
    return Dataset(info, records)


def _record(item: Any, where: str) -> CVERecord:
    required = {"cve_id", "severity", "cvss", "description", "references", "affected"}
    record = _object(item, where, required, {"component", "conditions"})
    cve_id = _text(record, "cve_id", where)
    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
        raise DatasetError(f"{where}: {cve_id!r} is not a CVE id")
    where = cve_id
    if record["severity"] not in SEVERITIES:
        raise DatasetError(f"{where}: severity {record['severity']!r} is not one of {', '.join(SEVERITIES)}")
    cvss = _object(record["cvss"], f"{where}: cvss", {"score", "vector", "source"})
    if isinstance(cvss["score"], bool) or not isinstance(cvss["score"], (int, float)) or not 0 < cvss["score"] <= 10:
        raise DatasetError(f"{where}: cvss score {cvss['score']!r} is not between 0 and 10")
    if record["severity"] != _rating(cvss["score"]):
        raise DatasetError(f"{where}: severity {record['severity']} does not fit CVSS {cvss['score']}")
    references = _list(record, "references", where)
    if not all(isinstance(url, str) and url.startswith("https://") for url in references):
        raise DatasetError(f"{where}: references must be https URLs")
    component = record.get("component", "service")
    if component not in COMPONENTS:
        raise DatasetError(f"{where}: component {component!r} is not one of {', '.join(COMPONENTS)}")
    return CVERecord(
        cve_id=cve_id,
        severity=record["severity"],
        cvss=cvss,
        description=_text(record, "description", where),
        references=tuple(references),
        affected=tuple(_affected(entry, where) for entry in _list(record, "affected", where)),
        component=component,
        conditions=_text(record, "conditions", where) if "conditions" in record else None,
    )


def _affected(item: Any, where: str) -> AffectedProduct:
    entry = _object(item, f"{where}: affected", {"vendor", "product", "ranges"})
    for key in ("vendor", "product"):
        if not _CPE_NAME.match(_text(entry, key, where)):
            raise DatasetError(f"{where}: {key} {entry[key]!r} is not a CPE name")
    ranges = tuple(_range(value, where) for value in _list(entry, "ranges", where))
    return AffectedProduct(entry["vendor"], entry["product"], ranges)


def _range(item: Any, where: str) -> VersionRange:
    entry = _object(item, f"{where}: range", set(), {"version", *_BOUNDARIES})
    versions: dict[str, Version] = {}
    for key in entry:
        parsed = Version.parse(_text(entry, key, where))
        if parsed is None:
            raise DatasetError(f"{where}: {key} {entry[key]!r} is not a comparable version")
        versions[key] = parsed
    precision = max((len(re.findall(r"\d+", re.split(r"[-._]?[a-zA-Z]", v)[0])) for v in entry.values()), default=0)
    if "version" in entry:
        if len(entry) > 1:
            raise DatasetError(f"{where}: 'version' cannot be combined with boundaries")
        exact = versions["version"]
        return VersionRange(exact, exact, True, True, f"= {entry['version']}", precision)
    starts = [key for key in _BOUNDARIES[:2] if key in entry]
    ends = [key for key in _BOUNDARIES[2:] if key in entry]
    if len(starts) > 1 or len(ends) != 1:
        raise DatasetError(f"{where}: a range needs one end boundary and at most one start boundary")
    start = versions[starts[0]] if starts else None
    end = versions[ends[0]]
    start_in, end_in = starts != ["version_start_excluding"], ends == ["version_end_including"]
    if start is not None and (start > end or (start == end and not (start_in and end_in))):
        raise DatasetError(f"{where}: the range is empty")
    label = f"{'<=' if end_in else '<'} {entry[ends[0]]}"
    if starts:
        label = f"{'>=' if start_in else '>'} {entry[starts[0]]}, {label}"
    return VersionRange(start, end, start_in, end_in, label, precision)


def _rating(score: float) -> str:
    """Qualitative rating of the CVSS 3.1 specification."""

    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def _object(value: Any, where: str, required: set[str], optional: set[str] | None = None) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise DatasetError(f"{where}: expected an object")
    if missing := sorted(required - value.keys()):
        raise DatasetError(f"{where}: missing {', '.join(missing)}")
    if unknown := sorted(value.keys() - required - (optional or set())):
        raise DatasetError(f"{where}: unknown field {', '.join(unknown)}")
    return value


def _list(parent: dict[str, Any], key: str, where: str) -> list[Any]:
    value = parent[key]
    if not isinstance(value, list) or not value:
        raise DatasetError(f"{where}: {key} must be a non-empty list")
    return value


def _text(parent: dict[str, Any], key: str, where: str) -> str:
    value = parent[key]
    if not isinstance(value, str) or not value.strip():
        raise DatasetError(f"{where}: {key} must be non-empty text")
    return value
