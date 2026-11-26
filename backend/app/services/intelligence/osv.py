from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from itertools import batched
import re
from typing import Annotated, Any, Literal
from urllib.parse import quote

from pydantic import AwareDatetime, BaseModel, Field, StringConstraints, ValidationError
from semver import Version as NpmVersion

from app.services.intelligence.http import ResponseCache, Snapshot, SourceError, SourceHTTP
from app.services.package_identity import PackageKey, Version, canonical_name, identity_from_purl, parse_version

OSV_API = "https://api.osv.dev/v1"
QUERY_TTL = timedelta(minutes=15)
DETAIL_TTL = timedelta(hours=2)
CVE_PATTERN = r"CVE-[0-9]{4}-[0-9]{4,19}"
GHSA_PATTERN = r"GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}"
Identifier = Annotated[str, StringConstraints(max_length=160, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:+-]*$")]


class OSVHit(BaseModel):
    id: Identifier
    modified: AwareDatetime


class OSVPage(BaseModel):
    vulns: list[OSVHit] = Field(default_factory=list, max_length=1000)
    next_page_token: str | None = Field(default=None, max_length=4096)


class OSVBatch(BaseModel):
    results: list[OSVPage] = Field(max_length=100)


class Package(BaseModel):
    ecosystem: str
    name: str
    purl: str | None = None


class AffectedRange(BaseModel):
    type: Literal["SEMVER", "ECOSYSTEM", "GIT"]
    events: list[dict[str, str]] = Field(min_length=1)
    repo: str | None = None


class Severity(BaseModel):
    type: str
    score: str


class Affected(BaseModel):
    package: Package | None = None
    ranges: list[AffectedRange] = Field(default_factory=list)
    versions: list[str] = Field(default_factory=list)
    severity: list[Severity] = Field(default_factory=list)
    database_specific: dict[str, Any] = Field(default_factory=dict)
    ecosystem_specific: dict[str, Any] = Field(default_factory=dict)


class OSVRecord(OSVHit):
    aliases: list[Identifier] = Field(default_factory=list)
    summary: str | None = None
    details: str | None = None
    published: AwareDatetime | None = None
    withdrawn: AwareDatetime | None = None
    affected: list[Affected] = Field(default_factory=list)
    severity: list[Severity] = Field(default_factory=list)
    references: list[dict[str, str]] = Field(default_factory=list)
    database_specific: dict[str, Any] = Field(default_factory=dict)


def identifiers(record: OSVRecord) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {"osv": [record.id], "cve": [], "ghsa": [], "other": []}
    for alias in sorted(set(record.aliases) | {record.id}):
        if re.fullmatch(CVE_PATTERN, alias):
            result["cve"].append(alias)
        elif re.fullmatch(GHSA_PATTERN, alias):
            result["ghsa"].append(alias)
        elif alias != record.id:
            result["other"].append(alias)
    return result


def severity_label(value: Any) -> str | None:
    if isinstance(value, str):
        label = value.lower()
        if label == "moderate":
            return "medium"
        if label in {"critical", "high", "medium", "low", "none"}:
            return label
    return None


@dataclass(frozen=True)
class Match:
    advisory: OSVRecord
    snapshot: Snapshot
    ranges: list[dict[str, Any]]
    fixed: list[str]
    severity: str | None
    severity_data: list[dict[str, Any]]
    query: Snapshot | None = None


def intervals(affected_range: AffectedRange, version: Version) -> list[tuple[dict[str, Any], str | None]]:
    ecosystem = "npm" if isinstance(version, NpmVersion) else "PyPI"
    if affected_range.type == "GIT":
        raise ValueError("Commit ranges cannot be evaluated for installed versions.")
    if ecosystem == "PyPI" and affected_range.type != "ECOSYSTEM":
        raise ValueError("PyPI ranges must use PEP 440 ecosystem ordering.")
    events: list[tuple[Version | None, str, str]] = []
    unlimited = False
    for event in affected_range.events:
        if len(event) != 1:
            raise ValueError("Invalid OSV event.")
        kind, value = next(iter(event.items()))
        if kind not in {"introduced", "fixed", "last_affected", "limit"}:
            raise ValueError("Unknown OSV event.")
        if value == "*" and kind == "limit":
            unlimited = True
            continue
        # OSV zero is before all versions, including prereleases before 0.0.0.
        parsed = None if value == "0" and kind == "introduced" else parse_version(ecosystem, value)
        events.append((parsed, kind, value))
    # A fixed boundary is exclusive and a last-affected boundary is inclusive.
    boundary_order = {"fixed": 0, "introduced": 1, "last_affected": 2, "limit": 3}
    events.sort(key=lambda event: (event[0] is not None, event[0], boundary_order[event[1]]))
    if not events or not any(kind == "introduced" for _, kind, _ in events):
        raise ValueError("Missing introduced event.")
    limits = [event for event in events if event[1] == "limit" and event[0] is not None]
    # OSV considers a version within bounds when it is below any limit.
    ceiling = max(limits) if limits and not unlimited else None
    if ceiling and version >= ceiling[0]:
        return []
    matched: list[tuple[dict[str, Any], str | None]] = []
    start: tuple[Version | None, str] | None = None
    for point, kind, raw in events:
        if kind == "introduced":
            start = (point, raw)
        elif kind != "limit" and start is not None:
            if (start[0] is None or version >= start[0]) and (version < point or (kind == "last_affected" and version == point)):
                span = [{"introduced": start[1]}, {kind: raw}]
                if ceiling:
                    span.append({"limit": ceiling[2]})
                matched.append((
                    {"type": affected_range.type, "events": span},
                    raw if kind == "fixed" else None,
                ))
            start = None
    if start is not None and (start[0] is None or version >= start[0]):
        span = [{"introduced": start[1]}]
        if ceiling:
            span.append({"limit": ceiling[2]})
        matched.append(({"type": affected_range.type, "events": span}, None))
    return matched


def same_package(package: PackageKey, subject: Package | None) -> bool:
    if subject is None or subject.ecosystem != package.ecosystem:
        return False
    try:
        if canonical_name(subject.ecosystem, subject.name) != package.name:
            return False
        if subject.purl:
            identity = identity_from_purl(subject.purl, subject.name, None)
            return (
                identity.ecosystem.casefold() == package.ecosystem.casefold()
                and identity.name == package.name and identity.outcome in {"", "missing_version"}
            )
    except ValueError:
        return False
    return True


def explicit_version(package: PackageKey, versions: list[str]) -> bool:
    if package.ecosystem == "npm":
        return package.version in versions
    installed = parse_version(package.ecosystem, package.version)
    for raw in versions:
        try:
            if parse_version(package.ecosystem, raw) == installed:
                return True
        except ValueError:
            continue
    return False


def match_record(
    package: PackageKey, record: OSVRecord, snapshot: Snapshot, *, allow_npm_git_query: bool = False,
) -> Match | None:
    if record.withdrawn:
        return None
    version = parse_version(package.ecosystem, package.version)
    spans: list[dict[str, Any]] = []
    fixed: set[str] = set()
    matched = False
    label = severity_label(record.database_specific.get("severity"))
    severity_data = [entry.model_dump() for entry in record.severity]

    for affected in record.affected:
        if not same_package(package, affected.package):
            continue
        branch_matched = explicit_version(package, affected.versions)
        for affected_range in affected.ranges:
            try:
                relevant = intervals(affected_range, version)
            except ValueError:
                if allow_npm_git_query and package.ecosystem == "npm" and affected_range.type == "GIT":
                    # The exact query establishes the match when only commit ranges are available.
                    branch_matched = True
                continue
            for span, fixed_version in relevant:
                branch_matched = True
                spans.append(span)
                if fixed_version:
                    fixed.add(fixed_version)
        if branch_matched:
            matched = True
            label = severity_label(affected.database_specific.get("severity")) or label
            severity_data.extend(entry.model_dump() for entry in affected.severity)
    if not matched:
        raise SourceError("An OSV advisory did not confirm the queried package and version.")
    return Match(record, snapshot, spans, sorted(fixed, key=lambda raw: (parse_version(package.ecosystem, raw), raw)), label, severity_data)


def verified_fixed_versions(package: PackageKey, match: Match) -> list[str] | None:
    """Return explicitly fixed upgrades, or unknown when a range cannot be checked."""
    affected = [entry for entry in match.advisory.affected if same_package(package, entry.package)]
    installed = parse_version(package.ecosystem, package.version)
    try:
        for entry in affected:
            for span in entry.ranges:
                intervals(span, installed)
        verified = []
        for version in match.fixed:
            candidate = parse_version(package.ecosystem, version)
            candidate_key = PackageKey(package.name, version, package.ecosystem)
            if candidate > installed and not any(
                explicit_version(candidate_key, entry.versions) or any(intervals(span, candidate) for span in entry.ranges)
                for entry in affected
            ):
                verified.append(version)
        return verified
    except ValueError:
        return None


class OSV:
    def __init__(self, http: SourceHTTP, cache: ResponseCache) -> None:
        self.http = http
        self.cache = cache

    def lookup(
        self, packages: set[PackageKey], *, query_snapshots: dict[PackageKey, Snapshot] | None = None,
    ) -> tuple[dict[PackageKey, list[Match]], set[PackageKey]]:
        matches = {package: [] for package in packages}
        incomplete: set[PackageKey] = set()
        cached: dict[PackageKey, Snapshot] = {}
        missing: list[PackageKey] = []
        for package in sorted(packages):
            entry = self.cache.get(("osv-query", package))
            if entry is None:
                missing.append(package)
            else:
                cached[package] = entry
        for batch in batched(missing, 100):
            results, unfinished = self.query_batch(batch)
            cached.update(results)
            incomplete.update(unfinished)

        advisories: dict[tuple[str, datetime], tuple[OSVRecord, Snapshot] | None] = {}
        for package, entry in cached.items():
            for hit_raw in entry.payload:
                hit = OSVHit.model_validate(hit_raw)
                key = (hit.id, hit.modified)
                if key not in advisories:
                    try:
                        advisories[key] = self.detail(hit)
                    except SourceError as exc:
                        self.http.record("osv", str(exc))
                        advisories[key] = None
                detail = advisories[key]
                if detail is None:
                    incomplete.add(package)
                    continue
                try:
                    match = match_record(package, *detail, allow_npm_git_query=True)
                except SourceError as exc:
                    self.http.record("osv", str(exc))
                    incomplete.add(package)
                else:
                    if match is not None:
                        matches[package].append(replace(match, query=entry))
        if query_snapshots is not None:
            query_snapshots.update((key, value) for key, value in cached.items() if key not in incomplete)
        return matches, incomplete

    def query_batch(
        self, packages: tuple[PackageKey, ...]
    ) -> tuple[dict[PackageKey, Snapshot], set[PackageKey]]:
        pending = dict.fromkeys(packages, None)
        seen: dict[PackageKey, set[str]] = {package: set() for package in packages}
        hits: dict[PackageKey, dict[str, dict]] = {package: {} for package in packages}
        result: dict[PackageKey, Snapshot] = {}
        stopped: set[PackageKey] = set()
        last_retrieved: datetime | None = None
        for _ in range(20):
            queries = [
                {
                    "package": {"ecosystem": package.ecosystem, "name": package.name},
                    "version": package.version,
                    **({"page_token": token} if token else {}),
                }
                for package, token in pending.items()
            ]
            try:
                raw, timestamp = self.http.request(
                    "osv", "POST", f"{OSV_API}/querybatch", json={"queries": queries}
                )
                page = OSVBatch.model_validate(raw)
                if len(page.results) != len(queries):
                    raise SourceError("OSV batch response size did not match the query.")
                last_retrieved = timestamp
                next_pending = {}
                for package, response in zip(pending, page.results, strict=True):
                    for hit in response.vulns:
                        previous = hits[package].get(hit.id)
                        if previous is None or OSVHit.model_validate(previous).modified < hit.modified:
                            hits[package][hit.id] = hit.model_dump(mode="json")
                    if len(hits[package]) > 1000:
                        self.http.record("osv", "OSV hit limit reached for a package version.")
                        stopped.add(package)
                        result[package] = Snapshot.new(list(hits[package].values())[:1000], QUERY_TTL, timestamp)
                        continue
                    if token := response.next_page_token:
                        if token in seen[package]:
                            self.http.record("osv", "OSV returned a repeated page token.")
                            stopped.add(package)
                            if hits[package]:
                                result[package] = Snapshot.new(
                                    list(hits[package].values()), QUERY_TTL, timestamp
                                )
                            continue
                        seen[package].add(token)
                        next_pending[package] = token
                    else:
                        snapshot = Snapshot.new(list(hits[package].values()), QUERY_TTL, timestamp)
                        self.cache.put(("osv-query", package), snapshot)
                        result[package] = snapshot
                pending = next_pending
                if not pending:
                    return result, stopped
            except ValidationError:
                self.http.record("osv", "Invalid OSV batch response.")
                break
            except SourceError as exc:
                self.http.record("osv", str(exc))
                break
        else:
            self.http.record("osv", "OSV pagination limit reached.")
        if last_retrieved:
            for package in pending:
                if hits[package]:
                    result[package] = Snapshot.new(list(hits[package].values()), QUERY_TTL, last_retrieved)
        return result, stopped | set(pending)

    def detail(self, hit: OSVHit) -> tuple[OSVRecord, Snapshot]:
        key = ("osv-detail", hit.id, hit.modified)
        entry = self.cache.get(key)
        try:
            if entry is None:
                raw, timestamp = self.http.request(
                    "osv", "GET", f"{OSV_API}/vulns/{quote(hit.id, safe='')}"
                )
                record = OSVRecord.model_validate(raw)
                if record.id != hit.id or record.modified < hit.modified:
                    raise SourceError("OSV advisory identity or modification date did not match the batch result.")
                entry = Snapshot.new(raw, DETAIL_TTL, timestamp)
                self.cache.put(key, entry)
                return record, entry
            return OSVRecord.model_validate(entry.payload), entry
        except ValidationError as exc:
            raise SourceError("Invalid OSV advisory response.") from exc
