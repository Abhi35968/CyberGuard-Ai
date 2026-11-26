from dataclasses import dataclass
import re
from typing import Mapping, Protocol

from packageurl import PackageURL
from packaging.utils import canonicalize_name
from packaging.version import Version as PythonVersion
from semver import Version as NpmVersion

OSV_ECOSYSTEMS = {"npm": "npm", "pypi": "PyPI"}
Version = NpmVersion | PythonVersion


@dataclass(frozen=True, order=True)
class PackageKey:
    name: str
    version: str
    ecosystem: str = "npm"


class ComponentIdentityFields(Protocol):
    name: str
    original_name: str | None
    version: str | None
    purl: str | None
    ecosystem: str | None


@dataclass(frozen=True)
class PackageIdentity:
    ecosystem: str
    name: str
    original_name: str
    purl: str
    version: str | None
    namespace: str | None
    qualifiers: Mapping[str, str]
    outcome: str

    @property
    def key(self) -> PackageKey | None:
        if self.outcome or self.version is None:
            return None
        return PackageKey(self.name, self.version, OSV_ECOSYSTEMS[self.ecosystem])


def parse_version(ecosystem: str, value: str) -> Version:
    if len(value) > 256:
        raise ValueError("Version exceeds the supported length.")
    if ecosystem == "npm":
        try:
            return NpmVersion.parse(value)
        except ValueError as exc:
            raise ValueError("An exact npm SemVer is required.") from exc
    if ecosystem == "PyPI":
        try:
            return PythonVersion(value)
        except ValueError as exc:
            raise ValueError("An exact PyPI PEP 440 version is required.") from exc
    raise ValueError("Unsupported version ecosystem.")


def canonical_name(ecosystem: str, name: str) -> str:
    if ecosystem == "npm":
        if len(name) > 214 or not re.fullmatch(r"(?:@[A-Za-z0-9._~-]+/)?[A-Za-z0-9._~-]+", name):
            raise ValueError("Invalid npm package name.")
        # Preserve the registry spelling, including historical uppercase names.
        return name
    if ecosystem == "PyPI":
        return canonicalize_name(name, validate=True)
    raise ValueError("Unsupported package ecosystem.")


def identity_from_purl(purl: str, original_name: str, declared_version: str | None) -> PackageIdentity:
    try:
        parsed = PackageURL.from_string(purl)
    except ValueError as exc:
        raise ValueError("Invalid package URL.") from exc
    if any("\x00" in field for field in (parsed.name, parsed.namespace or "", parsed.version or "")):
        raise ValueError("Package URL contains a null character.")
    if len(parsed.type) > 80:
        raise ValueError("A package URL ecosystem exceeds 80 characters.")
    version = parsed.version or declared_version
    name = f"{parsed.namespace}/{parsed.name}" if parsed.namespace else parsed.name
    outcome = ""
    ecosystem = OSV_ECOSYSTEMS.get(parsed.type)
    if ecosystem is None:
        return PackageIdentity(
            parsed.type, name, original_name, parsed.to_string(), version, parsed.namespace,
            parsed.qualifiers or {}, "unsupported_ecosystem",
        )
    name = canonical_name(ecosystem, name)
    if version is not None:
        installed = parse_version(ecosystem, version)
        if parsed.version and declared_version:
            declared = parse_version(ecosystem, declared_version)
            equal = declared_version == parsed.version if ecosystem == "npm" else declared == installed
            if not equal:
                raise ValueError("Version conflicts with the package URL.")
    else:
        outcome = "missing_version"
    if parsed.qualifiers or parsed.subpath:
        # Alternate repositories and source artifacts have no established public registry identity.
        outcome = outcome or "unsupported_package_identity"
    if ecosystem == "PyPI":
        parsed = PackageURL(type=parsed.type, name=name, version=parsed.version,
                            qualifiers=parsed.qualifiers, subpath=parsed.subpath)
    return PackageIdentity(
        parsed.type, name, original_name, parsed.to_string(), version, parsed.namespace,
        parsed.qualifiers or {}, outcome,
    )


def component_identity(component: ComponentIdentityFields) -> tuple[PackageKey | None, str]:
    if not component.purl:
        return None, "missing_identity"
    try:
        identity = identity_from_purl(component.purl, component.original_name or component.name, component.version)
    except ValueError:
        return None, "invalid_version" if component.version and component.ecosystem in OSV_ECOSYSTEMS else "missing_identity"
    if component.ecosystem is not None and component.ecosystem != identity.ecosystem:
        return None, "missing_identity"
    return identity.key, identity.outcome
