"""Read bounded dependency declarations as data, never as installed-version proof."""

from __future__ import annotations

import hashlib
import time
import tomllib
from pathlib import Path
from typing import Literal

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version
from pydantic import Field

from .findings import Diagnostic, Record

Side = Literal["older", "newer", "unknown"]


class Declaration(Record):
    specifier: str
    origin: str
    conditional: bool = False
    opaque: bool = False


class DependencyContext(Record):
    declarations: dict[str, tuple[Declaration, ...]] = Field(default_factory=dict)
    complete: bool = True

    def provenance(self, name: str) -> str:
        records = self.declarations.get(name, ())
        text = "; ".join(
            f"{record.specifier or 'unconstrained'} at {record.origin}"
            + (" (conditional)" if record.conditional else "")
            + (" (unresolved source)" if record.opaque else "")
            for record in records
        )
        return (text or "No supported declaration found") + "; installed version unverified"

    def side(self, name: str, boundary: str) -> Side:
        records = self.declarations.get(name, ())
        if not self.complete or not records or any(r.conditional or r.opaque for r in records):
            return "unknown"
        sides = {_specifier_side(r.specifier, Version(boundary)) for r in records}
        return sides.pop() if len(sides) == 1 else "unknown"


def _specifier_side(text: str, boundary: Version) -> Side:
    """Prove which side of a release boundary a constraint lies on, conservatively."""
    requirement = Requirement("dependency" + text)
    lower = Version("0")
    upper: Version | None = None
    upper_inclusive = False
    pins: list[Version] = []
    for spec in requirement.specifier:
        value = spec.version
        try:
            if spec.operator == "==" and not value.endswith(".*"):
                pins.append(Version(value))
                continue
            if spec.operator in {"==", "~="}:
                prefix = value[:-2] if value.endswith(".*") else value
                version = Version(prefix)
                if version.pre or version.dev is not None or version.local or version.epoch:
                    return "unknown"
                parts = list(version.release)
                if spec.operator == "~=":
                    parts = parts[:-1]
                if not parts:
                    return "unknown"
                parts[-1] += 1
                ceiling = Version(".".join(map(str, parts)))
                lower = max(lower, version)
                if upper is None or ceiling <= upper:
                    upper, upper_inclusive = ceiling, False
            elif spec.operator in {">=", ">"}:
                lower = max(lower, Version(value))
            elif spec.operator in {"<=", "<"}:
                ceiling = Version(value)
                if upper is None or ceiling < upper:
                    upper, upper_inclusive = ceiling, spec.operator == "<="
                elif ceiling == upper and spec.operator == "<":
                    upper_inclusive = False
            elif spec.operator != "!=":
                return "unknown"
        except InvalidVersion:
            return "unknown"
    if pins:
        if len(set(pins)) != 1 or pins[0] not in requirement.specifier:
            return "unknown"
        if pins[0].is_prerelease or pins[0].is_devrelease:
            return "unknown"
        return "newer" if pins[0] >= boundary else "older"
    if upper is not None and (lower > upper or (lower == upper and not upper_inclusive)):
        return "unknown"
    if lower >= boundary:
        return "newer"
    if upper is not None and (upper < boundary or (upper == boundary and not upper_inclusive)):
        return "older"
    return "unknown"


def collect_dependencies(
    root: Path, max_bytes: int, deadline: float
) -> tuple[DependencyContext, list[Diagnostic], dict[str, str]]:
    from .ingest import _read

    declarations: dict[str, tuple[Declaration, ...]] = {}
    diagnostics: list[Diagnostic] = []
    hashes: dict[str, str] = {}
    complete = True

    def issue(file: str, *, unreadable: bool = False) -> None:
        nonlocal complete
        complete = False
        diagnostics.append(
            Diagnostic(
                code="dependency_context_incomplete",
                message="Dependency declarations could not be fully modeled; versions stay uncertain.",
                file=file,
                affects_completion=unreadable,
            )
        )

    def add(text: str, origin: str, optional: bool = False) -> None:
        try:
            requirement = Requirement(text)
        except InvalidRequirement:
            issue(origin)
            return
        name = canonicalize_name(requirement.name)
        if name not in {"pyyaml", "torch"}:
            return
        record = Declaration(
            specifier=str(requirement.specifier),
            origin=origin,
            conditional=optional or requirement.marker is not None,
            opaque=requirement.url is not None,
        )
        declarations[name] = declarations.get(name, ()) + (record,)

    for filename in ("pyproject.toml", "requirements.txt"):
        path = root / filename
        if not path.exists() and not path.is_symlink():
            continue
        if time.monotonic() >= deadline:
            issue(filename, unreadable=True)
            break
        try:
            content = _read(path, root, min(max_bytes, 64_000))
            hashes[filename] = hashlib.sha256(content).hexdigest()
            if filename == "pyproject.toml":
                data = tomllib.loads(content.decode("utf-8"))
                project = data.get("project", {})
                if not isinstance(project, dict):
                    raise ValueError("invalid project metadata")
                dynamic = project.get("dynamic", [])
                if not isinstance(dynamic, list) or any(not isinstance(s, str) for s in dynamic):
                    raise ValueError("invalid dynamic metadata")
                if "dependencies" in dynamic:
                    issue(filename)
                groups = [(project.get("dependencies", []), "project.dependencies", False)]
                extras = project.get("optional-dependencies", {})
                if not isinstance(extras, dict):
                    raise ValueError("invalid optional dependencies")
                groups.extend(
                    (items, f"project.optional-dependencies.{name}", True)
                    for name, items in extras.items()
                )
                for items, origin, optional in groups:
                    if not isinstance(items, list) or any(not isinstance(s, str) for s in items):
                        raise ValueError("invalid dependencies")
                    for item in items:
                        add(item, f"{filename}:{origin}", optional)
            else:
                for line, text in enumerate(content.decode("utf-8-sig").splitlines(), 1):
                    text = text.split(" #", 1)[0].strip()
                    if text and not text.startswith("#"):
                        add(text, f"{filename}:{line}")
        except (OSError, ValueError, UnicodeError, RecursionError):
            issue(filename, unreadable=True)
    return DependencyContext(declarations=declarations, complete=complete), diagnostics, hashes
