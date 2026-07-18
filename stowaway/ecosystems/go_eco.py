"""Go ecosystem parser: go.mod (requires) and go.sum (hash entries).

Go has no arbitrary install hooks (`go get` does not execute module code), so
behavioral rules are largely N/A here — an honest scope statement, not a gap.
The rules that do apply: typosquatting on module paths, dependency confusion,
and go.sum integrity/drift.
"""

from __future__ import annotations

import re
from pathlib import Path

from stowaway.core.corpus import normalize_name
from stowaway.core.models import LockedPackage, PackageRef, ScanContext
from stowaway.ecosystems.base import Ecosystem, malformed_finding, read_text_capped, rel

_REQUIRE_LINE_RE = re.compile(
    r"^\s*(?P<path>[A-Za-z0-9][\w.\-/~]*(?:\.[a-z]{2,})[\w.\-/]*)\s+(?P<version>v[\w.\-+]+)"
)
_GOSUM_LINE_RE = re.compile(
    r"^(?P<path>\S+)\s+(?P<version>v\S+)\s+(?P<hash>h1:[A-Za-z0-9+/=]+)$"
)


class GoEcosystem(Ecosystem):
    name = "go"
    manifest_names = ("go.mod",)

    def discover(self, root: Path, files: list[Path]) -> list[Path]:
        return [f for f in files if f.name == "go.mod"]

    def discover_lockfiles(self, root: Path, files: list[Path]) -> list[Path]:
        return [f for f in files if f.name == "go.sum"]

    def parse_manifest(self, path: Path, ctx: ScanContext) -> None:
        text = read_text_capped(path, ctx)
        if text is None:
            return
        manifest_rel = rel(path, ctx)
        in_require_block = False
        saw_module_or_require = False
        for line_no, raw in enumerate(text.splitlines(), start=1):
            line = raw.split("//", 1)[0].strip()
            if not line:
                continue
            if line.startswith(("module ", "go ", "toolchain ")):
                saw_module_or_require = True
                continue
            if line.startswith("require ("):
                in_require_block = True
                saw_module_or_require = True
                continue
            if in_require_block and line == ")":
                in_require_block = False
                continue
            candidate = line
            if line.startswith("require "):
                candidate = line[len("require ") :]
                saw_module_or_require = True
            elif not in_require_block:
                continue
            m = _REQUIRE_LINE_RE.match(candidate)
            if m:
                mod_path = m.group("path")
                ctx.declared.append(
                    PackageRef(
                        name=mod_path,
                        normalized=normalize_name(mod_path, "go"),
                        ecosystem="go",
                        version=m.group("version"),
                        declared_in=manifest_rel,
                    )
                )
        if not saw_module_or_require:
            ctx.findings.append(
                malformed_finding(ctx, path, "no module/require directives found")
            )

    def parse_lockfile(self, path: Path, ctx: ScanContext) -> None:
        text = read_text_capped(path, ctx)
        if text is None:
            return
        lock_rel = rel(path, ctx)
        for line_no, raw in enumerate(text.splitlines(), start=1):
            line = raw.strip()
            if not line:
                continue
            m = _GOSUM_LINE_RE.match(line)
            if not m:
                ctx.findings.append(
                    malformed_finding(
                        ctx, path, f"malformed go.sum line {line_no}: {line[:80]!r}"
                    )
                )
                continue
            mod_path = m.group("path")
            version = m.group("version").removesuffix("/go.mod")
            ctx.locked.append(
                LockedPackage(
                    ref=PackageRef(
                        name=mod_path,
                        normalized=normalize_name(mod_path, "go"),
                        ecosystem="go",
                        version=version,
                        declared_in=lock_rel,
                    ),
                    integrity=m.group("hash"),
                    lockfile_path=lock_rel,
                    line=line_no,
                    depth=1,
                )
            )

    def iter_install_scripts(self, ctx: ScanContext) -> None:
        # Documented N/A: `go get`/`go build` of a dependency does not run
        # arbitrary module install hooks. (cgo and go:generate run at *build*
        # time in the consumer's own invocation and are out of scan scope.)
        return
