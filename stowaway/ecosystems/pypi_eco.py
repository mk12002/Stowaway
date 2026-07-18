"""PyPI ecosystem parser: requirements.txt, pyproject.toml, poetry.lock, and
static (AST) analysis of setup.py — the classic PyPI install-time vector.

setup.py is parsed with `ast`, never imported or executed.
"""

from __future__ import annotations

import ast
import re
import tomllib
from pathlib import Path

from stowaway.core.corpus import normalize_name
from stowaway.core.models import (
    Confidence,
    Evidence,
    Finding,
    InstallScript,
    LockedPackage,
    PackageRef,
    ScanContext,
    Severity,
)
from stowaway.ecosystems.base import (
    MAX_SCRIPT_BYTES,
    Ecosystem,
    malformed_finding,
    read_text_capped,
    rel,
)

_REQ_LINE_RE = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?P<spec>[=<>!~].*)?$"
)
# PEP 508-ish "name [extras] specifier" from pyproject dependency strings.
_PEP508_RE = re.compile(r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)")


class PypiEcosystem(Ecosystem):
    name = "pypi"
    manifest_names = ("requirements.txt", "pyproject.toml", "setup.py")

    def __init__(self) -> None:
        self._setup_py_paths: list[Path] = []

    # -- discovery ----------------------------------------------------------

    def discover(self, root: Path, files: list[Path]) -> list[Path]:
        out = []
        for f in files:
            if f.name in ("requirements.txt", "pyproject.toml", "setup.py"):
                out.append(f)
            elif f.name.startswith("requirements") and f.suffix == ".txt":
                out.append(f)  # requirements-dev.txt etc.
        return out

    def discover_lockfiles(self, root: Path, files: list[Path]) -> list[Path]:
        return [f for f in files if f.name == "poetry.lock"]

    # -- manifests ----------------------------------------------------------

    def parse_manifest(self, path: Path, ctx: ScanContext) -> None:
        if path.name == "setup.py":
            self._setup_py_paths.append(path)
            return
        if path.name == "pyproject.toml":
            self._parse_pyproject(path, ctx)
        else:
            self._parse_requirements(path, ctx)

    def _parse_requirements(self, path: Path, ctx: ScanContext) -> None:
        text = read_text_capped(path, ctx)
        if text is None:
            return
        manifest_rel = rel(path, ctx)
        for line_no, raw in enumerate(text.splitlines(), start=1):
            line = raw.split("#", 1)[0].strip()
            if not line or line.startswith(("-", "--")):
                continue  # options, -r includes, editable installs
            if line.startswith(("git+", "http://", "https://", "file:")):
                continue  # direct URLs: no name to squat-check reliably
            m = _REQ_LINE_RE.match(line)
            if not m:
                continue
            ctx.declared.append(
                PackageRef(
                    name=m.group("name"),
                    normalized=normalize_name(m.group("name"), "pypi"),
                    ecosystem="pypi",
                    version=(m.group("spec") or "").strip(),
                    declared_in=manifest_rel,
                )
            )

    def _parse_pyproject(self, path: Path, ctx: ScanContext) -> None:
        text = read_text_capped(path, ctx)
        if text is None:
            return
        manifest_rel = rel(path, ctx)
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            ctx.findings.append(malformed_finding(ctx, path, str(exc)))
            return

        dep_strings: list[str] = []
        project = data.get("project", {})
        if isinstance(project, dict):
            deps = project.get("dependencies", [])
            if isinstance(deps, list):
                dep_strings.extend(str(d) for d in deps)
            opt = project.get("optional-dependencies", {})
            if isinstance(opt, dict):
                for group in sorted(opt):
                    if isinstance(opt[group], list):
                        dep_strings.extend(str(d) for d in opt[group])
        poetry = data.get("tool", {}).get("poetry", {}) if isinstance(data.get("tool"), dict) else {}
        if isinstance(poetry, dict):
            pdeps = poetry.get("dependencies", {})
            if isinstance(pdeps, dict):
                for name, spec in sorted(pdeps.items()):
                    if name.lower() == "python":
                        continue
                    version = spec if isinstance(spec, str) else str(spec.get("version", "")) if isinstance(spec, dict) else ""
                    ctx.declared.append(
                        PackageRef(
                            name=name,
                            normalized=normalize_name(name, "pypi"),
                            ecosystem="pypi",
                            version=version,
                            declared_in=manifest_rel,
                        )
                    )
        for dep in dep_strings:
            m = _PEP508_RE.match(dep)
            if m:
                ctx.declared.append(
                    PackageRef(
                        name=m.group("name"),
                        normalized=normalize_name(m.group("name"), "pypi"),
                        ecosystem="pypi",
                        version=dep[m.end() :].strip(),
                        declared_in=manifest_rel,
                    )
                )

    # -- lockfile -----------------------------------------------------------

    def parse_lockfile(self, path: Path, ctx: ScanContext) -> None:
        text = read_text_capped(path, ctx)
        if text is None:
            return
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            ctx.findings.append(malformed_finding(ctx, path, str(exc)))
            return
        lock_rel = rel(path, ctx)
        lines = text.splitlines()

        def line_of(name: str) -> int:
            needle = f'name = "{name}"'
            for i, ln in enumerate(lines, start=1):
                if needle in ln:
                    return i
            return 0

        packages = data.get("package", [])
        if isinstance(packages, list):
            for pkg in packages:
                if not isinstance(pkg, dict) or "name" not in pkg:
                    continue
                name = str(pkg["name"])
                files = pkg.get("files", [])
                integrity = ""
                if isinstance(files, list) and files:
                    first = files[0]
                    if isinstance(first, dict):
                        integrity = str(first.get("hash", ""))
                source = pkg.get("source", {})
                registry_url = ""
                if isinstance(source, dict):
                    registry_url = str(source.get("url", ""))
                ctx.locked.append(
                    LockedPackage(
                        ref=PackageRef(
                            name=name,
                            normalized=normalize_name(name, "pypi"),
                            ecosystem="pypi",
                            version=str(pkg.get("version", "")),
                            declared_in=lock_rel,
                            resolved_from=registry_url,
                        ),
                        integrity=integrity,
                        registry_url=registry_url,
                        lockfile_path=lock_rel,
                        line=line_of(name),
                        depth=1,
                    )
                )

    # -- install scripts (setup.py static analysis) --------------------------

    def iter_install_scripts(self, ctx: ScanContext) -> None:
        for path in self._setup_py_paths:
            self._analyze_setup_py(path, ctx)
        self._setup_py_paths.clear()

    def _analyze_setup_py(self, path: Path, ctx: ScanContext) -> None:
        source = read_text_capped(path, ctx)
        if source is None:
            return
        file_rel = rel(path, ctx)
        pkg = PackageRef(
            name=f"<setup.py:{path.parent.name}>",
            normalized=f"<setup-py:{normalize_name(path.parent.name, 'pypi')}>",
            ecosystem="pypi",
            declared_in=file_rel,
        )
        # The whole setup.py body runs at install time: hand it to the
        # behavior rules as an install script.
        ctx.install_scripts.append(
            InstallScript(
                ecosystem="pypi",
                package=pkg,
                file_path=file_rel,
                source=source[:MAX_SCRIPT_BYTES],
                language="python",
                origin="setup.py",
            )
        )
        # AST pass: custom cmdclass / install-command overrides. An AST match
        # is structural, so it carries higher confidence than any regex.
        try:
            tree = ast.parse(source)
        except SyntaxError as exc:
            ctx.findings.append(malformed_finding(ctx, path, f"setup.py syntax error: {exc.msg}"))
            return
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func_name = ""
                if isinstance(node.func, ast.Name):
                    func_name = node.func.id
                elif isinstance(node.func, ast.Attribute):
                    func_name = node.func.attr
                if func_name != "setup":
                    continue
                for kw in node.keywords:
                    if kw.arg == "cmdclass":
                        ctx.findings.append(
                            Finding(
                                rule_id="R3-CMD",
                                package=pkg,
                                evidence=Evidence(
                                    file_path=file_rel,
                                    line=kw.value.lineno,
                                    snippet=ast.get_source_segment(source, kw.value)[:200]
                                    if ast.get_source_segment(source, kw.value)
                                    else "cmdclass=...",
                                ),
                                confidence=Confidence.HIGH,
                                severity=Severity.MEDIUM,
                                message=(
                                    "setup.py overrides install commands via "
                                    "cmdclass; custom code will run at install time"
                                ),
                                remediation=(
                                    "Read the custom command classes before "
                                    "installing; prefer wheels (which skip "
                                    "setup.py execution) where possible."
                                ),
                            )
                        )
        # Also parse declared install_requires as dependencies when visible.
        for node in ast.walk(tree):
            if isinstance(node, ast.keyword) and node.arg == "install_requires":
                if isinstance(node.value, (ast.List, ast.Tuple)):
                    for elt in node.value.elts:
                        if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                            m = _PEP508_RE.match(elt.value)
                            if m:
                                ctx.declared.append(
                                    PackageRef(
                                        name=m.group("name"),
                                        normalized=normalize_name(m.group("name"), "pypi"),
                                        ecosystem="pypi",
                                        version=elt.value[m.end() :].strip(),
                                        declared_in=file_rel,
                                    )
                                )
