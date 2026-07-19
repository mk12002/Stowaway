"""npm ecosystem parser: package.json, package-lock.json / yarn.lock /
pnpm-lock.yaml, and install lifecycle hooks (plus JS files they invoke).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from stowaway.core.corpus import normalize_name
from stowaway.core.models import InstallScript, LockedPackage, PackageRef, ScanContext
from stowaway.ecosystems.base import (
    MAX_SCRIPT_BYTES,
    Ecosystem,
    malformed_finding,
    read_text_capped,
    rel,
    resolve_within_root,
)

_HOOKS = ("preinstall", "install", "postinstall", "prepare")

# `node scripts/setup.js` / `node ./x.js` inside a hook command line.
_NODE_INVOKE_RE = re.compile(r"\bnode\s+(?:--[\w-]+\s+)*([\w@./\\-]+\.[cm]?js)\b")

_DEP_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies")


class NpmEcosystem(Ecosystem):
    name = "npm"
    manifest_names = ("package.json",)

    def __init__(self) -> None:
        # (manifest_path, hook_name, command, package) queued for script extraction
        self._pending_hooks: list[tuple[Path, str, str, PackageRef, int]] = []

    # -- discovery ----------------------------------------------------------

    def discover(self, root: Path, files: list[Path]) -> list[Path]:
        return [f for f in files if f.name == "package.json"]

    def discover_lockfiles(self, root: Path, files: list[Path]) -> list[Path]:
        return [
            f
            for f in files
            if f.name in ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml")
        ]

    # -- manifest -----------------------------------------------------------

    def parse_manifest(self, path: Path, ctx: ScanContext) -> None:
        text = read_text_capped(path, ctx)
        if text is None:
            return
        try:
            data = json.loads(text)
            if not isinstance(data, dict):
                raise ValueError("top level is not an object")
        except (json.JSONDecodeError, ValueError, RecursionError) as exc:
            ctx.findings.append(malformed_finding(ctx, path, str(exc)))
            return

        manifest_rel = rel(path, ctx)
        own_name = str(data.get("name", "")) or manifest_rel
        own_ref = PackageRef(
            name=own_name,
            normalized=normalize_name(own_name, "npm"),
            ecosystem="npm",
            declared_in=manifest_rel,
        )

        for section in _DEP_SECTIONS:
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            for dep_name, dep_range in sorted(deps.items()):
                ctx.declared.append(
                    PackageRef(
                        name=str(dep_name),
                        normalized=normalize_name(str(dep_name), "npm"),
                        ecosystem="npm",
                        version=str(dep_range),
                        declared_in=manifest_rel,
                    )
                )

        scripts = data.get("scripts")
        if isinstance(scripts, dict):
            # Best-effort line numbers for hooks inside the manifest text.
            lines = text.splitlines()
            for hook in _HOOKS:
                cmd = scripts.get(hook)
                if isinstance(cmd, str) and cmd.strip():
                    line_no = 0
                    needle = f'"{hook}"'
                    for i, ln in enumerate(lines, start=1):
                        if needle in ln:
                            line_no = i
                            break
                    self._pending_hooks.append((path, hook, cmd, own_ref, line_no))

    # -- lockfiles ----------------------------------------------------------

    def parse_lockfile(self, path: Path, ctx: ScanContext) -> None:
        if path.name in ("package-lock.json", "npm-shrinkwrap.json"):
            self._parse_package_lock(path, ctx)
        elif path.name == "yarn.lock":
            self._parse_yarn_lock(path, ctx)
        elif path.name == "pnpm-lock.yaml":
            self._parse_pnpm_lock(path, ctx)

    def _parse_package_lock(self, path: Path, ctx: ScanContext) -> None:
        text = read_text_capped(path, ctx)
        if text is None:
            return
        try:
            data = json.loads(text)
            if not isinstance(data, dict):
                raise ValueError("top level is not an object")
        except (json.JSONDecodeError, ValueError, RecursionError) as exc:
            ctx.findings.append(malformed_finding(ctx, path, str(exc)))
            return
        lock_rel = rel(path, ctx)
        lines = text.splitlines()

        def line_of(name: str) -> int:
            needle = f"{name}"
            for i, ln in enumerate(lines, start=1):
                if needle in ln and '"' in ln:
                    return i
            return 0

        packages = data.get("packages")
        if isinstance(packages, dict):  # lockfileVersion 2/3
            for pkg_path, meta in sorted(packages.items()):
                if not pkg_path or not isinstance(meta, dict):
                    continue  # "" is the root project entry
                name = meta.get("name") or pkg_path.split("node_modules/")[-1]
                depth = pkg_path.count("node_modules/")
                self._add_locked(ctx, name, meta, lock_rel, line_of(name.split("/")[-1]), depth)
        deps = data.get("dependencies")
        if isinstance(deps, dict) and not isinstance(packages, dict):  # v1
            for name, meta in sorted(deps.items()):
                if isinstance(meta, dict):
                    self._add_locked(ctx, name, meta, lock_rel, line_of(name), 1)

    def _add_locked(
        self,
        ctx: ScanContext,
        name: str,
        meta: dict,
        lock_rel: str,
        line: int,
        depth: int,
    ) -> None:
        ctx.locked.append(
            LockedPackage(
                ref=PackageRef(
                    name=str(name),
                    normalized=normalize_name(str(name), "npm"),
                    ecosystem="npm",
                    version=str(meta.get("version", "")),
                    declared_in=lock_rel,
                    resolved_from=str(meta.get("resolved", "")),
                ),
                integrity=str(meta.get("integrity", "")),
                registry_url=str(meta.get("resolved", "")),
                lockfile_path=lock_rel,
                line=line,
                depth=depth,
            )
        )

    _YARN_HEADER_RE = re.compile(r'^"?(@?[^@"\s,]+)@', re.MULTILINE)

    def _parse_yarn_lock(self, path: Path, ctx: ScanContext) -> None:
        """Minimal line-oriented yarn.lock v1 parser (regex; no YAML dep)."""
        text = read_text_capped(path, ctx)
        if text is None:
            return
        lock_rel = rel(path, ctx)
        current: str | None = None
        version = ""
        resolved = ""
        integrity = ""
        line_no = 0

        def flush() -> None:
            if current:
                ctx.locked.append(
                    LockedPackage(
                        ref=PackageRef(
                            name=current,
                            normalized=normalize_name(current, "npm"),
                            ecosystem="npm",
                            version=version,
                            declared_in=lock_rel,
                            resolved_from=resolved,
                        ),
                        integrity=integrity,
                        registry_url=resolved,
                        lockfile_path=lock_rel,
                        line=line_no,
                        depth=1,
                    )
                )

        for i, ln in enumerate(text.splitlines(), start=1):
            if ln and not ln.startswith((" ", "\t", "#")):
                flush()
                m = self._YARN_HEADER_RE.match(ln.strip())
                current = m.group(1) if m else None
                version = resolved = integrity = ""
                line_no = i
            elif ln.strip().startswith("version"):
                version = ln.split(None, 1)[-1].strip().strip('"')
            elif ln.strip().startswith("resolved"):
                resolved = ln.split(None, 1)[-1].strip().strip('"')
            elif ln.strip().startswith("integrity"):
                integrity = ln.split(None, 1)[-1].strip().strip('"')
        flush()

    _PNPM_RESOLUTION_RE = re.compile(
        r"^\s+/(?P<name>@?[^@\s]+)@(?P<version>[^:\s(]+)", re.MULTILINE
    )
    _PNPM_TARBALL_RE = re.compile(r"tarball:\s*(?P<url>\S+)")

    def _parse_pnpm_lock(self, path: Path, ctx: ScanContext) -> None:
        """pnpm-lock.yaml is YAML; with a stdlib-only policy we extract the
        package@version keys and any explicit tarball URLs with a conservative
        regex and record a warning that coverage is partial."""
        text = read_text_capped(path, ctx)
        if text is None:
            return
        lock_rel = rel(path, ctx)
        ctx.warnings.append(
            f"{lock_rel}: pnpm-lock.yaml support is partial (names/versions/"
            "tarball URLs only; integrity checks limited)"
        )
        for m in self._PNPM_RESOLUTION_RE.finditer(text):
            name = m.group("name")
            line = text[: m.start()].count("\n") + 1
            ctx.locked.append(
                LockedPackage(
                    ref=PackageRef(
                        name=name,
                        normalized=normalize_name(name, "npm"),
                        ecosystem="npm",
                        version=m.group("version"),
                        declared_in=lock_rel,
                    ),
                    lockfile_path=lock_rel,
                    line=line,
                    depth=1,
                )
            )

    # -- install scripts ----------------------------------------------------

    def iter_install_scripts(self, ctx: ScanContext) -> None:
        for manifest_path, hook, cmd, own_ref, line_no in self._pending_hooks:
            manifest_rel = rel(manifest_path, ctx)
            ctx.install_scripts.append(
                InstallScript(
                    ecosystem="npm",
                    package=own_ref,
                    file_path=manifest_rel,
                    source=cmd,
                    language="shell",
                    origin=hook,
                    line_offset=line_no,
                )
            )
            # Follow `node <file>.js` one level: indirection is the common
            # way real install-time payloads hide from grep-the-manifest.
            # SECURITY: the invoked path is attacker-controlled (it comes from
            # an untrusted package.json), so confine it to the scan root before
            # touching the filesystem — otherwise `node ../../etc/secret`
            # would read a file outside the scanned tree into the report.
            for m in _NODE_INVOKE_RE.finditer(cmd):
                js_rel_path = m.group(1).replace("\\", "/")
                candidate = manifest_path.parent / js_rel_path
                js_path = resolve_within_root(candidate, ctx)
                if js_path is None:
                    ctx.warnings.append(
                        f"{manifest_rel}: install hook references "
                        f"'{js_rel_path}' outside the project — not followed"
                    )
                    continue
                try:
                    inside = js_path.is_file()
                except OSError:
                    inside = False
                if not inside:
                    continue
                source = read_text_capped(js_path, ctx)
                if source is None:
                    continue
                ctx.install_scripts.append(
                    InstallScript(
                        ecosystem="npm",
                        package=own_ref,
                        file_path=rel(js_path, ctx),
                        source=source[:MAX_SCRIPT_BYTES],
                        language="js",
                        origin=f"{hook} -> {js_rel_path}",
                    )
                )
        self._pending_hooks.clear()
