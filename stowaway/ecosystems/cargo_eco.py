"""Cargo ecosystem parser: Cargo.toml, Cargo.lock, and static analysis of
build.rs — Cargo's install/build-time execution vector."""

from __future__ import annotations

import tomllib
from pathlib import Path

from stowaway.core.corpus import normalize_name
from stowaway.core.models import InstallScript, LockedPackage, PackageRef, ScanContext
from stowaway.ecosystems.base import (
    MAX_SCRIPT_BYTES,
    Ecosystem,
    malformed_finding,
    read_text_capped,
    rel,
)

_DEP_SECTIONS = ("dependencies", "dev-dependencies", "build-dependencies")


class CargoEcosystem(Ecosystem):
    name = "cargo"
    manifest_names = ("Cargo.toml",)

    def __init__(self) -> None:
        self._build_rs_paths: list[tuple[Path, PackageRef]] = []

    def discover(self, root: Path, files: list[Path]) -> list[Path]:
        return [f for f in files if f.name == "Cargo.toml"]

    def discover_lockfiles(self, root: Path, files: list[Path]) -> list[Path]:
        return [f for f in files if f.name == "Cargo.lock"]

    def parse_manifest(self, path: Path, ctx: ScanContext) -> None:
        text = read_text_capped(path, ctx)
        if text is None:
            return
        manifest_rel = rel(path, ctx)
        try:
            data = tomllib.loads(text)
        except (tomllib.TOMLDecodeError, RecursionError) as exc:
            ctx.findings.append(malformed_finding(ctx, path, str(exc)))
            return

        own_name = ""
        package = data.get("package")
        if isinstance(package, dict):
            own_name = str(package.get("name", ""))
        own_ref = PackageRef(
            name=own_name or manifest_rel,
            normalized=normalize_name(own_name or manifest_rel, "cargo"),
            ecosystem="cargo",
            declared_in=manifest_rel,
        )

        for section in _DEP_SECTIONS:
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            for name, spec in sorted(deps.items()):
                version = ""
                if isinstance(spec, str):
                    version = spec
                elif isinstance(spec, dict):
                    version = str(spec.get("version", ""))
                    if "path" in spec:
                        continue  # local path dependency: not a registry package
                ctx.declared.append(
                    PackageRef(
                        name=name,
                        normalized=normalize_name(name, "cargo"),
                        ecosystem="cargo",
                        version=version,
                        declared_in=manifest_rel,
                    )
                )

        # Queue build.rs (explicit `build = "..."` or the conventional file).
        build_file = "build.rs"
        if isinstance(package, dict) and isinstance(package.get("build"), str):
            build_file = package["build"]
        build_path = path.parent / build_file
        try:
            exists = build_path.is_file()
        except OSError:
            exists = False
        if exists:
            self._build_rs_paths.append((build_path, own_ref))

    def parse_lockfile(self, path: Path, ctx: ScanContext) -> None:
        text = read_text_capped(path, ctx)
        if text is None:
            return
        try:
            data = tomllib.loads(text)
        except (tomllib.TOMLDecodeError, RecursionError) as exc:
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
                ctx.locked.append(
                    LockedPackage(
                        ref=PackageRef(
                            name=name,
                            normalized=normalize_name(name, "cargo"),
                            ecosystem="cargo",
                            version=str(pkg.get("version", "")),
                            declared_in=lock_rel,
                            resolved_from=str(pkg.get("source", "")),
                        ),
                        integrity=str(pkg.get("checksum", "")),
                        registry_url=str(pkg.get("source", "")),
                        lockfile_path=lock_rel,
                        line=line_of(name),
                        depth=1,
                    )
                )

    def iter_install_scripts(self, ctx: ScanContext) -> None:
        for build_path, own_ref in self._build_rs_paths:
            source = read_text_capped(build_path, ctx)
            if source is None:
                continue
            ctx.install_scripts.append(
                InstallScript(
                    ecosystem="cargo",
                    package=own_ref,
                    file_path=rel(build_path, ctx),
                    source=source[:MAX_SCRIPT_BYTES],
                    language="rust",
                    origin="build.rs",
                )
            )
        self._build_rs_paths.clear()
