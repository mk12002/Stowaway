"""Ecosystem ABC. Parsers turn one project directory into a ScanContext.

Parser hardening stance (see THREAT_MODEL.md): every input file is untrusted.
Parsers never execute anything, cap file sizes, and degrade gracefully —
a malformed manifest is itself worth a LOW finding, never a crash.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from stowaway.core.models import (
    Confidence,
    Evidence,
    Finding,
    PackageRef,
    ScanContext,
    Severity,
)

# Files larger than this are skipped with a warning (defense against
# pathological inputs; legitimate manifests are far smaller).
MAX_FILE_BYTES = 20 * 1024 * 1024  # 20 MiB
# Install scripts larger than this are truncated for analysis.
MAX_SCRIPT_BYTES = 1 * 1024 * 1024  # 1 MiB


def read_text_capped(path: Path, ctx: ScanContext) -> str | None:
    """Read a file defensively: size cap, tolerant decoding, warn-and-continue."""
    try:
        size = path.stat().st_size
        if size > MAX_FILE_BYTES:
            ctx.warnings.append(
                f"skipped {rel(path, ctx)}: {size} bytes exceeds the "
                f"{MAX_FILE_BYTES}-byte cap"
            )
            return None
        data = path.read_bytes()
    except OSError as exc:
        ctx.warnings.append(f"skipped {rel(path, ctx)}: unreadable ({exc.__class__.__name__})")
        return None
    # utf-8-sig strips a leading BOM if present (common from Windows editors)
    # and is otherwise identical to utf-8; errors='replace' keeps malformed
    # bytes from crashing the scan.
    return data.decode("utf-8-sig", errors="replace")


def rel(path: Path, ctx: ScanContext) -> str:
    """Path relative to the scan root, POSIX separators for determinism."""
    try:
        return path.resolve().relative_to(Path(ctx.root).resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def malformed_finding(ctx: ScanContext, path: Path, detail: str) -> Finding:
    """A malformed manifest/lockfile is a LOW finding, not a crash: tampering
    sometimes looks like corruption, and silent skips hide it."""
    file_path = rel(path, ctx)
    pkg = PackageRef(
        name=f"<manifest:{path.name}>",
        normalized=f"<manifest:{path.name}>",
        ecosystem=ctx.ecosystem,
        declared_in=file_path,
    )
    return Finding(
        rule_id="R0",
        package=pkg,
        evidence=Evidence(file_path=file_path, line=0, snippet=detail[:200]),
        confidence=Confidence.LOW,
        severity=Severity.LOW,
        message=f"malformed {path.name}: {detail}",
        remediation=(
            f"Inspect {file_path}; a manifest that does not parse cannot be "
            "fully analyzed, and corruption is occasionally deliberate."
        ),
    )


class Ecosystem(ABC):
    """One package ecosystem (npm, pypi, go, cargo)."""

    name: str = ""
    manifest_names: tuple[str, ...] = ()

    @abstractmethod
    def discover(self, root: Path, files: list[Path]) -> list[Path]:
        """Return manifest paths for this ecosystem from the candidate files
        the engine walked (already filtered for excludes)."""

    @abstractmethod
    def parse_manifest(self, path: Path, ctx: ScanContext) -> None:
        """Parse one manifest into ctx.declared (and queue install scripts)."""

    @abstractmethod
    def parse_lockfile(self, path: Path, ctx: ScanContext) -> None:
        """Parse one lockfile into ctx.locked."""

    @abstractmethod
    def iter_install_scripts(self, ctx: ScanContext) -> None:
        """Populate ctx.install_scripts from what parse_manifest queued."""

    def scan(self, root: Path, files: list[Path]) -> ScanContext:
        ctx = ScanContext(ecosystem=self.name, root=str(root))
        manifests = self.discover(root, files)
        for m in sorted(manifests):
            ctx.manifest_paths.append(rel(m, ctx))
            self.parse_manifest(m, ctx)
        for lf in sorted(self.discover_lockfiles(root, files)):
            ctx.lockfile_paths.append(rel(lf, ctx))
            self.parse_lockfile(lf, ctx)
        self.iter_install_scripts(ctx)
        return ctx

    def discover_lockfiles(self, root: Path, files: list[Path]) -> list[Path]:
        return []
