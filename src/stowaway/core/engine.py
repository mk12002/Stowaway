"""Engine: discover manifests -> ecosystem parsers -> rules -> risk -> Report.

The walker never follows symlinks, skips vendored trees and binary files, and
applies a conservative subset of .gitignore (exact names, directory patterns,
and simple globs — documented in README). No network access, ever.
"""

from __future__ import annotations

import fnmatch
import logging
import os
from datetime import UTC, datetime
from pathlib import Path

import stowaway
from stowaway.core.corpus import Corpus
from stowaway.core.models import Report, ScanContext
from stowaway.core.risk import apply_risk_model

# Library logger. Progress is logged here at INFO/DEBUG; the warn-and-continue
# cases also land on Report.warnings (the durable channel that reaches every
# emitter). The library never configures handlers — that is the application's
# job — so importing stowaway as a library stays silent unless the caller adds
# one. See CLI._configure_logging for the console setup.
logger = logging.getLogger(__name__)

# Vendored/build trees that would drown the scan in third-party noise.
DEFAULT_EXCLUDED_DIRS = {
    "node_modules",
    "vendor",
    "target",
    "dist",
    "build",
    ".git",
    ".hg",
    ".svn",
    ".tox",
    ".venv",
    "venv",
    "__pycache__",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
    "site-packages",
}

# Only these filenames are ever parsed; everything else (including all
# binaries) is skipped without being opened.
_INTERESTING_NAMES = {
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "requirements.txt",
    "pyproject.toml",
    "setup.py",
    "poetry.lock",
    "go.mod",
    "go.sum",
    "Cargo.toml",
    "Cargo.lock",
}

MAX_FILES_WALKED = 200_000  # hard stop against pathological trees

# The scanned repo's .gitignore is untrusted. Bound how much of it we consume so
# a pathological file can't blow up matching cost. (Filenames are short, so even
# an adversarial glob matches in linear time; these caps are defense in depth.)
_MAX_GITIGNORE_PATTERNS = 5_000
_MAX_GITIGNORE_PATTERN_LEN = 256


def _load_gitignore_patterns(root: Path) -> list[str]:
    """Conservative .gitignore subset: one pattern per line; supports plain
    names, trailing-slash directory patterns, and fnmatch globs. Negation
    (!) and anchored path semantics are NOT implemented (documented)."""
    gitignore = root / ".gitignore"
    patterns: list[str] = []
    try:
        if gitignore.is_file():
            for raw in gitignore.read_text(encoding="utf-8", errors="replace").splitlines():
                line = raw.strip()
                if not line or line.startswith("#") or line.startswith("!"):
                    continue
                if len(line) > _MAX_GITIGNORE_PATTERN_LEN:
                    continue  # skip absurdly long patterns
                patterns.append(line.rstrip("/"))
                if len(patterns) >= _MAX_GITIGNORE_PATTERNS:
                    break
    except OSError:
        pass
    return patterns


def _ignored(name: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(name, p) for p in patterns)


def walk_project(root: Path, warnings: list[str]) -> list[Path]:
    """Return interesting files under root, excludes applied, sorted."""
    patterns = _load_gitignore_patterns(root)
    found: list[Path] = []
    walked = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        walked += len(filenames)
        if walked > MAX_FILES_WALKED:
            warnings.append(
                f"stopped walking after {MAX_FILES_WALKED} files; scan is partial"
            )
            break
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in DEFAULT_EXCLUDED_DIRS
            and not d.startswith(".")
            and not _ignored(d, patterns)
        )
        for fname in sorted(filenames):
            if fname in _INTERESTING_NAMES and not _ignored(fname, patterns):
                found.append(Path(dirpath) / fname)
    return sorted(found)


def scan(
    root: str | Path,
    corpus: Corpus,
    ecosystems: list[str] | None = None,
    generated_at: str | None = None,
) -> Report:
    """Run a full scan of `root` and return a finalized Report."""
    # Imported here (not at module top) to keep `core` import-time free of
    # upper layers; the engine is the one core module allowed to orchestrate.
    from stowaway.ecosystems import ALL_ECOSYSTEMS
    from stowaway.rules import ALL_RULES

    root_path = Path(root)
    report = Report(
        tool_version=stowaway.__version__,
        target=str(root_path),
        generated_at=generated_at
        or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
    if not root_path.is_dir():
        report.warnings.append(f"scan target {root_path} is not a directory")
        logger.warning("scan target %s is not a directory", root_path)
        report.finalize()
        return report

    logger.info("scanning %s", root_path)
    files = walk_project(root_path, report.warnings)
    logger.debug("discovered %d interesting manifest/lockfile(s)", len(files))

    selected = ecosystems or sorted(ALL_ECOSYSTEMS)
    for eco_name in sorted(selected):
        eco_cls = ALL_ECOSYSTEMS.get(eco_name)
        if eco_cls is None:
            report.warnings.append(f"unknown ecosystem requested: {eco_name}")
            logger.warning("unknown ecosystem requested: %s", eco_name)
            continue
        eco = eco_cls()
        ctx: ScanContext = eco.scan(root_path, files)
        if not (ctx.manifest_paths or ctx.lockfile_paths):
            logger.debug("%s: no manifests or lockfiles found", eco_name)
            continue
        report.ecosystems_scanned.append(eco_name)
        report.warnings.extend(ctx.warnings)
        report.findings.extend(ctx.findings)  # parser-level findings (R0)
        before = len(report.findings)
        for rule in ALL_RULES:
            report.findings.extend(rule(ctx, corpus))
        logger.info(
            "%s: %d manifest(s), %d lockfile(s), %d finding(s)",
            eco_name,
            len(ctx.manifest_paths),
            len(ctx.lockfile_paths),
            len(report.findings) - before + len(ctx.findings),
        )

    apply_risk_model(report)
    report.finalize()
    logger.info(
        "scan complete: score %d/100, %d finding(s) across %s",
        report.project_score,
        len(report.findings),
        ", ".join(report.ecosystems_scanned) or "no ecosystems",
    )
    return report
