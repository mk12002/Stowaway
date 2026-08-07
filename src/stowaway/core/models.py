"""Core data model for Stowaway.

Everything in this module is a plain, typed, dependency-free dataclass or enum.
`core` depends on nothing else inside the package; every other layer depends
on `core`. Stable sort keys live here so that every emitter is deterministic
by construction.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field


class Severity(enum.IntEnum):
    """Base severity of a single finding. Ordered so max() works."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def __str__(self) -> str:  # stable serialized form
        return self.name


class Confidence(enum.IntEnum):
    """How sure the rule is that the signal is what it looks like.

    Heuristics are probabilistic; confidence is first-class and surfaced in
    every output format. Ordered so max() works.
    """

    LOW = 0
    MEDIUM = 1
    HIGH = 2

    def __str__(self) -> str:
        return self.name


class Priority(enum.IntEnum):
    """Action priority derived from severity + confidence + corroboration.

    P0 blocks a merge; P3 is informational. Lower value = more urgent,
    matching the conventional reading of "P0".
    """

    P0 = 0
    P1 = 1
    P2 = 2
    P3 = 3

    def __str__(self) -> str:
        return self.name


@dataclass(frozen=True)
class PackageRef:
    """A dependency as declared and/or resolved in a project."""

    name: str  # original name, preserved for display
    normalized: str  # comparison form (see corpus.normalize_name)
    ecosystem: str  # "npm" | "pypi" | "go" | "cargo"
    version: str = ""  # declared range or locked version ("" if unknown)
    declared_in: str = ""  # manifest path relative to scan root
    resolved_from: str = ""  # registry URL from the lockfile, if any

    def sort_key(self) -> tuple[str, str]:
        return (self.ecosystem, self.normalized)


@dataclass(frozen=True)
class Evidence:
    """Where a finding was matched. Every finding is traceable to a real
    file:line or manifest entry — no vibes-based findings."""

    file_path: str  # relative to scan root
    line: int  # 1-based; 0 means "whole file / manifest entry"
    snippet: str  # matched text, truncated; inert by construction


@dataclass(frozen=True)
class Finding:
    rule_id: str  # e.g. "R1", "R3-B1"
    package: PackageRef
    evidence: Evidence
    confidence: Confidence
    severity: Severity
    message: str
    remediation: str

    def sort_key(self) -> tuple:
        return (
            self.package.ecosystem,
            self.package.normalized,
            self.rule_id,
            self.evidence.file_path,
            self.evidence.line,
            self.message,
        )

    def fingerprint(self) -> str:
        """Stable, location-independent identity for a finding, used for
        baseline suppression and SARIF partialFingerprints. Deliberately
        excludes the line number and free-text message so that reformatting a
        manifest or reword­ing a message does not churn the fingerprint."""
        import hashlib

        basis = "\x1f".join(
            (
                self.rule_id,
                self.package.ecosystem,
                self.package.normalized,
                self.evidence.file_path,
            )
        )
        return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class RiskAssessment:
    """Per-package aggregate produced by core.risk.assess()."""

    package: PackageRef
    priority: Priority
    max_severity: Severity
    max_confidence: Confidence
    corroborating_rules: int  # distinct rule ids that fired on this package
    escalations: tuple[str, ...]  # names of combination escalations applied
    justification: str

    def sort_key(self) -> tuple:
        return (
            int(self.priority),
            self.package.ecosystem,
            self.package.normalized,
        )


@dataclass(frozen=True)
class InstallScript:
    """A piece of code that executes at install time: an npm lifecycle hook
    (and the JS files it invokes), a setup.py body, or a build.rs."""

    ecosystem: str
    package: PackageRef  # the package whose install would run this script
    file_path: str  # relative to scan root
    source: str  # full text (size-capped by the parser)
    language: str  # "js" | "shell" | "python" | "rust"
    origin: str  # e.g. "postinstall", "setup.py", "build.rs"
    line_offset: int = 0  # 0 for whole files; >0 when source is an
    # embedded snippet starting at that 1-based manifest line


@dataclass(frozen=True)
class LockedPackage:
    """A package entry as pinned in a lockfile."""

    ref: PackageRef
    integrity: str = ""  # e.g. "sha512-...", "sha1-...", go.sum/cargo hash
    registry_url: str = ""  # resolved/source URL
    lockfile_path: str = ""  # relative to scan root
    line: int = 0  # best-effort location in the lockfile
    depth: int = 0  # nesting depth for npm lock v2/v3 paths


@dataclass
class ScanContext:
    """Everything one ecosystem parsed out of one project tree.

    This is the sole input to every rule module, so rules depend only on
    `core` (+ the corpus passed alongside), never on parser internals.
    """

    ecosystem: str
    root: str
    declared: list[PackageRef] = field(default_factory=list)
    locked: list[LockedPackage] = field(default_factory=list)
    install_scripts: list[InstallScript] = field(default_factory=list)
    manifest_paths: list[str] = field(default_factory=list)
    lockfile_paths: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)  # parser-level
    # findings (e.g. malformed manifest -> LOW), merged by the engine


@dataclass
class Report:
    """The complete scan result. Ordering is applied once, here, so every
    emitter inherits determinism."""

    tool_version: str
    target: str
    generated_at: str  # single ISO-8601 timestamp; the ONLY nondeterminism
    ecosystems_scanned: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    assessments: list[RiskAssessment] = field(default_factory=list)
    project_score: int = 100
    score_formula: str = ""
    warnings: list[str] = field(default_factory=list)  # skipped/malformed files

    def finalize(self) -> None:
        """Sort everything by stable keys. Call before emitting."""
        self.ecosystems_scanned = sorted(set(self.ecosystems_scanned))
        self.warnings = sorted(self.warnings)
        assessment_priority = {
            a.package.sort_key(): int(a.priority) for a in self.assessments
        }
        # Findings ordered by (priority of their package, then stable key).
        self.findings.sort(
            key=lambda f: (
                assessment_priority.get(f.package.sort_key(), 99),
                f.sort_key(),
            )
        )
        self.assessments.sort(key=lambda a: a.sort_key())

    def priority_counts(self) -> dict[str, int]:
        counts = {"P0": 0, "P1": 0, "P2": 0, "P3": 0}
        for a in self.assessments:
            counts[str(a.priority)] += 1
        return counts

    def findings_at_or_above(self, threshold: Priority) -> int:
        return sum(1 for a in self.assessments if a.priority <= threshold)
