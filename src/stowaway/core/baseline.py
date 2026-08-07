"""Baseline suppression (VEX-lite).

A baseline is a JSON file listing finding fingerprints a team has reviewed and
consciously accepted, so CI stays intentionally green without lowering the
gate for *new* findings. This is the calibration-friendly answer to
"acknowledge this and move on" — the accepted findings are recorded, not
deleted, and each carries a human reason.

Format (stowaway can generate it with `scan --write-baseline PATH`):

    {
      "version": 1,
      "suppressions": [
        {"fingerprint": "ab12...", "rule_id": "R1", "package": "expresz",
         "reason": "reviewed 2026-07-18: internal fork, provenance confirmed"}
      ]
    }
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from stowaway.core.models import Finding, Report

BASELINE_VERSION = 1


@dataclass
class Baseline:
    fingerprints: set[str] = field(default_factory=set)
    reasons: dict[str, str] = field(default_factory=dict)

    def is_suppressed(self, finding: Finding) -> bool:
        return finding.fingerprint() in self.fingerprints


def load_baseline(path: str | Path) -> Baseline:
    """Load a baseline file. A missing or malformed file yields an empty
    baseline (fail open — a broken baseline must never hide new findings)."""
    p = Path(path)
    if not p.is_file():
        return Baseline()
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError, RecursionError, ValueError):
        return Baseline()  # fail open: a broken baseline must never hide findings
    b = Baseline()
    for entry in data.get("suppressions", []):
        if not isinstance(entry, dict):
            continue
        fp = str(entry.get("fingerprint", ""))
        if fp:
            b.fingerprints.add(fp)
            b.reasons[fp] = str(entry.get("reason", ""))
    return b


def apply_baseline(report: Report, baseline: Baseline) -> int:
    """Remove suppressed findings from the report in place and return the count
    removed. Re-runs the risk model so priorities/score reflect the remainder.
    """
    from stowaway.core.risk import apply_risk_model

    before = len(report.findings)
    kept = [f for f in report.findings if not baseline.is_suppressed(f)]
    removed = before - len(kept)
    if removed:
        report.findings = kept
        apply_risk_model(report)
        report.warnings.append(
            f"baseline: suppressed {removed} previously-accepted finding(s)"
        )
        report.finalize()
    return removed


def serialize_baseline(report: Report) -> str:
    """Produce a baseline file that suppresses every current finding, each
    annotated with a placeholder reason for a human to fill in."""
    seen: set[str] = set()
    suppressions = []
    for f in report.findings:
        fp = f.fingerprint()
        if fp in seen:
            continue
        seen.add(fp)
        suppressions.append(
            {
                "fingerprint": fp,
                "rule_id": f.rule_id,
                "package": f.package.name,
                "ecosystem": f.package.ecosystem,
                "reason": "TODO: record why this finding is accepted",
            }
        )
    suppressions.sort(key=lambda s: (s["rule_id"], s["ecosystem"], s["package"], s["fingerprint"]))
    return json.dumps(
        {"version": BASELINE_VERSION, "suppressions": suppressions},
        indent=2,
        sort_keys=True,
    ) + "\n"
