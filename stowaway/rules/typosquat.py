"""R1 — Typosquatting.

For every declared dependency not itself in the corpus, compare against the
corpus for its ecosystem: Damerau-Levenshtein distance 1-2 with a
length-scaled threshold, keyboard-adjacency and homoglyph substitutions
weighted above plain edits, separator variants, and npm scope-strip tricks.

Confidence gradient (encoded, not prose): distance-1 keyboard-adjacent or
homoglyph to a top-100 package -> HIGH; distance-1 plain -> MEDIUM;
distance-2 -> LOW. Both endpoints being corpus-known is NOT a finding —
that's just two real packages.
"""

from __future__ import annotations

from stowaway.core.corpus import (
    Corpus,
    fold_separators,
    normalize_name,
    strip_npm_scope,
    substitution_kind,
)
from stowaway.core.models import (
    Confidence,
    Evidence,
    Finding,
    ScanContext,
    Severity,
)

CATALOG = [
    {
        "id": "R1",
        "name": "Typosquatting",
        "description": (
            "Dependency name is within 1-2 edits of a widely known package "
            "(keyboard-adjacent/homoglyph/transposition/separator variants "
            "weighted higher) but is not itself a known package."
        ),
        "fp_note": (
            "Legitimate forks and scoped re-publishes sit near famous names; "
            "short names collide innocently. Distance-2 matches are LOW "
            "confidence by design."
        ),
    },
]


def _max_distance_for(name: str) -> int:
    """Length-scaled threshold: distance 1 on a short name is a much stronger
    signal than on a long one."""
    if len(name) <= 6:
        return 1
    return 2


def run(ctx: ScanContext, corpus: Corpus) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()  # (normalized dep, matched corpus name)

    for dep in ctx.declared:
        if corpus.is_known(dep.name, ctx.ecosystem):
            continue
        candidates: list[tuple[str, int, str]] = []  # (corpus name, distance, kind)

        query = normalize_name(dep.name, ctx.ecosystem)
        max_d = _max_distance_for(query)
        for known_raw, dist in corpus.nearest(dep.name, ctx.ecosystem, max_distance=2):
            known = normalize_name(known_raw, ctx.ecosystem)
            kind = substitution_kind(query, known) if dist == 1 else "plain"
            if dist > max_d:
                # Long-name distance-2 matches are noise unless the edit is a
                # keyboard/homoglyph substitution.
                if not (len(query) > 15 and kind in ("keyboard", "homoglyph")):
                    continue
            candidates.append((known_raw, dist, kind))

        # Separator variant: exact match after folding separators, in an
        # ecosystem where separators are significant (npm/go/cargo).
        if ctx.ecosystem != "pypi":
            folded = fold_separators(query)
            if folded != query:
                for known_raw in corpus.names(ctx.ecosystem):
                    if fold_separators(normalize_name(known_raw, ctx.ecosystem)) == folded:
                        candidates.append((known_raw, 1, "separator"))
                        break

        # npm scope-strip trick: `types-lodash` mimicking `@types/lodash`
        # (and the reverse).
        if ctx.ecosystem == "npm":
            for known_raw in corpus.names(ctx.ecosystem):
                if known_raw.startswith("@"):
                    stripped = normalize_name(strip_npm_scope(known_raw), "npm")
                    if stripped == query:
                        candidates.append((known_raw, 1, "scope-strip"))
                        break

        if not candidates:
            continue
        # Report only the strongest match per dependency: nearest first, then
        # weighted kind, then fame.
        kind_weight = {"keyboard": 0, "homoglyph": 0, "separator": 0, "scope-strip": 0, "transposition": 1, "plain": 2}
        candidates.sort(
            key=lambda c: (c[1], kind_weight.get(c[2], 3), corpus.rank(c[0], ctx.ecosystem) or 10_000)
        )
        known_raw, dist, kind = candidates[0]
        key = (query, known_raw)
        if key in seen:
            continue
        seen.add(key)

        top_tier = corpus.is_top_tier(known_raw, ctx.ecosystem)
        strong_kind = kind in ("keyboard", "homoglyph", "separator", "scope-strip", "transposition")
        if dist == 1 and strong_kind and top_tier:
            confidence, severity = Confidence.HIGH, Severity.HIGH
        elif dist == 1 and (strong_kind or top_tier):
            confidence, severity = Confidence.MEDIUM, Severity.MEDIUM
        elif dist == 1:
            confidence, severity = Confidence.MEDIUM, Severity.MEDIUM
        else:
            confidence, severity = Confidence.LOW, Severity.MEDIUM

        kind_text = {
            "keyboard": "a keyboard-adjacent substitution",
            "homoglyph": "a visually confusable substitution",
            "transposition": "a character transposition",
            "separator": "a separator variant",
            "scope-strip": "a scope-stripped imitation",
            "plain": f"{dist} edit(s)",
        }[kind]
        findings.append(
            Finding(
                rule_id="R1",
                package=dep,
                evidence=Evidence(
                    file_path=dep.declared_in,
                    line=0,
                    snippet=f"{dep.name} {dep.version}".strip(),
                ),
                confidence=confidence,
                severity=severity,
                message=(
                    f"'{dep.name}' is {kind_text} away from the well-known "
                    f"package '{known_raw}' and is not itself a known package "
                    "— possible typosquat"
                ),
                remediation=(
                    f"Verify the dependency name. If you meant '{known_raw}', "
                    f"remove '{dep.name}' and pin '{known_raw}' explicitly. "
                    "If the name is intentional, confirm the package's "
                    "provenance before trusting it."
                ),
            )
        )
    return findings
