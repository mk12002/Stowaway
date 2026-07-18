"""R1 — Typosquatting.

For every declared dependency not itself in the corpus, compare against the
corpus for its ecosystem using two complementary detectors, grounded in the
SpellBound / TypoGard / TypoSmart typosquatting literature:

  * lexical edit distance — Damerau-Levenshtein 1-2 with a length-scaled
    threshold; keyboard-adjacency, homoglyph, and transposition substitutions
    weighted above plain edits;
  * structural transformations that edit distance misses — prefix/suffix
    augmentation (dateutil -> python3-dateutil), token reordering
    (python-nmap -> nmap-python), pluralization (color -> colors), and
    delimiter-only variants; plus the npm scope-strip trick.

Confidence gradient (encoded, not prose): a distance-1 keyboard/homoglyph/
delimiter/affix substitution to a top-100 package -> HIGH; softer structural
kinds (reorder, pluralize) -> MEDIUM/LOW; distance-2 -> LOW. The suspect must
NOT itself be corpus-known — this is the offline analogue of the "popularity
gap" the literature relies on to keep false positives low.
"""

from __future__ import annotations

from stowaway.core.corpus import (
    Corpus,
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
            "(keyboard-adjacent/homoglyph/transposition weighted higher), or a "
            "structural variant of one (prefix/suffix augmentation, token "
            "reordering, pluralization, delimiter change, npm scope-strip), but "
            "is not itself a known package."
        ),
        "fp_note": (
            "Legitimate forks and scoped re-publishes sit near famous names; "
            "short names collide innocently; a brand may legitimately publish "
            "'name-js'. Distance-2 and soft structural matches (reorder, "
            "pluralize) are LOW confidence by design."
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

        # Structural transformations that edit distance alone misses, grounded
        # in the SpellBound / TypoSmart taxonomy: prefix/suffix augmentation,
        # token reordering, pluralization, and delimiter-only variants. These
        # are logically single transformations, so they enter as distance 1.
        for known_raw, kind in corpus.structural_nearest(dep.name, ctx.ecosystem):
            candidates.append((known_raw, 1, kind))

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
        kind_weight = {
            "keyboard": 0,
            "homoglyph": 0,
            "delimiter": 0,
            "scope-strip": 0,
            "affix": 0,
            "transposition": 1,
            "reorder": 1,
            "pluralize": 2,
            "plain": 2,
        }
        candidates.sort(
            key=lambda c: (c[1], kind_weight.get(c[2], 3), corpus.rank(c[0], ctx.ecosystem) or 10_000)
        )
        known_raw, dist, kind = candidates[0]
        key = (query, known_raw)
        if key in seen:
            continue
        seen.add(key)

        top_tier = corpus.is_top_tier(known_raw, ctx.ecosystem)
        # "Strong" kinds are deliberate, low-ambiguity transformations.
        strong_kind = kind in (
            "keyboard",
            "homoglyph",
            "delimiter",
            "scope-strip",
            "transposition",
            "affix",
        )
        # "Soft" kinds have plausible innocent explanations (a fork that
        # reorders words, a legitimately pluralized name).
        soft_kind = kind in ("reorder", "pluralize")
        if dist == 1 and strong_kind and top_tier:
            confidence, severity = Confidence.HIGH, Severity.HIGH
        elif dist == 1 and soft_kind:
            confidence, severity = (
                (Confidence.MEDIUM, Severity.MEDIUM)
                if top_tier
                else (Confidence.LOW, Severity.LOW)
            )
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
            "delimiter": "a delimiter variant",
            "scope-strip": "a scope-stripped imitation",
            "affix": "a prefix/suffix augmentation",
            "reorder": "a reordering of the same name parts",
            "pluralize": "a pluralization",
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
