"""Popularity corpus: bundled per-ecosystem lists of widely known package
names, plus the name-normalization and edit-distance machinery used by the
typosquat rule.

The corpus is names-only, drawn from general knowledge of famous packages.
No download counts or rankings are attached (we don't fabricate data); the
only ordering information used is that the first TOP_TIER lines of each file
are the most famous names, which strengthens typosquat confidence.

A stale corpus degrades typosquat recall. The corpus files are versioned and
users may override them with --corpus PATH.
"""

from __future__ import annotations

import unicodedata
from functools import lru_cache
from importlib import resources
from pathlib import Path

ECOSYSTEMS = ("npm", "pypi", "go", "cargo")

# The first N names in each corpus file count as "top tier" for confidence
# scaling (distance-1 keyboard-adjacent to a top-tier name -> HIGH).
TOP_TIER = 100

# Ecosystems where '-', '_' and '.' are interchangeable in package names.
# PyPI (PEP 503) treats them as equivalent; npm/go/cargo do not, so for those
# a separator variant of a known name is itself a typosquat signal.
_SEPARATOR_FOLDING_ECOSYSTEMS = {"pypi"}

# QWERTY keyboard adjacency (lowercase letters + digits row).
_QWERTY_ROWS = ["1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm"]
KEYBOARD_ADJACENT: dict[str, set[str]] = {}
for _row_i, _row in enumerate(_QWERTY_ROWS):
    for _col, _ch in enumerate(_row):
        neighbors = KEYBOARD_ADJACENT.setdefault(_ch, set())
        if _col > 0:
            neighbors.add(_row[_col - 1])
        if _col < len(_row) - 1:
            neighbors.add(_row[_col + 1])
        for _other_row_i, _other_row in enumerate(_QWERTY_ROWS):
            if abs(_other_row_i - _row_i) == 1:
                if _col < len(_other_row):
                    neighbors.add(_other_row[_col])
                if _col > 0 and _col - 1 < len(_other_row):
                    neighbors.add(_other_row[_col - 1])
                if _col + 1 < len(_other_row):
                    neighbors.add(_other_row[_col + 1])

# Physical keyboard adjacency is symmetric; the row-offset construction above
# is not, so close it under symmetry (e.g. 's' neighbours 'z' AND vice-versa).
for _a, _neighbors in list(KEYBOARD_ADJACENT.items()):
    for _b in list(_neighbors):
        KEYBOARD_ADJACENT.setdefault(_b, set()).add(_a)

# Single-character visual confusables.
HOMOGLYPH_CHARS: dict[str, set[str]] = {
    "0": {"o"},
    "o": {"0"},
    "1": {"l", "i"},
    "l": {"1", "i"},
    "i": {"1", "l"},
    "5": {"s"},
    "s": {"5"},
}

# Multi-character visual confusables (either direction).
HOMOGLYPH_PAIRS: list[tuple[str, str]] = [
    ("rn", "m"),
    ("vv", "w"),
    ("cl", "d"),
    ("nn", "m"),
]


def normalize_name(name: str, ecosystem: str) -> str:
    """Canonical comparison form. The original is preserved for display.

    Lowercase everywhere; NFKC-fold Unicode so confusable codepoints collapse;
    separator folding only where the registry itself treats separators as
    equivalent (PyPI).
    """
    n = unicodedata.normalize("NFKC", name).lower().strip()
    if ecosystem in _SEPARATOR_FOLDING_ECOSYSTEMS:
        n = n.replace("_", "-").replace(".", "-")
    return n


def fold_separators(name: str) -> str:
    """Aggressive separator fold used for cross-checking separator-variant
    squats in ecosystems where separators are significant."""
    return name.replace("_", "-").replace(".", "-")


def strip_npm_scope(name: str) -> str:
    """'@types/lodash' -> 'types-lodash' (scope-strip trick used by squatters)."""
    if name.startswith("@") and "/" in name:
        scope, rest = name[1:].split("/", 1)
        return f"{scope}-{rest}"
    return name


def damerau_levenshtein(a: str, b: str, cap: int = 3) -> int:
    """Restricted Damerau-Levenshtein (optimal string alignment) distance.

    Returns `cap` when the true distance is >= cap so callers can early-out.
    """
    if a == b:
        return 0
    if abs(len(a) - len(b)) >= cap:
        return cap
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and ca == b[j - 2] and cb == a[i - 2]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
        if min(prev) >= cap:
            return cap
    return min(prev[len(b)], cap)


def substitution_kind(candidate: str, known: str) -> str:
    """Classify a distance-1 relationship between two names.

    Returns one of: 'keyboard', 'homoglyph', 'transposition', 'plain', ''.
    ('' means the names are identical or not a single-edit pair.)
    """
    if candidate == known:
        return ""  # identical names are not a squat relationship
    if len(candidate) == len(known):
        diffs = [i for i, (x, y) in enumerate(zip(candidate, known, strict=True)) if x != y]
        if len(diffs) == 1:
            i = diffs[0]
            x, y = candidate[i], known[i]
            # Homoglyph first: a visual confusable (0/o, 1/l) is the more
            # deliberate squat signal than incidental key adjacency.
            if y in HOMOGLYPH_CHARS.get(x, set()):
                return "homoglyph"
            if y in KEYBOARD_ADJACENT.get(x, set()):
                return "keyboard"
            return "plain"
        if len(diffs) == 2 and diffs[1] == diffs[0] + 1:
            i = diffs[0]
            if candidate[i] == known[i + 1] and candidate[i + 1] == known[i]:
                return "transposition"
    # Multi-char homoglyph (rn <-> m) changes the length by one.
    for a_seq, b_seq in HOMOGLYPH_PAIRS:
        if candidate.replace(a_seq, b_seq) == known or candidate.replace(b_seq, a_seq) == known:
            return "homoglyph"
        if known.replace(a_seq, b_seq) == candidate or known.replace(b_seq, a_seq) == candidate:
            return "homoglyph"
    if abs(len(candidate) - len(known)) == 1 and damerau_levenshtein(candidate, known) == 1:
        return "plain"  # single insert/delete
    return ""


# Common affixes attackers bolt onto a real name to mint a squat. Grounded in
# the SpellBound / TypoSmart transformation taxonomy ("prefix/suffix
# augmentation": e.g. dateutil -> python3-dateutil, colors -> colors-js).
COMMON_AFFIXES: tuple[str, ...] = (
    "js",
    "ts",
    "node",
    "nodejs",
    "npm",
    "py",
    "py3",
    "python",
    "python3",
    "lib",
    "core",
    "cli",
    "api",
    "sdk",
    "official",
    "real",
    "new",
    "app",
    "go",
    "rs",
    "rust",
)

_DELIMS = "-_./"


def _tokens(name: str) -> list[str]:
    out: list[str] = []
    cur = ""
    for ch in name:
        if ch in _DELIMS:
            if cur:
                out.append(cur)
            cur = ""
        else:
            cur += ch
    if cur:
        out.append(cur)
    return out


def _strip_all_delims(name: str) -> str:
    return "".join(c for c in name if c not in _DELIMS)


def structural_kind(candidate: str, known: str) -> str:
    """Classify a *structural* (multi-character, offline-derivable) squat
    relationship that edit distance alone misses.

    Returns one of:
      'affix'        prefix/suffix augmentation (known + a common affix)
      'reorder'      the same delimiter-separated tokens in a different order
      'pluralize'    a trailing-'s' (grammatical) variant
      'delimiter'    identical once all delimiters are removed
      ''             no structural relationship

    Both inputs are expected already normalized. The caller must ensure the
    candidate is NOT itself corpus-known before trusting the result.
    """
    if candidate == known or not candidate or not known:
        return ""

    cand_tokens = _tokens(candidate)
    known_tokens = _tokens(known)

    # Prefix/suffix augmentation: candidate == known plus one bolt-on affix
    # token (python3-dateutil vs dateutil), OR a glued affix (colorsjs vs
    # colors) — but only when the base is long enough that the affix is the
    # whole difference, not an incidental short-name collision.
    if len(known) >= 3:
        for affix in COMMON_AFFIXES:
            for joiner in ("-", "_", ".", ""):
                if candidate in (f"{affix}{joiner}{known}", f"{known}{joiner}{affix}"):
                    return "affix"

    # Sequence reordering / swapped words: same token multiset, different
    # order (python-nmap vs nmap-python). Requires >= 2 tokens on both sides.
    if (
        len(cand_tokens) >= 2
        and cand_tokens != known_tokens
        and sorted(cand_tokens) == sorted(known_tokens)
    ):
        return "reorder"

    # Pluralization / grammatical: a trailing 's' added or removed
    # (serialize vs serializes, color vs colors).
    if candidate == f"{known}s" or known == f"{candidate}s":
        return "pluralize"

    # Delimiter-only difference where the ecosystem treats delimiters as
    # significant (npm/go/cargo): active-support vs activesupport. (In PyPI
    # this is folded away by normalize_name and is not a squat.)
    if candidate != known and _strip_all_delims(candidate) == _strip_all_delims(known):
        return "delimiter"

    return ""


class Corpus:
    """Bundled (or user-supplied) popularity corpus + internal-namespace config."""

    def __init__(
        self,
        names: dict[str, list[str]],
        version: str,
        internal_prefixes: tuple[str, ...] = (),
    ) -> None:
        # names[eco] is the ordered raw list; the first TOP_TIER are top tier.
        self._ordered = names
        self.version = version
        self.internal_prefixes = tuple(p.lower() for p in internal_prefixes)
        self._normalized: dict[str, dict[str, int]] = {}
        for eco, lst in names.items():
            m: dict[str, int] = {}
            for rank, raw in enumerate(lst):
                m.setdefault(normalize_name(raw, eco), rank)
            self._normalized[eco] = m

    # -- membership ---------------------------------------------------------

    def is_known(self, name: str, ecosystem: str) -> bool:
        return normalize_name(name, ecosystem) in self._normalized.get(ecosystem, {})

    def rank(self, name: str, ecosystem: str) -> int | None:
        """0-based fame rank, or None if not in the corpus."""
        return self._normalized.get(ecosystem, {}).get(normalize_name(name, ecosystem))

    def is_top_tier(self, name: str, ecosystem: str) -> bool:
        rank = self.rank(name, ecosystem)
        return rank is not None and rank < TOP_TIER

    def names(self, ecosystem: str) -> list[str]:
        return list(self._ordered.get(ecosystem, []))

    # -- nearest-neighbor ---------------------------------------------------

    def nearest(
        self, name: str, ecosystem: str, max_distance: int = 2
    ) -> list[tuple[str, int]]:
        """Corpus names within `max_distance` edits of `name`, nearest first.

        Both the query and corpus names are compared in normalized form; the
        returned names are the corpus originals (for display/remediation).
        """
        query = normalize_name(name, ecosystem)
        out: list[tuple[str, int]] = []
        for raw in self._ordered.get(ecosystem, []):
            known = normalize_name(raw, ecosystem)
            if known == query:
                continue
            if abs(len(known) - len(query)) > max_distance:
                continue
            d = damerau_levenshtein(query, known, cap=max_distance + 1)
            if d <= max_distance:
                out.append((raw, d))
        out.sort(key=lambda t: (t[1], t[0]))
        return out

    def structural_nearest(
        self, name: str, ecosystem: str
    ) -> list[tuple[str, str]]:
        """Corpus names in a *structural* squat relationship with `name`
        (affix augmentation, token reordering, pluralization, delimiter-only),
        as (corpus original, kind). Complements `nearest` (edit distance).
        """
        query = normalize_name(name, ecosystem)
        out: list[tuple[str, str]] = []
        for raw in self._ordered.get(ecosystem, []):
            known = normalize_name(raw, ecosystem)
            if known == query:
                continue
            # Cheap length gate: structural relations keep names comparably
            # sized (an affix adds at most ~len(longest affix)+1 chars).
            if abs(len(known) - len(query)) > 12:
                continue
            kind = structural_kind(query, known)
            if kind:
                out.append((raw, kind))
        # Prefer the most famous target, then name, for determinism.
        out.sort(key=lambda t: (self.rank(t[0], ecosystem) or 10_000, t[0]))
        return out


def _parse_corpus_text(text: str) -> tuple[list[str], str]:
    """Parse a corpus file: '# corpus-version: X' header, one name per line."""
    names: list[str] = []
    version = "unversioned"
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("#"):
            if "corpus-version:" in line:
                version = line.split("corpus-version:", 1)[1].strip()
            continue
        names.append(line)
    return names, version


@lru_cache(maxsize=1)
def _load_bundled() -> tuple[dict[str, tuple[str, ...]], str]:
    names: dict[str, tuple[str, ...]] = {}
    version = "unversioned"
    pkg = resources.files("stowaway.data.popularity")
    for eco in ECOSYSTEMS:
        text = (pkg / f"{eco}.txt").read_text(encoding="utf-8")
        lst, version = _parse_corpus_text(text)
        names[eco] = tuple(lst)
    return names, version


def load_corpus(
    corpus_path: str | None = None,
    internal_prefixes: tuple[str, ...] = (),
) -> Corpus:
    """Load the bundled corpus, or a user-supplied directory of <eco>.txt files.

    A user directory may override any subset of ecosystems; missing files fall
    back to the bundled lists.
    """
    bundled, version = _load_bundled()
    names = {eco: list(lst) for eco, lst in bundled.items()}
    if corpus_path:
        root = Path(corpus_path)
        for eco in ECOSYSTEMS:
            f = root / f"{eco}.txt"
            if f.is_file():
                lst, version = _parse_corpus_text(f.read_text(encoding="utf-8"))
                names[eco] = lst
    return Corpus(names, version, internal_prefixes)
