"""Detection rules. Depend on core + corpus only; consume ScanContext."""

from collections.abc import Callable

from stowaway.core.corpus import Corpus
from stowaway.core.models import Finding, ScanContext
from stowaway.rules import behavior, confusion, lockfile, structure, typosquat

RuleFn = Callable[[ScanContext, Corpus], list[Finding]]

ALL_RULES: list[RuleFn] = [
    typosquat.run,
    confusion.run,
    behavior.run,
    lockfile.run,
    structure.run,
]


def rule_catalog() -> list[dict[str, str]]:
    """Every rule id with description + false-positive note, for `rules list`."""
    catalog: list[dict[str, str]] = []
    for mod in (typosquat, confusion, behavior, lockfile, structure):
        catalog.extend(mod.CATALOG)
    return catalog
