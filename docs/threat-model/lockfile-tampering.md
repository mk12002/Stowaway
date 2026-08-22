# Lockfile tampering & structural signals (R4 / R5)

A lockfile is supposed to be the **trustworthy pin**: exact versions, exact
sources, exact integrity hashes. That makes it a high-value target — tamper with
the lock and you can redirect a dependency to malicious code while the manifest
still looks innocent.

## Lockfile integrity (R4)

| Id | Signal | Why it matters |
|---|---|---|
| **R4-DRIFT** | Manifest ↔ lockfile drift | A package (or version) present in the lock but not implied by the manifest — the lock says something the manifest doesn't. |
| **R4-HASH** | Integrity hash issues | Missing or downgraded integrity hashes (e.g. `sha1` where `sha512` is expected) weaken the guarantee that the fetched bytes match. |
| **R4-REGISTRY** | Registry-URL anomalies | A resolved source that is plain `http`, an IP literal, or a non-standard host — a redirect away from the expected registry. |

These are **structural** checks: they compare what the lockfile *claims* against
what a well-formed, consistent lockfile *should* claim. No network is required —
Stowaway isn't re-downloading packages to verify hashes; it's checking the
lockfile's internal consistency and the plausibility of its sources.

## Structural signals (R5)

| Id | Signal | Why it matters |
|---|---|---|
| **R5-VERSION** | Version anomaly | An implausible version jump — the "99.99.99" shape used to win dependency-confusion resolution by always being "newest." |
| **R5-DEPTH** | Deep transitive chain | Unusually deep nesting can indicate an attempt to bury a malicious package where nobody reviews. |

R5 signals are **low-severity by default** (P3, informational) — they are context,
not accusations. They earn weight through [corroboration](../architecture/risk-model.md):
a version anomaly on a package that *also* trips R2 or R3 is far more interesting
than either alone.

## Known limitations (stated, not hidden)

- **`pnpm-lock.yaml` support is partial.** Stowaway is standard-library only and
  ships no YAML parser, so pnpm lock coverage is limited and surfaced as a scan
  warning where relevant.
- **Hash *verification* is out of scope.** R4-HASH checks that hashes are present
  and strong, not that they match freshly downloaded bytes — that would require
  network access. See [how it compares](../COMPARISON.md).

These are documented rather than papered over, in keeping with Stowaway's
principle that *a clean scan is evidence, not proof.*
