# Stowaway — Vision

## What it is

An offline, static software supply-chain integrity scanner. Stowaway inspects
what a project *declares and locks* — its manifests, lockfiles, and install-time
code — and flags the attack patterns that advisory databases don't cover:
typosquatting, dependency confusion, malicious install-time behavior, and
lockfile tampering, across npm, PyPI, Go, and Cargo.

## Who it's for

- **Platform and security engineers** who want a merge gate that catches a
  malicious or mistyped dependency *before* it lands, in CI, deterministically,
  with no network dependency.
- **Teams hardening their supply chain after an incident**, who need to audit
  what their lockfiles actually resolve to and where install hooks reach.

## Why it exists

CVE/SCA scanners answer "does this package have a *known* vulnerability?".
That's necessary and not what Stowaway does. Stowaway answers a different
question: "does this dependency look like an *attack* — a name one keystroke
off a popular package, an internal name exposed to public resolution, an
install hook that reaches for the network and your environment at the same
time, a lockfile that resolves from somewhere it shouldn't?" Those signals
appear before any CVE is filed, and often no CVE is ever filed at all.

## Principles

1. **Calibration over coverage.** A false CRITICAL on a popular package gets
   the tool uninstalled. Confidence marking and combination-escalation logic
   (single signals rarely fire high) are core, not polish.
2. **Every finding is traceable** to a matched pattern at a real file:line or
   manifest entry.
3. **Static only, offline only, never execute.** Reading untrusted code that
   you run would itself be the vulnerability.
4. **No fabricated threat intel; no real-package accusations.**
5. **Deterministic output** for CI diffability.
6. **The inert-fixture law.** No functional exfiltration, downloader, or
   persistence code exists in the repo — ever.

## Non-goals

- **Not an SCA/CVE matcher.** It complements those tools; it does not replace
  them.
- **Not a dynamic sandbox.** It never runs scanned code.
- **Not a license scanner.**
- **Not a registry-metadata service.** Publish timestamps, maintainer changes,
  and download counts require network access and are deliberately out of the
  default, offline scope.

## Direction

The spine (risk model + corpus + per-ecosystem parser interface) is built to be
extended: new ecosystems (RubyGems, Maven, NuGet, Composer) are a clean
`Ecosystem` addition; new behavioral rules are a pattern entry with a
false-positive note. An opt-in online enrichment mode — clearly separated, off
by default — is the natural post-v1 step for teams who want the
registry-metadata signals the offline scope excludes.
