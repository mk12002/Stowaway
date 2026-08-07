# Changelog

All notable changes to Stowaway are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- `-v` / `--verbose` flag on `stowaway scan` — logs scan progress to **stderr**
  (`-v` info, `-vv` debug) via the standard `logging` module. Machine-readable
  output on stdout stays uncontaminated.
- [`examples/`](examples/) — runnable Python-API and CLI examples (scan, CI gate,
  baseline workflow, multi-format emit) against a self-contained inert sample
  project.
- `SECURITY.md`, `CODE_OF_CONDUCT.md`, and this `CHANGELOG.md`.
- Documentation site (MkDocs Material) and GitHub community health files.

### Changed
- **Internal:** migrated to a `src/` package layout (`src/stowaway/`). No change
  to the public import path (`import stowaway`) or the `stowaway` CLI.
- Library modules now emit structured `logging` records; the library never
  configures handlers itself (that is the CLI's job), so `import stowaway` stays
  silent unless the caller opts in.

## [0.1.0] - 2026-08-07

Initial public release. Offline software supply-chain integrity scanner for
**npm, PyPI, Go, and Cargo** — catches the attacks that have no CVE.

### Added
- **R1 Typosquatting** — Damerau-Levenshtein distance (length-scaled), keyboard
  adjacency, homoglyph folding, transpositions, plus structural transforms
  (prefix/suffix augmentation, token reordering, pluralization, delimiter
  folding, npm scope-strip).
- **R2 Dependency confusion** — internal-namespace names resolvable from public
  registries (`--internal-prefix`), and mixed-registry lockfiles.
- **R3 Install-time behavior (B1–B7)** — network at install, environment
  harvesting, credential-path access, obfuscation, payload drop (including
  decoded-payload magic-byte detection), and persistence — with pair-wise
  combination escalation to CRITICAL.
- **R4 Lockfile integrity** — manifest↔lock drift, missing/downgraded integrity
  hashes, registry-URL anomalies.
- **R5 Structural signals** — implausible version jumps, deep transitive chains.
- **Deterministic risk model** — per-package priorities (P0–P3) from severity +
  confidence + corroboration, with a transparent project-score formula.
- **Output formats** — canonical JSON, self-contained HTML (no external
  requests), and SARIF 2.1.0 with `partialFingerprints`.
- **CI merge gate** — `--fail-on {P0,P1,P2,P3}` with conventional exit codes.
- **Baseline suppression (VEX-lite)** — accept reviewed findings by stable
  fingerprint (`--write-baseline` / `--baseline`); fails open.
- **Parser hardening** — every read is root-confined and size-capped; malformed
  input yields a LOW finding, never a crash; `RecursionError` is caught; ReDoS
  and decode-amplification are mitigated.
- **Zero runtime dependencies** — standard library only, by design.

[Unreleased]: https://github.com/mk12002/Stowaway/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/mk12002/Stowaway/releases/tag/v0.1.0
