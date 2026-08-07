# Stowaway

**Offline software supply-chain integrity scanner** — catches the attacks that
have no CVE: **typosquatting**, **dependency confusion**, **malicious
install-time behavior**, and **lockfile tampering**, across **npm, PyPI, Go, and
Cargo**.

![Stowaway HTML report — executive summary and findings table](images/report-hero.png)

Stowaway is fully **offline** (zero network I/O at scan time), fully **static**
(scanned code is never executed), and **deterministic** (same input →
byte-identical output). It emits **JSON, self-contained HTML, and SARIF 2.1.0**
with a `--fail-on` CI merge gate. It *complements* CVE/SCA scanners — it does not
replace them.

## The threat in three sentences

Attackers publish **typosquats** — packages one keystroke from famous names — and
wait for a mistyped install. They exploit **dependency confusion**, registering
your *internal* package names on public registries so resolvers fetch their code
instead of yours. And they hide **install-hook malware** — code that runs the
moment a package is installed, before you ever `import` it — behind obfuscation
and tampered lockfiles.

## Install

```sh
git clone https://github.com/mk12002/Stowaway
cd Stowaway
pip install -e .
```

Python 3.11+. **Zero runtime dependencies** — a security tool's own dependency
tree is an attack surface, so Stowaway is standard-library only.

## Quickstart

```sh
# Scan the current directory, write an HTML report to ./stowaway-report/
stowaway scan .

# Everything, all formats, CI gate on P0 findings
stowaway scan . --format all --out ./stowaway-report --fail-on P0

# Tell Stowaway about your internal namespace for high-confidence
# dependency-confusion checks (repeatable)
stowaway scan . --internal-prefix mycorp- --internal-prefix @mycorp/

# See every rule and its false-positive characteristics
stowaway rules list
```

Exit codes: `0` clean (or below the `--fail-on` threshold), `1` gate tripped,
`2` usage error.

## How it works

![Stowaway scan pipeline](images/architecture.svg)

A single pass: walk the tree (excluding vendored trees and `.gitignore`d paths,
with size caps), hand each ecosystem's manifests/lockfiles/install-hooks to its
parser, run all five rule families over the resulting `ScanContext`, fold the
findings into per-package priorities via the risk model, and emit. Every stage
is offline and deterministic; nothing scanned is ever executed.

## Detection rules

| Rule | Detects |
|---|---|
| **R1** Typosquatting | Damerau-Levenshtein distance 1–2, keyboard adjacency, homoglyphs, transpositions, plus structural transforms (affix augmentation, token reordering, pluralization, delimiter folding, npm scope-strip) |
| **R2** Dependency confusion | internal-namespace names resolvable from public registries; mixed-registry lockfiles |
| **R3** Install-time behavior (B1–B7) | network at install, env harvesting, credential-path access, obfuscation, payload drop (incl. decoded-payload magic-byte detection), persistence — with pair-wise combination escalation to CRITICAL |
| **R4** Lockfile integrity | manifest↔lock drift, missing/downgraded integrity hashes, registry-URL anomalies |
| **R5** Structural signals | implausible version jumps, deep transitive chains |

## Where to next

- **[Vision & scope](VISION.md)** — what it is, who it's for, non-goals.
- **[How it compares](COMPARISON.md)** — GuardDog, OSSGadget, Packj, SCA scanners, and the research literature.
- **[Calibration](CALIBRATION.md)** — real-world false-positive results (0 across 153 real dependencies).
- **[Threat model](THREAT_MODEL.md)** — Stowaway's own security stance; it parses untrusted input and never executes it.
- **[Contributing](CONTRIBUTING.md)** — adding ecosystems/rules; the inert-fixture law.

The runnable [`examples/`](https://github.com/mk12002/Stowaway/tree/main/examples)
show both the Python API and the CLI against a self-contained inert sample.
