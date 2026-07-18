# Stowaway

**Offline software supply-chain integrity scanner.**

The supply-chain threat in three sentences: attackers publish **typosquats** —
packages one keystroke away from famous names — and wait for a mistyped
`npm install`. They exploit **dependency confusion**, registering your internal
package names on public registries so resolvers fetch their code instead of
yours. And they hide **install-hook malware** — code that runs the moment a
package is installed, before you ever import it — behind obfuscation and
tampered lockfiles.

Stowaway statically analyzes a project's dependency manifests, lockfiles, and
install-time code across **npm, PyPI, Go, and Cargo**, and detects the attack
patterns advisory databases miss. It is fully **offline** (no network access
at scan time), fully **static** (scanned code is never executed), and
**deterministic** (same input, byte-identical output). It complements CVE/SCA
scanners; it does not replace them.

## Install

```sh
git clone <this-repository>
cd stowaway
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

# Tell Stowaway about your internal package namespace to enable
# high-confidence dependency-confusion checks
stowaway scan . --internal-prefix mycorp- --internal-prefix @mycorp/

# See every rule and its false-positive characteristics
stowaway rules list
```

Exit codes: `0` clean (or below the `--fail-on` threshold), `1` gate tripped,
`2` usage error.

## What a report tells you

Each finding carries: the **rule** that fired, the **package**, concrete
**evidence** (file:line and the matched snippet), a **severity**
(INFO..CRITICAL), a **confidence** (LOW/MEDIUM/HIGH — heuristics are
probabilistic and Stowaway says so), and a concrete **remediation** (e.g.
*remove `requets`; pin the intended `requests`*).

Per-package findings are combined into a **priority** (P0..P3):

- Combination escalations resolve first: install-time **network access plus
  environment harvesting in the same script** is the classic exfiltration
  shape and escalates straight to CRITICAL/P0, even though each signal alone
  is often innocent.
- Corroboration outranks isolated signals: two independent MEDIUM findings on
  one package beat one low-confidence HIGH.
- The project-level **risk score** (0–100) uses a transparent formula printed
  in every report footer: `100 − 40·P0 − 15·P1 − 5·P2 − 1·P3`, floored at 0.

### Sample walkthrough

Running `stowaway scan tests/fixtures/npm-project --format html` against the
bundled (inert) demonstration fixture produces a report showing:

1. **Executive band** — score, P0–P3 counts, one-line headline.
2. **Findings table** — the fixture's `postinstall` script trips R3-B1
   (network API at install) and R3-B2 (bulk environment enumeration); because
   both fire in the *same script*, the risk model escalates the package to
   CRITICAL/P0 with the escalation named in the "rules fired" column.
3. **Lockfile findings** — a dependency resolving from an IP-literal
   `http://` URL (R4-REGISTRY), a sha1 integrity downgrade (R4-HASH), and a
   ghost package present in the lock but never declared (R4-DRIFT).
4. **Typosquat** — `expresz` flagged as one keyboard-adjacent edit from
   `express`, with remediation naming the intended package.
5. **Methodology footer** — the scoring formula and the limitations below.

## Rules

| Rule | Detects |
|---|---|
| R1 | Typosquatting: Damerau-Levenshtein distance 1–2 vs a bundled popularity corpus, keyboard-adjacency, homoglyphs, separator variants, npm scope-strip tricks |
| R2 | Dependency confusion: internal-namespace names resolvable from public registries; mixed-registry lockfiles |
| R3 (B1–B7) | Install-time behavior: network at install, env harvesting, credential-path access, obfuscation, payload drop, persistence — with pair-wise escalation |
| R4 | Lockfile integrity: manifest↔lock drift, missing/downgraded integrity hashes, registry URL anomalies |
| R5 | Structural signals: implausible version jumps (the "99.99.99" confusion shape), deep transitive chains |

`stowaway rules list` prints the full catalog including each rule's
false-positive notes.

## The popularity corpus

Typosquat detection compares names against bundled per-ecosystem lists of
widely known packages (`stowaway/data/popularity/*.txt`) — names only, no
fabricated rankings. **A stale corpus degrades typosquat recall**; the corpus
is versioned, and you can supply your own with `--corpus DIR` (a directory
containing any of `npm.txt`, `pypi.txt`, `go.txt`, `cargo.txt`).

## Using Stowaway as a CI gate

```yaml
- name: Supply-chain gate
  run: |
    pip install stowaway  # or: pip install -e path/to/stowaway
    stowaway scan . --format sarif --out reports --fail-on P0
```

The SARIF output is GitHub code-scanning compatible
(`reports/stowaway-report.sarif`).

## Extending

Adding an ecosystem means implementing the four-method `Ecosystem` ABC
(`stowaway/ecosystems/base.py`); adding a behavioral rule means adding a
pattern entry in `stowaway/rules/behavior.py`. See `CONTRIBUTING.md` —
including the **inert-fixture policy**, which is a hard rule.

## Limitations — read this

- **Offline by design.** Registry-metadata signals (maintainer changes,
  publish timestamps, download counts) require network access and are out of
  scope. They are documented as such — never simulated.
- **Static by design.** Determined obfuscation can evade static patterns; the
  arms race structurally favors attackers over time. Stowaway raises the cost
  of the common shapes; it cannot see through everything.
- **Heuristics produce false positives.** That is why every finding carries a
  confidence mark and every rule documents its false-positive modes.
  Calibration is a feature: low-confidence findings say "verify", not "block".
- **A clean scan is evidence, not proof.**
- **Partial parsers.** `pnpm-lock.yaml` support is limited (stdlib-only
  policy: no YAML parser); `.gitignore` handling is a conservative subset
  (no negation patterns). Both are surfaced as scan warnings where relevant.
- **Not an SCA/CVE matcher, not a sandbox, not a license scanner.** Stowaway
  complements those tools.

## License

Apache-2.0 — see `LICENSE`.
