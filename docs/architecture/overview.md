# Architecture overview

Stowaway is a **layered, one-pass pipeline shaped like an hourglass**. This page
is the map: the layers, the strict dependency direction, the six-stage pass, and
the end-to-end journey of a single finding. The pages that follow zoom into each
box.

## The package layout

```
src/stowaway/
├── core/                 # depends on NOTHING internal
│   ├── models.py         # shared data types (Finding, PackageRef, ScanContext, Report)
│   ├── risk.py           # severity + confidence + corroboration -> priority, score
│   ├── corpus.py         # popularity corpus + name-matching algorithms
│   ├── baseline.py       # VEX-lite suppression
│   └── engine.py         # the orchestrator (the one core module allowed to import up)
├── ecosystems/           # depends on core
│   ├── base.py           # the Ecosystem ABC + the sanctioned safe-read helpers
│   ├── npm_eco.py  pypi_eco.py  go_eco.py  cargo_eco.py
├── rules/                # depends on core + corpus
│   ├── typosquat.py (R1)  confusion.py (R2)  behavior.py (R3/B1–B7)
│   ├── lockfile.py (R4)   structure.py (R5)
├── emitters/             # depends on core
│   ├── json_emitter.py  html_emitter.py  sarif_emitter.py
├── data/popularity/      # bundled static corpus (npm.txt, pypi.txt, go.txt, cargo.txt)
└── cli.py                # the command-line entry point (wires everything)
```

## The dependency rule

Dependencies point in **one direction only — toward a stable `core`**. Nothing in
`core/models.py`, `core/risk.py`, `core/corpus.py`, or `core/baseline.py` imports
from `ecosystems`, `rules`, or `emitters`.

```mermaid
flowchart TD
  CLI[cli.py] --> ENG[core/engine.py]
  ENG --> ECO[ecosystems]
  ENG --> RUL[rules]
  ENG --> EMI[emitters]
  ECO --> CORE[core: models / risk / corpus / baseline]
  RUL --> CORE
  RUL --> COR[corpus]
  EMI --> CORE
  COR --> CORE
```

The payoff is testability: `tests/test_risk.py` imports only `core.models` and
`core.risk`, so the **entire calibration specification runs with no parsers and
no manifests in existence**. That is the layering paying for itself.

### The one deliberate exception: the engine

Orchestration inherently means "know about all the pieces," so `core/engine.py`
is the single component allowed to import upward into `ecosystems` and `rules`.
It does so **inside the `scan()` function**, not at module top level — which keeps
`import stowaway.core.models` free of heavy transitive imports and keeps the
truth-table tests fast and isolated. A controlled, localized exception, not a
hole in the principle.

## The one-pass pipeline

A single scan is one pass through six stages:

```mermaid
flowchart LR
  A[Project directory] --> B[1 · Walk &amp; discover]
  B --> C[2 · Per-ecosystem parse → ScanContext]
  C --> D[3 · Run 5 rules → Findings]
  D --> E[4 · Risk model → priorities + score]
  E --> F[5 · Finalize → stable sort]
  F --> G[6 · Emit → JSON / HTML / SARIF + exit code]
```

| Stage | Where | What it does |
|---|---|---|
| 1 Walk & discover | `engine.walk_project` | Recurse the tree, skip vendored dirs & `.gitignore`d paths, never follow symlinks, cap files walked; return only the allow-listed manifest/lockfile names. |
| 2 Parse | `Ecosystem.scan` | Each ecosystem turns its raw formats into a uniform `ScanContext` of `PackageRef` / `LockedPackage` / `InstallScript`. The **only** stage that touches file formats. |
| 3 Rules | `rules/*.run(ctx, corpus)` | Five pure functions produce `Finding`s from the context. |
| 4 Risk model | `risk.apply_risk_model` | Group by package → per-package `RiskAssessment` (P0–P3), project score (0–100). Combination escalation and corroboration happen here. |
| 5 Finalize | `Report.finalize` | Stable sort of everything, so output is deterministic. |
| 6 Emit + gate | `emitters/*`, `cli` | Serialize to the requested format(s); `--fail-on` sets the exit code. |

## The hourglass — the key idea

```mermaid
flowchart TD
  subgraph TOP[Wide top: 4 messy formats]
    NPM[npm parser]
    PYPI[PyPI parser]
    GO[Go parser]
    CARGO[Cargo parser]
  end
  NPM --> WAIST
  PYPI --> WAIST
  GO --> WAIST
  CARGO --> WAIST
  WAIST[["ScanContext — the narrow waist<br/>(PackageRef · LockedPackage · InstallScript)"]]
  WAIST --> R1[R1 typosquat]
  WAIST --> R2[R2 confusion]
  WAIST --> R3[R3 behavior]
  WAIST --> R4[R4 lockfile]
  WAIST --> R5[R5 structure]
  subgraph BOTTOM[Wide bottom: 5 rules → risk → 3 emitters]
    R1
    R2
    R3
    R4
    R5
  end
```

All ecosystem-specific mess is confined to the **top** (the parsers). All
detection logic lives at the **bottom** (the rules), operating only on the narrow
waist. A rule does not know or care whether a `PackageRef` came from
`package.json` or `Cargo.toml`.

This is why Stowaway supports **N ecosystems and M rules with roughly N + M code,
not N × M**. Add an ecosystem → all five rules work on it immediately (where
applicable). Add a rule → it works on all four ecosystems immediately. When you
extend Stowaway you are almost always adding to the top or the bottom — never
widening the waist.

### The cost of the hourglass

The waist is **lossy on purpose**. A rule sees a `PackageRef` and an
`InstallScript`, not the raw file — so a rule cannot use an ecosystem detail the
parser didn't surface. A rule needing, say, npm's `peerDependencies` requires
*first* extending the model (`core/models.py`) and the parser, then the rule.
Widening the waist is a bigger decision than adding a rule, because every parser
and rule sees it. That is why the data model is the system's true center of
gravity.

## One finding, end to end

Tracing the `expresz` typosquat from the sample project:

1. **Walk** — the engine finds `package.json`.
2. **Parse** — `npm_eco` emits `PackageRef(name="expresz", normalized="expresz", ecosystem="npm", declared_in="package.json")`.
3. **Rule** — `typosquat.run` finds `expresz` is one keyboard-adjacent edit from `express` (a top-tier package) and emits `Finding(rule_id="R1", severity=HIGH, confidence=HIGH, …)`.
4. **Risk** — `apply_risk_model` groups by package; one HIGH R1 with no behavior → `Priority.P1`.
5. **Finalize** — sorted by `(priority, ecosystem, normalized, rule_id, …)`.
6. **Emit** — each emitter serializes it deterministically; `--fail-on P1` exits 1.

Every finding in every scan takes exactly this journey.

---

Next: **[Engine & walker](engine-and-walker.md)** — how discovery stays bounded
and safe on untrusted trees.
