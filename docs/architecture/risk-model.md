# Risk model

The risk model (`core/risk.py`) turns a package's raw findings into one
**priority** (P0–P3) and folds all priorities into a **project score** (0–100).
This is where calibration lives — *calibration is the product*. The complete
`(rule combination → expected priority)` truth table is
[`tests/test_risk.py`](https://github.com/mk12002/Stowaway/blob/main/tests/test_risk.py),
and it is the **specification** for this module: the code serves the table, not
the other way round.

## Inputs to an assessment

For each package, `assess(package, findings)` computes:

- **`max_severity`** — the strongest single finding (`INFO < LOW < MEDIUM < HIGH < CRITICAL`).
- **`max_confidence`** — heuristics are probabilistic; confidence is first-class
  (`LOW < MEDIUM < HIGH`).
- **`corroborating_rules`** — the count of **distinct** rule ids that fired at
  MEDIUM+ severity on this package.
- **`escalations`** — combination escalations (below), resolved *first*.

## Combination escalations resolve first

Single install-time signals are often innocent (telemetry, a legitimate native
binary download). The detection value is in the **combination**.

```mermaid
flowchart TD
  F[Findings for one package] --> E{Combination present?}
  E -->|"B1/B2/B3 pair in the same script"| B7[R3-B7 → effective CRITICAL → P0]
  E -->|"R1 typosquat + any R3 behavior"| RR[R1+R3 corroboration escalation]
  E -->|no| SEV[Map by max severity + confidence + corroboration]
```

- **R3-B7** — any **two of B1 (network), B2 (env harvest), B3 (credential
  access)** co-occurring in the *same* install script → effective **CRITICAL** →
  **P0**. The classic exfiltration shape.
- **R1 + R3** — a typosquatted name that *also* behaves at install time is
  near-certain malice; independent rules corroborating on one package.

## Priority precedence

After escalations, the mapping (mirroring the truth table):

| Effective severity | Condition | Priority |
|---|---|---|
| CRITICAL (or any escalation) | — | **P0** |
| HIGH | a P0-alone rule fired at HIGH confidence | **P0** |
| HIGH | HIGH confidence ≥ MEDIUM, **or** ≥ 2 corroborating rules | **P1** |
| HIGH | single low-confidence heuristic | **P2** — *verify, don't block* |
| MEDIUM | ≥ 2 independent rules corroborate | **P1** |
| MEDIUM | single signal | **P2** |
| LOW / INFO | — | **P3** |

The **P0-alone rules** — where a single HIGH/HIGH firing is enough to block —
are deliberately narrow: `R3-B3` (credential-path access), `R3-B5` (payload
drop), `R3-B6` (persistence), and `R2` (explicit, user-configured dependency
confusion). Everything else needs confidence or corroboration to reach P0.

Two design commitments are visible here:

- **Corroboration outranks an isolated signal.** Two independent MEDIUMs beat one
  low-confidence HIGH.
- **Low-confidence HIGH says "verify," not "block."** An isolated high-severity
  heuristic with weak confidence lands at P2 on purpose — the false-positive cost
  of blocking it is too high.

## The project score

```
score = max(0, 100 − 40·P0 − 15·P1 − 5·P2 − 1·P3)
```

A clean project scores **100**; any single **P0 drops it to 60 or below**. The
formula is printed in every report footer — the score is transparent, never a
black box.

## Why the truth table comes first

Because the specification is a table of expected outputs, calibration changes are
made by **editing the table and making the code satisfy it** — not by nudging
thresholds until a demo looks right. A reviewer can read the intended behavior
without reading the implementation. See
[Methodology](../methodology/detection-and-calibration.md).

---

Next: **[Emitters](emitters.md)** — deterministic JSON, self-contained HTML, and
SARIF.
