# Benchmarks

Reproducible harnesses for the two axes a scanner is measured on. Both are
offline and standard-library only (they import `stowaway`); neither fabricates
numbers — they print whatever the current build actually produces.

| Script | Axis | What it does |
|---|---|---|
| [`run_performance.py`](run_performance.py) | **Speed** | Times representative workloads (bundled sample/fixtures + synthetic large manifests). |
| [`run_calibration.py`](run_calibration.py) | **False positives** | Scans real, clean projects and reports findings; a clean project should score 100/100. |

## Performance

```sh
python benchmarks/run_performance.py
```

Prints a table for a typical project, the npm fixture, a large lockfile, and a
large manifest, plus the corpus size and the environment. Interpretation and the
reference numbers are in
[docs/benchmarks/performance.md](../docs/benchmarks/performance.md). The headline:
cost is driven by the number of **declared** dependencies (R1's nearest-neighbor
pass), not lockfile size.

## Calibration (false positives)

```sh
# Check out some real, clean projects first, then:
python benchmarks/run_calibration.py path/to/flask path/to/express path/to/ripgrep
# or:
python benchmarks/run_calibration.py --root ./calibration-corpus
```

This measures the **false-positive axis only** — it does not prove detection.
True positives are proven by the inert fixture suite
([`tests/test_ecosystems.py`](../tests/test_ecosystems.py)), which asserts exact
rule firings on benign mimics of each attack class. The published calibration
result (0 false positives across 153 real dependencies in Flask, Express,
ripgrep, and kubectl) and the exact reproduction steps are in
[docs/CALIBRATION.md](../docs/CALIBRATION.md).

> **Why not vendor the real projects here?** Checking third-party project trees
> into this repo would bloat it and entangle their licenses. The harness scans
> whatever you point it at, so the measurement stays reproducible without
> vendoring. This is also why the numbers you get are genuinely *yours*, run on
> *your* checkout — not a screenshot to trust.
