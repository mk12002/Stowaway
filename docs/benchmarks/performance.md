# Performance

Stowaway is offline, so latency is **purely CPU-bound** — there are no network
round-trips, and a scan takes the same time in an air-gapped runner as on a
laptop. The numbers below are **real measurements**, reproducible with the
harness in
[`benchmarks/`](https://github.com/mk12002/Stowaway/tree/main/benchmarks).

## Measured results

Reference environment: **Python 3.11, Windows (AMD64)**, corpus warmed once. Times
are wall-clock per scan.

| Workload | Time |
|---|---|
| Typical project — one manifest, ~5 declared deps | **~8 ms** |
| npm fixture — manifest + lockfile + install hook | **~16 ms** |
| Large **lockfile** — 5,000 locked entries, ~20 declared deps | **~1.2 s** |
| Large **manifest** — 1,000 declared deps | **~3.5 s** |

Bundled popularity corpus: **782 names across 4 ecosystems**.

## What drives the cost

Two different things scale, and it's worth knowing which:

- **Lockfile size** is cheap per entry. A 5,000-entry lockfile with a normal
  manifest scans in about a second — that work is R4/R5 structural checks, which
  are close to linear in lockfile size.
- **The number of *declared* dependencies** is the real driver, because R1
  (typosquatting) computes a nearest-neighbor distance from every declared name
  against the whole corpus — roughly `O(declared × corpus)`. That is why 1,000
  *declared* deps (~3.5 s) costs more than 5,000 *locked* entries (~1.2 s).

For essentially every real project this is irrelevant — manifests declare tens of
direct dependencies, not thousands, so scans finish in tens of milliseconds. The
scaling note matters only for pathological or generated manifests, and it points
at the obvious future optimization (indexing the corpus for candidate generation
instead of a full linear pass).

## Reproducing

```sh
python benchmarks/run_performance.py
```

The script warms the corpus, times the bundled sample and fixtures, and
constructs synthetic large-lockfile / large-manifest inputs in a temp directory.
Numbers vary with hardware and Python version; the **shape** (declared-dep count
dominates) is stable.

See also **[calibration](../CALIBRATION.md)** — the false-positive axis measured
on real public projects.
