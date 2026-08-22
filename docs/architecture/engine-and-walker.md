# Engine & walker

The engine (`core/engine.py`) orchestrates the one pass and owns file discovery.
Because the scanned tree is **untrusted input**, discovery is where the first
line of hardening lives.

## `scan()` — the orchestrator

```python
def scan(root, corpus, ecosystems=None, generated_at=None) -> Report
```

1. Build an empty `Report` stamped with the tool version and a single ISO-8601
   `generated_at` timestamp — **the only source of nondeterminism in the whole
   system**. Pin it (as the tests and examples do) and every emitter is
   byte-reproducible.
2. If the target is not a directory, warn and return early (fail soft).
3. `walk_project(root)` → the discovered manifest/lockfile paths.
4. For each selected ecosystem: parse → `ScanContext`; skip ecosystems with no
   manifests or lockfiles; collect parser-level findings (R0 malformed) and run
   all five rules.
5. `apply_risk_model(report)` then `report.finalize()` (stable sort).

Progress is logged through the standard `logging` module
(`logging.getLogger("stowaway.core.engine")`). The library never configures a
handler — that is the CLI's job — so `import stowaway` stays silent unless the
caller opts in (`stowaway scan … -v`).

## The walker — bounded and safe by construction

`walk_project` uses `os.walk(root, followlinks=False)` and applies four bounds:

| Bound | Mechanism | Why |
|---|---|---|
| **No symlink following** | `followlinks=False` | A symlinked directory can't redirect the walk outside the tree. |
| **Vendored trees excluded** | `DEFAULT_EXCLUDED_DIRS` (`node_modules`, `vendor`, `target`, `.git`, `.venv`, `site-packages`, …) | Third-party trees would drown the scan in noise; your *own* manifests are what matter. |
| **`.gitignore` subset** | exact names, trailing-slash dirs, and simple globs | Respect the project's own ignore intent. Negation (`!`) and anchored-path semantics are **not** implemented (documented limitation). |
| **File-count cap** | `MAX_FILES_WALKED = 200_000` | A pathological tree can't make the walk run unbounded; the scan degrades to *partial* with a warning. |

Only files whose names are in a fixed allow-list are ever returned —
`package.json`, `package-lock.json`, `requirements.txt`, `pyproject.toml`,
`Cargo.toml`, `go.mod`, and so on. **Everything else, including every binary, is
skipped without being opened.**

The scanned repo's `.gitignore` is itself untrusted, so its consumption is
bounded too (`_MAX_GITIGNORE_PATTERNS = 5000`, `_MAX_GITIGNORE_PATTERN_LEN =
256`) — defense in depth against a hostile ignore file.

## Where the confinement guarantee is enforced

The walker finds files; the **parsers read them** — and every read goes through
`read_text_capped` / `resolve_within_root` in `ecosystems/base.py`, which confine
every read to the scan root and cap its size. That is the arbitrary-file-read
guard, covered in **[Parsers](parsers.md)** and the
[threat model](../THREAT_MODEL.md).

---

Next: **[Parsers](parsers.md)** — turning four messy formats into one clean
context.
