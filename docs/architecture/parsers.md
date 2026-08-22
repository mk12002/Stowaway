# Parsers (the ecosystems)

The four parsers sit at the **top of the hourglass**. Each turns one ecosystem's
messy formats into the same three clean objects, so the rules below never see a
raw file. Every parser subclasses the `Ecosystem` ABC in `ecosystems/base.py`.

## What a parser produces

Onto a `ScanContext`, a parser emits:

- **`PackageRef`** — a dependency as *declared* in a manifest (name, normalized
  name, version range, `declared_in` path).
- **`LockedPackage`** — a dependency as *pinned* in a lockfile (integrity hash,
  registry URL, depth, line).
- **`InstallScript`** — code that runs at install time (the text, its language,
  and its origin).

## The install-time execution vector, per ecosystem

This is the crux of R3 (install-hook behavior), and it differs by ecosystem —
an **honest scope statement per ecosystem** is part of the design.

| Ecosystem | Manifests | Install-time vector | Notes |
|---|---|---|---|
| **npm** | `package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, (partial) `pnpm-lock.yaml` | `preinstall` / `install` / `postinstall` lifecycle scripts — **and** the JS files they invoke (`node scripts/x.js`) | The parser follows `node <file>` indirection, resolving the target with `resolve_within_root` and skipping anything outside the tree. |
| **PyPI** | `requirements.txt`, `pyproject.toml` (PEP 621 **and** Poetry), `setup.py`, `poetry.lock` | `setup.py` executes at install; `cmdclass` overrides run custom install commands (R3-CMD) | `setup.py` is parsed **statically** — never executed. |
| **Cargo** | `Cargo.toml`, `Cargo.lock` | `build.rs` build scripts (auto-detected, or the explicit `build = "…"` key) | Path/local dependencies are skipped (not registry packages). |
| **Go** | `go.mod`, `go.sum` | **None.** Go modules have no install-time execution hook. | The parser says so explicitly rather than over-applying R3 — an honest scope statement beats a noisy rule. |

## Defensive parsing (non-negotiable)

The input is hostile. Every parser obeys the same rules, enforced by review and
`tests/test_security.py`:

1. **Read only through `read_text_capped(path, ctx)`** — the single sanctioned
   file read. It confines the path to the scan root (`resolve_within_root`), caps
   the size (`MAX_FILE_BYTES = 20 MiB`), and decodes with `utf-8-sig` (tolerant
   of a Windows BOM) using `errors="replace"`.
2. **Follow attacker-named paths only via `resolve_within_root`** — e.g. npm's
   `node <file>` indirection; skip when it returns `None`. Never call `open()`,
   `read_bytes()`, or `.resolve().is_file()` directly on an influenced path.
3. **Degrade, never crash** — a malformed manifest yields a LOW "malformed"
   finding (R0), caught including `RecursionError` (a deeply nested JSON/TOML
   input must not blow the stack).
4. **Cap script analysis** — install-script text is bounded (`MAX_SCRIPT_BYTES =
   1 MiB`) so a giant hook can't dominate the scan.

## Name normalization

Detection compares **normalized** names, while the original is preserved for
display. `corpus.normalize_name(name, ecosystem)` lowercases, NFKC-folds Unicode
(so confusable codepoints collapse), and folds separators **only where the
registry itself treats them as equivalent** (PyPI treats `-` and `_` alike; npm
does not). Getting this per-ecosystem rule right is what keeps R1 both sensitive
and calibrated.

## Adding an ecosystem

Because of the hourglass, a new ecosystem is a bounded change: implement the ABC,
register it, add a corpus file, add an **inert** fixture and a test. You touch
nothing in `core`, `rules`, or `emitters`. See
[Contributing](../CONTRIBUTING.md#adding-an-ecosystem).

---

Next: **[Risk model](risk-model.md)** — how findings become priorities.
