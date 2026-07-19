# Stowaway Threat Model

Stowaway is a security tool that reads untrusted input: dependency manifests,
lockfiles, and install-time source code that may have been written by an
attacker. A scanner that can be compromised by the thing it scans is worse than
no scanner. This document states Stowaway's own security stance.

## What Stowaway consumes

- Package manifests (`package.json`, `pyproject.toml`, `requirements.txt`,
  `setup.py`, `go.mod`, `Cargo.toml`).
- Lockfiles (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`,
  `go.sum`, `Cargo.lock`).
- Install-time code bodies: npm lifecycle hooks and the JS files they invoke,
  `setup.py`, `build.rs`.

All of this is treated as **hostile input**.

## Core guarantees

### 1. It never executes scanned code

Analysis is purely static. Stowaway parses source; it never imports, evals,
runs, or otherwise executes any scanned file.

- `setup.py` is analyzed with Python's `ast` module (parse to a syntax tree),
  **never** imported or run.
- npm hooks, `build.rs`, and shell commands are matched as text with regexes.
- The decoded-payload check **base64/hex-decodes** long string literals to
  inspect their leading magic bytes. Decoding is a pure byte transformation —
  the decoded content is compared against a table of known headers and then
  discarded. It is **never written to disk, deserialized, or executed.**
- There is no sandbox because there is nothing to sandbox: nothing is run.

This is the single most important property. Parsing untrusted code that you
then execute would make Stowaway itself the vulnerability.

### 2. It never touches the network at scan time

No scan-time code path opens a socket, resolves a hostname, or makes an HTTP
request. The popularity corpus ships as static, versioned text files inside the
package. This is enforced by `tests/test_offline_guarantee.py`, which disables
`socket.socket` and `socket.create_connection` and asserts that every fixture
still scans cleanly.

Registry-metadata enrichment (publish dates, maintainer changes, download
counts) would require network access and is deliberately **out of scope**. If
an opt-in online mode is ever added, it will be clearly separated and off by
default.

### 3. It degrades gracefully on malformed input

Tampering sometimes looks like corruption, and a scanner that crashes on a bad
file can be silenced by feeding it one. Stowaway:

- caps file sizes (`MAX_FILE_BYTES`, default 20 MiB) and truncates install
  scripts for analysis (`MAX_SCRIPT_BYTES`, 1 MiB);
- caps the number of files walked (`MAX_FILES_WALKED`) against pathological
  trees;
- decodes tolerantly (`utf-8-sig` with `errors="replace"`), so BOMs and
  non-UTF-8 bytes never crash the scan;
- turns a manifest/lockfile that fails to parse into a **LOW finding (R0)**,
  not an exception — the malformed file is surfaced, not silently skipped;
- catches **`RecursionError`** at every parse site, so a deeply-nested JSON or
  TOML lockfile becomes a graceful LOW finding instead of crashing the scan
  (a denial-of-service vector);
- never follows symlinks while walking the tree.

### Confinement to the scan root (no arbitrary file reads)

Every file read goes through `read_text_capped`, which first calls
`resolve_within_root`: it fully resolves the candidate path *and* the scan root
and reads the file **only if the resolved path stays inside the resolved root.**
This defeats two arbitrary-file-read vectors on untrusted input:

- **Path traversal via install hooks.** An npm hook like
  `postinstall: "node ../../etc/secret.js"` names an attacker-controlled path.
  Without confinement, Stowaway would read that out-of-tree file and copy its
  contents into the report. The invoked path is confined to the scan root
  before the filesystem is touched; an escaping path is refused with a warning,
  never read.
- **Symlink escape.** A manifest that is a symlink to a file outside the tree
  (e.g. `package.json → /etc/passwd`) resolves outside the root and is refused.

Because both the candidate and the root are fully resolved, a scan root that is
*itself* a symlink (e.g. macOS `/tmp`) still matches correctly.

### Bounded decoding

The decoded-payload check (R3-B5) base64/hex-decodes only the **leading
`_MAGIC_PREFIX_CHARS` (24) characters** of a literal — enough to read any magic
number, never the whole (up to ~1 MB) blob. This bounds CPU and memory
regardless of blob size, closing a decode-amplification vector. Decoding remains
a pure byte transformation: the prefix is compared to a table of known headers
and discarded — never written, deserialized, or executed.

### Regex safety

All detection regexes run over untrusted, size-capped input. They avoid nested
quantifiers that cause catastrophic (exponential) backtracking; the worst case
is linear backtracking bounded by the 1 MiB script cap. A regression test
(`test_behavior_scan_bounded_on_pathological_input`) feeds a ~700 KB adversarial
script and asserts the scan completes in well under the timeout.

Parser fuzzing / malformed-input handling is covered in
`tests/test_edge_cases.py` (empty, huge, malformed JSON/TOML, non-UTF-8,
zero-dependency, lockfile-without-manifest, BOM). The hardening guarantees above
have dedicated regression tests in `tests/test_security.py` (path traversal,
symlink escape, deep-nesting DoS, ReDoS, and decode bounding).

## What Stowaway does with the data it reads

Install-time code and lockfiles can contain sensitive-looking paths (a
fixture's credential-path *mention* is exactly what B3 detects). Stowaway does
**nothing** with any path it reads except report on it locally. It:

- writes reports only to the `--out` directory you specify;
- makes no network calls, so nothing is transmitted anywhere;
- keeps no state between runs and phones nothing home.

The evidence snippets in reports are truncated substrings of the scanned files,
included so findings are traceable. They are local report content.

## Supply chain of Stowaway itself

Stowaway has **zero runtime dependencies** — it is standard-library only. A
security tool's own dependency tree is an attack surface, so we keep it empty.
Development dependencies (`pytest`, `ruff`, `mypy`) are not shipped and are not
required to run a scan.

## Non-goals / residual risk

- **The static-analysis arms race favors attackers over time.** Determined
  obfuscation can evade text patterns. Stowaway raises the cost of the common
  shapes; it does not claim to see through everything. Findings carry
  confidence marks for exactly this reason.
- **Stowaway is not a CVE/SCA scanner or a license scanner.** It complements
  those tools; it does not replace them.
- **A clean scan is evidence, not proof.**

## Reporting a vulnerability in Stowaway

If you find a way to make Stowaway execute scanned code, make a network call at
scan time, or crash on a crafted input, please open a security report through
the repository's security channel rather than a public issue.
