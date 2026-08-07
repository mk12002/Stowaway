#!/usr/bin/env python3
"""Produce all three report formats programmatically.

Stowaway emits JSON (canonical), a single self-contained HTML file (no external
requests), and SARIF 2.1.0 (GitHub code scanning). Each emitter is a pure
function `emit(report) -> str`; the Report is sorted once at finalize time, so
every format is deterministic by construction.

    python examples/emit_reports.py [OUTPUT_DIR]     # default: ./stowaway-report
"""

from __future__ import annotations

import sys
from pathlib import Path

from stowaway.core.corpus import load_corpus
from stowaway.core.engine import scan
from stowaway.emitters import html_emitter, json_emitter, sarif_emitter

SAMPLE = Path(__file__).parent / "sample_project"

EMITTERS = {
    "stowaway-report.json": json_emitter.emit,
    "stowaway-report.html": html_emitter.emit,
    "stowaway-report.sarif": sarif_emitter.emit,
}


def main() -> None:
    out_dir = Path(sys.argv[1] if len(sys.argv) > 1 else "stowaway-report")
    out_dir.mkdir(parents=True, exist_ok=True)

    report = scan(SAMPLE, load_corpus(internal_prefixes=("@acme/",)))

    for filename, emit in EMITTERS.items():
        path = out_dir / filename
        path.write_text(emit(report), encoding="utf-8", newline="\n")
        print(f"wrote {path}  ({path.stat().st_size} bytes)")

    print(f"\nOpen {out_dir / 'stowaway-report.html'} in a browser for the readable report.")


if __name__ == "__main__":
    main()
