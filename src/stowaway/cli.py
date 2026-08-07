"""Stowaway CLI.

Exit codes: 0 = success (no gated findings), 1 = --fail-on threshold tripped,
2 = usage or fatal error.
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

import stowaway
from stowaway.core.baseline import apply_baseline, load_baseline, serialize_baseline
from stowaway.core.corpus import load_corpus
from stowaway.core.engine import scan
from stowaway.core.models import Priority
from stowaway.emitters import html_emitter, json_emitter, sarif_emitter

_FORMATS = ("json", "html", "sarif", "all")
_EMITTERS = {
    "json": (json_emitter.emit, "stowaway-report.json"),
    "html": (html_emitter.emit, "stowaway-report.html"),
    "sarif": (sarif_emitter.emit, "stowaway-report.sarif"),
}


def _configure_logging(verbose: int, quiet: bool) -> None:
    """Attach a stderr handler to the library's `stowaway` logger.

    The library modules only call `logging.getLogger(__name__)` and log; the
    application decides where those records go. Diagnostics go to **stderr** so
    they never contaminate machine-readable output on stdout. Verbosity:
    default WARNING, `-v` INFO, `-vv` DEBUG; `--quiet` silences all but errors.
    """
    if quiet:
        level = logging.ERROR
    elif verbose >= 2:
        level = logging.DEBUG
    elif verbose == 1:
        level = logging.INFO
    else:
        level = logging.WARNING
    root = logging.getLogger("stowaway")
    root.setLevel(level)
    # Idempotent: don't stack handlers if main() is called more than once.
    if not any(getattr(h, "_stowaway_console", False) for h in root.handlers):
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("stowaway: %(levelname)s: %(message)s"))
        handler._stowaway_console = True  # type: ignore[attr-defined]
        root.addHandler(handler)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="stowaway",
        description=(
            "Offline software supply-chain integrity scanner: typosquats, "
            "dependency confusion, malicious install-time behavior, lockfile "
            "tampering. Static analysis only — scanned code is never executed "
            "and no network access happens at scan time."
        ),
    )
    sub = parser.add_subparsers(dest="command")

    p_scan = sub.add_parser("scan", help="scan a project directory")
    p_scan.add_argument("path", nargs="?", default=".", help="project root (default: cwd)")
    p_scan.add_argument("--format", choices=_FORMATS, default="html")
    p_scan.add_argument("--out", default="./stowaway-report", help="output directory")
    p_scan.add_argument(
        "--fail-on",
        choices=("P0", "P1", "P2", "P3"),
        default=None,
        help="exit non-zero if any package is assessed at or above this priority",
    )
    p_scan.add_argument(
        "--ecosystems",
        default=None,
        help="comma-separated subset: npm,pypi,go,cargo (default: all)",
    )
    p_scan.add_argument(
        "--internal-prefix",
        action="append",
        default=[],
        metavar="PREFIX",
        help="internal package-name prefix (repeatable); enables high-confidence dependency-confusion checks",
    )
    p_scan.add_argument("--corpus", default=None, help="directory of <ecosystem>.txt corpus overrides")
    p_scan.add_argument(
        "--baseline",
        default=None,
        metavar="PATH",
        help="suppress findings whose fingerprint is listed in this baseline file",
    )
    p_scan.add_argument(
        "--write-baseline",
        default=None,
        metavar="PATH",
        help="write a baseline suppressing all current findings, then exit 0",
    )
    p_scan.add_argument("--quiet", action="store_true")
    p_scan.add_argument(
        "-v",
        "--verbose",
        action="count",
        default=0,
        help="log scan progress to stderr (-v info, -vv debug)",
    )

    p_rules = sub.add_parser("rules", help="rule catalog commands")
    p_rules.add_argument("action", choices=("list",))

    sub.add_parser("version", help="print version")
    return parser


def _cmd_scan(args: argparse.Namespace) -> int:
    _configure_logging(args.verbose, args.quiet)
    root = Path(args.path)
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 2

    ecosystems = None
    if args.ecosystems:
        ecosystems = [e.strip() for e in args.ecosystems.split(",") if e.strip()]
        unknown = [e for e in ecosystems if e not in ("npm", "pypi", "go", "cargo")]
        if unknown:
            print(f"error: unknown ecosystem(s): {', '.join(unknown)}", file=sys.stderr)
            return 2

    try:
        corpus = load_corpus(args.corpus, tuple(args.internal_prefix))
    except OSError as exc:
        print(f"error: cannot load corpus: {exc}", file=sys.stderr)
        return 2

    report = scan(root, corpus, ecosystems)

    # --write-baseline: emit a suppression file for the current findings, exit 0.
    if args.write_baseline:
        Path(args.write_baseline).write_text(
            serialize_baseline(report), encoding="utf-8", newline="\n"
        )
        if not args.quiet:
            print(
                f"wrote baseline suppressing {len(report.findings)} finding(s) "
                f"to {args.write_baseline}"
            )
        return 0

    suppressed = 0
    if args.baseline:
        suppressed = apply_baseline(report, load_baseline(args.baseline))

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    formats = ["json", "html", "sarif"] if args.format == "all" else [args.format]
    written: list[Path] = []
    for fmt in formats:
        emit_fn, filename = _EMITTERS[fmt]
        out_path = out_dir / filename
        out_path.write_text(emit_fn(report), encoding="utf-8", newline="\n")
        written.append(out_path)

    if not args.quiet:
        counts = report.priority_counts()
        print(f"stowaway v{report.tool_version} — scanned {root}")
        print(
            f"  ecosystems: {', '.join(report.ecosystems_scanned) or 'none detected'}"
        )
        print(
            f"  score {report.project_score}/100 | "
            f"P0:{counts['P0']} P1:{counts['P1']} P2:{counts['P2']} P3:{counts['P3']} "
            f"| {len(report.findings)} finding(s)"
            + (f" ({suppressed} suppressed by baseline)" if suppressed else "")
        )
        for w in report.warnings:
            print(f"  warning: {w}")
        for path in written:
            print(f"  wrote {path}")

    if args.fail_on:
        threshold = Priority[args.fail_on]
        gated = report.findings_at_or_above(threshold)
        if gated:
            if not args.quiet:
                print(
                    f"  FAIL: {gated} package(s) at or above {args.fail_on}",
                    file=sys.stderr,
                )
            return 1
    return 0


def _cmd_rules_list() -> int:
    from stowaway.rules import rule_catalog

    print("Stowaway rule catalog\n")
    for entry in rule_catalog():
        print(f"{entry['id']:12s} {entry['name']}")
        print(f"{'':12s} {entry['description']}")
        print(f"{'':12s} False positives: {entry['fp_note']}\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "version":
        print(f"stowaway {stowaway.__version__}")
        return 0
    if args.command == "rules":
        return _cmd_rules_list()
    if args.command == "scan":
        return _cmd_scan(args)
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
