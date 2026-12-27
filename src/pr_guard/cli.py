"""pr-guard command line interface.

Exit codes: 0 = clean / no duplicates, 1 = findings at or above the
--fail-on severity (or likely duplicates found), 2 = usage/runtime error.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .core import SEVERITIES, scan_path, severity_rank
from .dup import DupError, find_duplicates

ICONS = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW"}


def _render_table(findings, files) -> str:
    if not findings:
        return f"PR Guard: no findings in {len(files)} workflow file(s). Clean."
    lines = [f"PR Guard: {len(findings)} finding(s) in {len(files)} workflow file(s)\n"]
    for f in findings:
        lines.append(f"[{ICONS[f.severity]}] {f.rule} {f.file}:{f.line}")
        lines.append(f"  {f.message}")
        lines.append(f"  Fix: {f.fix}")
    counts = {s: sum(1 for f in findings if f.severity == s) for s in SEVERITIES}
    lines.append(
        "\nSummary: " + ", ".join(f"{counts[s]} {s}" for s in reversed(SEVERITIES))
    )
    return "\n".join(lines)


def _render_markdown(findings, files) -> str:
    if not findings:
        return f"## PR Guard\n\nNo findings in {len(files)} workflow file(s). Clean."
    lines = [
        "## PR Guard",
        "",
        f"{len(findings)} finding(s) in {len(files)} workflow file(s).",
        "",
        "| Severity | Rule | Location | Problem | Fix |",
        "|---|---|---|---|---|",
    ]
    for f in findings:
        lines.append(
            f"| {f.severity} | {f.rule} | `{f.file}:{f.line}` | "
            f"{f.message} | {f.fix} |"
        )
    return "\n".join(lines)


def cmd_scan(args) -> int:
    root = Path(args.path)
    if not root.exists():
        print(f"pr-guard: path not found: {args.path}", file=sys.stderr)
        return 2
    findings, files = scan_path(root)
    if not files:
        print(
            f"pr-guard: no workflow YAML found under {args.path} "
            "(looked in .github/workflows/)",
            file=sys.stderr,
        )
        return 2
    min_rank = severity_rank(args.min_severity)
    shown = [f for f in findings if severity_rank(f.severity) >= min_rank]

    if args.format == "json":
        print(json.dumps(
            {
                "files_scanned": [str(f) for f in files],
                "findings": [f.to_dict() for f in shown],
            },
            indent=2,
        ))
    elif args.format == "markdown":
        print(_render_markdown(shown, files))
    else:
        print(_render_table(shown, files))

    fail_rank = severity_rank("medium" if args.strict else args.fail_on)
    return 1 if any(severity_rank(f.severity) >= fail_rank for f in findings) else 0


def cmd_dup(args) -> int:
    if "/" not in args.repo:
        print("pr-guard: repo must look like owner/name", file=sys.stderr)
        return 2
    owner, repo = args.repo.split("/", 1)
    try:
        matches = find_duplicates(owner, repo, args.title, threshold=args.threshold)
    except DupError as e:
        print(f"pr-guard: {e}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps({"duplicates": matches}, indent=2))
    elif not matches:
        print(f"No likely duplicate open PRs in {args.repo} for: {args.title}")
    else:
        print(f"{len(matches)} likely duplicate(s) in {args.repo}:")
        for m in matches:
            print(f"  #{m['number']} ({m['score']:.0%} similar) {m['title']}")
            print(f"    {m['url']} by @{m['author']}")
    return 1 if matches else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pr-guard",
        description=(
            "Scan GitHub Actions workflows for PR/CI security risks "
            "(secret exposure, script injection, unpinned actions) and "
            "check for duplicate open PRs before you open yours."
        ),
    )
    parser.add_argument("--version", action="version", version=f"pr-guard {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="scan workflow YAML in a repo (default)")
    scan.add_argument("path", nargs="?", default=".", help="repo dir or workflow file")
    scan.add_argument("--format", choices=["table", "json", "markdown"], default="table")
    scan.add_argument("--min-severity", choices=SEVERITIES, default="low")
    scan.add_argument(
        "--fail-on", choices=SEVERITIES, default="high",
        help="exit 1 if any finding is at least this severe (default: high)",
    )
    scan.add_argument("--strict", action="store_true", help="fail on medium or worse")
    scan.set_defaults(func=cmd_scan)

    dup = sub.add_parser("dup", help="check open PRs for a likely duplicate of yours")
    dup.add_argument("repo", help="owner/name")
    dup.add_argument("--title", required=True, help="your planned PR title")
    dup.add_argument("--threshold", type=float, default=0.45)
    dup.add_argument("--format", choices=["table", "json"], default="table")
    dup.set_defaults(func=cmd_dup)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not hasattr(args, "func"):  # bare `pr-guard` = scan current repo
        args = parser.parse_args(["scan"] + (argv or []))
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
