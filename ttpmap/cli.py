"""Command-line interface.

    ttpmap map report.md                      # text summary
    ttpmap map report.md -f html -o out.html  # standalone HTML report
    ttpmap map report.md -f navigator         # ATT&CK Navigator layer
    ttpmap eval                               # score against labeled fixtures
    ttpmap info                               # index and gazetteer stats
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .attack import IndexMissingError, cached_index
from .evaluate import run as run_eval
from .gazetteer import cue_count, covered_techniques
from .pipeline import CANDIDATE_DEPTH, map_report
from .render import to_html, to_json, to_navigator_layer, to_text
from .score import THRESHOLD, Band

FORMATS = ("text", "json", "html", "navigator")


def _read(path: Path) -> str:
    if str(path) == "-":
        return sys.stdin.read()
    return path.read_text(encoding="utf-8")


def cmd_map(args: argparse.Namespace) -> int:
    text = _read(args.report)
    source = args.name or (
        "stdin" if str(args.report) == "-" else Path(args.report).name
    )
    result = map_report(
        text,
        source_name=source,
        threshold=args.threshold,
        candidate_depth=args.depth,
        index_path=args.index,
        include_implied_parents=not args.no_implied,
    )

    if args.min_band:
        floor = {"low": Band.LOW, "moderate": Band.MODERATE, "high": Band.HIGH}[
            args.min_band
        ]
        order = {Band.LOW: 0, Band.MODERATE: 1, Band.HIGH: 2}
        result.findings = [
            f for f in result.findings if order[f.band] >= order[floor]
        ]

    if args.llm:
        from .llm import verify_with_llm

        verify_with_llm(result, model=args.llm_model, host=args.llm_host)

    rendered = {
        "text": to_text,
        "json": to_json,
        "html": to_html,
        "navigator": to_navigator_layer,
    }[args.format](result)

    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
        print(f"wrote {args.output}", file=sys.stderr)
    else:
        print(rendered)
    return 0


def cmd_eval(args: argparse.Namespace) -> int:
    floor = (
        {"low": Band.LOW, "moderate": Band.MODERATE, "high": Band.HIGH}[args.min_band]
        if args.min_band
        else None
    )
    report = run_eval(
        fixture_dir=args.fixtures,
        labels_path=args.labels,
        threshold=args.threshold,
        min_band=floor,
        index_path=args.index,
    )
    if args.json:
        import json

        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(report.format_text())

    # A must_not violation is a correctness failure, not a score to note.
    if report.violations:
        return 1
    if args.strict and report.control_false_positives:
        return 1
    return 0


def cmd_info(args: argparse.Namespace) -> int:
    index = cached_index(str(args.index) if args.index else None)
    covered = covered_techniques()
    subs = sum(1 for t in index.techniques.values() if t.is_subtechnique)
    groups = sum(1 for e in index.entities.values() if e.kind == "group")
    print(f"ttpmap {__version__}")
    print(f"ATT&CK version      {index.attack_version}")
    print(f"techniques          {len(index.techniques)} ({subs} sub-techniques)")
    print(f"tactics             {len(index.tactics)}")
    print(f"entities            {len(index.entities)} ({groups} groups)")
    print(f"gazetteer coverage  {len(covered)} techniques, {cue_count()} cue phrases")
    uncovered = len(index.techniques) - len(covered & set(index.techniques))
    print(f"                    {uncovered} techniques reachable only by retrieval")
    print(f"threshold (default) {THRESHOLD:.2f}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="ttpmap",
        description=(
            "Map threat-report prose to MITRE ATT&CK techniques with span-level "
            "citations. Output is candidate mappings for analyst review."
        ),
    )
    ap.add_argument("--version", action="version", version=f"ttpmap {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)

    m = sub.add_parser("map", help="map a report to techniques")
    m.add_argument("report", type=Path, help="path to a report, or - for stdin")
    m.add_argument("-f", "--format", choices=FORMATS, default="text")
    m.add_argument("-o", "--output", type=Path)
    m.add_argument("-n", "--name", help="source name used in the output header")
    m.add_argument("-t", "--threshold", type=float, default=THRESHOLD)
    m.add_argument("--depth", type=int, default=CANDIDATE_DEPTH)
    m.add_argument("--min-band", choices=("low", "moderate", "high"))
    m.add_argument("--no-implied", action="store_true", help="omit implied parents")
    m.add_argument("--index", type=Path, help="path to an alternate attack_index.json")
    m.add_argument(
        "--llm",
        action="store_true",
        help="run the optional local-LLM verification pass (requires Ollama)",
    )
    m.add_argument("--llm-model", default="llama3.1:8b")
    m.add_argument("--llm-host", default="http://localhost:11434")
    m.set_defaults(func=cmd_map)

    e = sub.add_parser("eval", help="score against labeled fixtures")
    e.add_argument("--fixtures", type=Path)
    e.add_argument("--labels", type=Path)
    e.add_argument("-t", "--threshold", type=float, default=THRESHOLD)
    e.add_argument("--min-band", choices=("low", "moderate", "high"))
    e.add_argument("--index", type=Path)
    e.add_argument("--json", action="store_true")
    e.add_argument(
        "--strict",
        action="store_true",
        help="also fail if any control document produces a finding",
    )
    e.set_defaults(func=cmd_eval)

    i = sub.add_parser("info", help="show index and gazetteer statistics")
    i.add_argument("--index", type=Path)
    i.set_defaults(func=cmd_info)

    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except IndexMissingError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
