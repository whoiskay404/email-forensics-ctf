"""Command-line entry point.

    python -m phishforensics mail.eml
    python -m phishforensics suspicious.msg --json report.json
    python -m phishforensics ./mailbox --expand --body

Exit codes are meaningful so the tool can be driven from a script:

    0  nothing above the configured threshold
    1  at least one message hit the threshold
    2  the input could not be read or parsed at all
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .analyzer import AnalysisOptions, analyse_paths, analyse_stdin
from .html_report import ReportMeta, render_report
from .model import Severity
from .report import render_results, to_json
from .util import enable_utf8_console

EXIT_OK = 0
EXIT_FLAGGED = 1
EXIT_ERROR = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phishforensics",
        description="Forensic analysis of phishing email (.eml, .msg, mbox, directory, stdin).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  python -m phishforensics mail.eml\n"
            "  python -m phishforensics mail.eml --html report.html --case INC-42\n"
            "  python -m phishforensics mail.eml --json out.json --quiet\n"
            "  python -m phishforensics inbox/ --expand --body\n"
            "  type mail.eml | python -m phishforensics -\n"
        ),
    )
    parser.add_argument("paths", nargs="*", metavar="PATH",
                        help="files or directories to analyse; '-' or empty reads stdin")
    parser.add_argument("-j", "--json", metavar="FILE",
                        help="write the full analysis as JSON to FILE ('-' for stdout)")
    parser.add_argument("--html", metavar="FILE",
                        help="write a self-contained HTML report to FILE "
                             "('-' for stdout); plain-language, executive-ready")
    parser.add_argument("--report-title", default="Email Security Analysis Report",
                        metavar="TEXT", help="title shown on the HTML report")
    parser.add_argument("--analyst", default="", metavar="NAME",
                        help="analyst name recorded on the HTML report")
    parser.add_argument("--case", default="", metavar="ID",
                        help="case or ticket reference recorded on the HTML report")
    parser.add_argument("--classification", default="", metavar="TEXT",
                        help="classification banner, e.g. CONFIDENTIAL")
    parser.add_argument("--organization", default="", metavar="TEXT",
                        help="organisation the report is prepared for")
    parser.add_argument("--expand", action="store_true",
                        help="resolve shorteners and redirect chains over the network "
                             "(this sends outbound requests; off by default)")
    parser.add_argument("--timeout", type=float, default=8.0, metavar="SEC",
                        help="per-request timeout for --expand (default: 8)")
    parser.add_argument("--max-redirects", type=int, default=5, metavar="N",
                        help="redirect hops to follow for --expand (default: 5)")
    parser.add_argument("--user-agent", default="Mozilla/5.0 (compatible; PhishForensics/1.0)",
                        metavar="UA", help="User-Agent used for --expand")
    parser.add_argument("--body", action="store_true",
                        help="include the plain-text body in the text report")
    parser.add_argument("--width", type=int, default=110, metavar="N",
                        help="report width in columns (default: 110)")
    parser.add_argument("--max-evidence", type=int, default=400, metavar="N",
                        help="truncate evidence blocks to N characters in the terminal "
                             "report; JSON output is never truncated (default: 400)")
    parser.add_argument("--quiet", "-q", action="store_true",
                        help="suppress the terminal report (useful with --json)")
    parser.add_argument("--fail-on", choices=[s.name.lower() for s in Severity],
                        default="high",
                        help="lowest severity that sets exit code 1 (default: high)")
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {__version__}")
    return parser


def _threshold(name: str) -> Severity:
    return Severity[name.upper()]


def main(argv: list[str] | None = None) -> int:
    enable_utf8_console()
    parser = build_parser()
    args = parser.parse_args(argv)

    options = AnalysisOptions(
        expand_urls=args.expand,
        timeout=args.timeout,
        max_redirects=args.max_redirects,
        user_agent=args.user_agent,
    )

    use_stdin = (not args.paths) or args.paths == ["-"]
    try:
        results = analyse_stdin(options) if use_stdin else analyse_paths(args.paths, options)
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return EXIT_ERROR

    if not results:
        print("No messages found to analyse.", file=sys.stderr)
        return EXIT_ERROR

    # A load failure is a real failure even if nothing else was flagged.
    load_errors = [error for r in results for error in r.errors if error.startswith("load ")]
    stage_errors = [error for r in results for error in r.errors
                    if error not in load_errors]

    if args.json == "-" and args.html == "-":
        print("--json - and --html - both claim stdout; choose a file for one.",
              file=sys.stderr)
        return EXIT_ERROR

    # Writing a machine-readable format to stdout only makes sense if nothing
    # else claims stdout, otherwise a pipe into jq or a file gets the Rich table
    # prepended.
    json_to_stdout = args.json == "-"
    html_to_stdout = args.html == "-"
    if not args.quiet and not json_to_stdout and not html_to_stdout:
        print(render_results(results, width=args.width, show_body=args.body,
                             max_evidence=args.max_evidence))

    if stage_errors:
        print(f"\n{len(stage_errors)} analysis stage(s) failed; "
              f"see the report for details.", file=sys.stderr)
        for error in stage_errors:
            print(f"  {error}", file=sys.stderr)

    if args.json:
        payload = "[" + ",".join(to_json(r, indent=None) for r in results) + "]" \
            if len(results) > 1 else to_json(results[0])
        if args.json == "-":
            print(payload)
        else:
            Path(args.json).write_text(payload, encoding="utf-8")

    if args.html:
        meta = ReportMeta(
            title=args.report_title,
            analyst=args.analyst,
            case_id=args.case,
            classification=args.classification,
            organization=args.organization,
            command=" ".join(["python -m phishforensics", *args.paths]),
            expand=args.expand,
        )
        document = render_report(results, meta)
        if args.html == "-":
            print(document)
        else:
            Path(args.html).write_text(document, encoding="utf-8")

    threshold = _threshold(args.fail_on)
    flagged = any(r.message.severity >= threshold for r in results)
    if load_errors:
        return EXIT_ERROR
    return EXIT_FLAGGED if flagged else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())