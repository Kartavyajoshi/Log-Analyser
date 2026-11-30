from __future__ import annotations

import argparse
import io
from contextlib import redirect_stdout
from pathlib import Path

from .analyzer import analyze_log_files
from .markdown_export import render_markdown_report


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Analyze application, system and security logs.",
    )
    parser.add_argument(
        "paths",
        type=Path,
        nargs="+",
        metavar="PATH",
        help="One or more log files to inspect",
    )
    output_format = parser.add_mutually_exclusive_group()
    output_format.add_argument("--json", action="store_true", help="Emit the full report as JSON")
    output_format.add_argument(
        "--markdown",
        action="store_true",
        help="Emit an executive analysis brief as Markdown",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        metavar="OUTPUT_PATH",
        help="Write the generated report to OUTPUT_PATH instead of stdout",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=10,
        help="Maximum findings to show in text output",
    )
    parser.add_argument(
        "--fields",
        type=int,
        default=0,
        metavar="N",
        help="Show the top N values for every recognized field (0 disables)",
    )
    args = parser.parse_args()
    if args.limit < 0:
        parser.error("--limit must be zero or greater")
    if args.fields < 0:
        parser.error("--fields must be zero or greater")

    try:
        report = analyze_log_files(args.paths)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    def emit(content: str) -> int:
        if args.output is not None:
            try:
                args.output.parent.mkdir(parents=True, exist_ok=True)
                args.output.write_text(content, encoding="utf-8")
            except OSError as exc:
                parser.error(f"Could not write output file {args.output}: {exc}")
        else:
            print(content, end="" if content.endswith("\n") else "\n")
        return 0

    if args.json:
        return emit(report.to_json() + "\n")
    if args.markdown:
        return emit(render_markdown_report(report))

    buf = io.StringIO()
    with redirect_stdout(buf):
        print("Log analysis summary")
        print("====================")
        if report.input_files:
            print(
                "Files: "
                + ", ".join(
                    f"{name} ({count})"
                    for name, count in zip(report.input_files, report.input_file_records)
                )
            )
        print(f"Risk level: {report.risk_level}")
        print(f"Lines: {report.total_lines}  |  Parsed entries: {report.parsed_entries}")
        print(f"Sources: {', '.join(f'{name} ({count})' for name, count in sorted(report.sources.items())) or 'none'}")
        print(f"Unique IPs: {report.unique_ip_count}  |  Suspicious events: {report.suspicious_event_count}")
        if report.findings:
            print("\nFindings:")
            for finding in report.findings[: args.limit]:
                location = f" [line {finding['line_number']}]" if "line_number" in finding else ""
                source = f" ({finding['ip']})" if finding.get("ip") else ""
                print(
                    f"- {finding['severity']}: {finding['title']}{location}{source}"
                    f" - {finding['message']}"
                )
                print(f"  Recommended action: {finding['recommendation']}")
        if report.levels:
            print("\nLog levels:")
            for level, count in sorted(report.levels.items()):
                print(f"- {level}: {count}")
        if report.status_codes:
            print("\nHTTP status codes:")
            for status, count in sorted(report.status_codes.items()):
                print(f"- {status}: {count}")
        if report.top_errors:
            print("\nMost frequent errors:")
            for message, count in report.top_errors[: args.limit]:
                print(f"- {count}x {message}")
        if args.fields:
            print(f"\nField statistics (top {args.fields} values per field):")
            for field in report.statistics.get("fields", {}).get("fields", []):
                if not field["present"]:
                    continue
                print(
                    f"- {field['label']} [{field['field']}]: {field['present']} present, "
                    f"{field['missing']} missing, {field['distinct']} distinct"
                    + (" (distinct count is a minimum)" if field["distinct_is_minimum"] else "")
                )
                for row in field["top"][: args.fields]:
                    print(f"    {row['count']:>8}  {row['percent']:>6}%  {row['value'][:120]}")
        if report.statistics.get("crosstabs"):
            print("\nCross-reference reports:")
            for cross in report.statistics["crosstabs"]:
                print(
                    f"- {cross['row_label']} x {cross['col_label']}: "
                    f"{cross['grand_total']} events"
                    + (
                        f" ({cross['skipped_missing']} records lacked one of the fields)"
                        if cross["skipped_missing"]
                        else ""
                    )
                )
                print(f"    columns: {', '.join(str(col) for col in cross['cols'][:8])}")
    return emit(buf.getvalue())


if __name__ == "__main__":
    raise SystemExit(main())
