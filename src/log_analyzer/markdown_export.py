"""Markdown executive brief renderer for Log-Analyser reports."""

from __future__ import annotations

from typing import Any, Mapping


def _escape_md_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def render_markdown_report(
    report: Mapping[str, Any] | Any,
    title: str | None = None,
) -> str:
    """Render a serialized or live ``AnalysisReport`` as a Markdown brief.

    The output mirrors the caveats and bounded-evidence notes of the web and
    CLI reports so exported summaries remain accurate outside the dashboard.
    """
    data = report.to_dict() if hasattr(report, "to_dict") else dict(report)
    summary = data.get("summary", {})
    input_files = data.get("input_files") or []
    heading = title or (", ".join(input_files) if input_files else "Log analysis")

    lines: list[str] = [
        f"# Log Analysis Brief: {heading}",
        "",
        f"- **Risk priority:** {summary.get('risk_level', 'LOW')}",
        f"- **Completed at:** {data.get('analysis_completed_at') or 'unknown'}",
    ]
    if input_files:
        lines.append(f"- **Inputs ({len(input_files)}):** {', '.join(f'`{name}`' for name in input_files)}")
    lines.extend([
        "",
        "## Summary Metrics",
        "",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| Lines scanned | {summary.get('total_lines', 0):,} |",
        f"| Parsed records | {summary.get('parsed_entries', 0):,} |",
        f"| Parser coverage | {summary.get('parsed_percent', 0)}% |",
        f"| Error / warning records | {summary.get('warning_error_entries', 0):,} |",
        f"| Alert matches | {summary.get('suspicious_events', 0):,} |",
        f"| Prioritized findings | {summary.get('findings', 0):,} |",
        f"| Unique IPs | {summary.get('unique_ips', 0):,} |",
        "",
    ])

    narrative = data.get("narrative") or {}
    if narrative.get("headline"):
        lines.extend(["## What This Log Shows", "", f"**{narrative['headline']}**", ""])
        for item in narrative.get("sentences") or []:
            lines.append(f"- **{item.get('label', 'Note')}:** {item.get('text', '')}")
        lines.append("")

    triage = narrative.get("triage") or []
    if triage:
        lines.extend(["## Priority Triage", ""])
        for item in triage:
            meta_parts = [item.get("severity", "LOW")]
            if item.get("count"):
                meta_parts.append(f"{item['count']} event(s)")
            if item.get("ip"):
                meta_parts.append(f"IP `{item['ip']}`")
            if item.get("line_number"):
                meta_parts.append(f"line {item['line_number']}")
            lines.append(f"{item.get('rank', '-')}. **{item.get('title', 'Finding')}** ({' · '.join(meta_parts)})")
            if item.get("why"):
                lines.append(f"   - *Rationale:* {item['why']}")
            if item.get("action"):
                lines.append(f"   - *Recommended Action:* {item['action']}")
        lines.append("")

    findings = data.get("findings") or []
    if findings:
        lines.extend(["## Findings", ""])
        for finding in findings[:25]:
            sev = finding.get("severity", "LOW")
            cat = finding.get("category_label") or finding.get("category") or ""
            conf = finding.get("confidence_label") or finding.get("confidence") or ""
            lines.append(f"### [{sev}] {finding.get('title', 'Finding')}")
            meta = [part for part in (cat, conf, f"Rule `{finding['rule_id']}`" if finding.get("rule_id") else "") if part]
            if meta:
                lines.append(f"*{' · '.join(meta)}*")
            lines.append("")
            if finding.get("message"):
                lines.append(finding["message"])
            if finding.get("rationale"):
                lines.append(f"- **Why this matched:** {finding['rationale']}")
            if finding.get("mitre"):
                mitre_text = ", ".join(
                    f"`{m.get('technique')}` {m.get('name', '')}".strip()
                    for m in finding["mitre"]
                )
                lines.append(f"- **MITRE ATT&CK:** {mitre_text}")
            if finding.get("recommendation"):
                lines.append(f"- **Suggested next step:** {finding['recommendation']}")
            lines.append("")

    ip_activity = data.get("ip_activity") or []
    if ip_activity:
        lines.extend([
            "## Top IP Activity",
            "",
            "| IP Address | Events | Alert Matches |",
            "| --- | ---: | ---: |",
        ])
        for row in ip_activity[:10]:
            lines.append(
                f"| `{_escape_md_cell(row.get('ip'))}` | {row.get('events', 0):,} | {row.get('suspicious_events', 0):,} |"
            )
        lines.append("")

    integrity = data.get("input_integrity") or []
    if integrity:
        lines.extend([
            "## Evidence Integrity",
            "",
            "| File | Algorithm | Digest | Bytes |",
            "| --- | --- | --- | ---: |",
        ])
        for item in integrity:
            lines.append(
                f"| `{_escape_md_cell(item.get('file'))}` | {str(item.get('algorithm', 'sha256')).upper()} | "
                f"`{_escape_md_cell(item.get('digest'))}` | {item.get('bytes', 0):,} |"
            )
        lines.append("")

    caveats = narrative.get("caveats") or []
    lines.extend(["## Limits & Caveats", ""])
    if caveats:
        for caveat in caveats:
            lines.append(f"- {caveat}")
    lines.append(
        "- Heuristic findings are leads to investigate, not proof of compromise. "
        "Validate alerts against surrounding records and host context."
    )
    lines.append("")
    return "\n".join(lines)
