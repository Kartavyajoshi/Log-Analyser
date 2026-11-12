"""Plain-language reading of an analysis result.

Numbers alone do not tell an investigator what happened. This module turns the
computed report into sentences a person can act on, plus a ranked "start here"
list and the caveats that actually apply to this run.

Everything here is derived from counts that were already computed. Nothing is
inferred beyond what the data supports, and no sentence claims that activity was
malicious.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # pragma: no cover - typing only
    from .models import AnalysisReport

SEVERITY_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}

MAX_TRIAGE_ITEMS = 3


def _plural(count: int, singular: str, plural: str | None = None) -> str:
    word = singular if count == 1 else (plural or singular + "s")
    return f"{count:,} {word}"


def _human_duration(seconds: int) -> str:
    if seconds <= 0:
        return "no measurable span"
    minutes, hours, days = seconds / 60, seconds / 3600, seconds / 86400
    if seconds < 90:
        return f"{seconds} seconds"
    if minutes < 90:
        return f"{minutes:.0f} minutes"
    if hours < 36:
        return f"{hours:.1f} hours"
    return f"{days:.1f} days"


def _top_source(report: AnalysisReport) -> tuple[str, int] | None:
    if not report.sources:
        return None
    name = max(report.sources, key=lambda key: report.sources[key])
    return name, report.sources[name]


def _sentence(label: str, text: str) -> dict[str, str]:
    return {"label": label, "text": text}


def _scope(report: AnalysisReport) -> dict[str, str]:
    recognized = report.parsed_entries - report.generic_entries
    share = (
        f"{recognized / report.parsed_entries * 100:.1f}% recognized by a named parser"
        if report.parsed_entries
        else "nothing was parsed"
    )
    top = _top_source(report)
    if len(report.sources) > 1 and top:
        kind = f"{len(report.sources)} formats, most often {top[0]}"
    elif top:
        kind = top[0]
    else:
        kind = "no recognized format"
    files = len(report.input_files)
    scope = f"{_plural(files, 'file')}, " if files > 1 else ""
    text = (
        f"Scanned {_plural(report.total_lines, 'line')} ({scope}"
        f"{_plural(report.parsed_entries, 'non-empty record')}) as {kind} — {share}."
    )
    if report.generic_entries:
        text += (
            f" {report.generic_entries:,} record(s) fell back to generic parsing, so their "
            "vendor-specific fields may be incomplete."
        )
    if report.blank_lines:
        text += f" {report.blank_lines:,} line(s) were blank and skipped."
    return _sentence("Scope", text)


def _window(report: AnalysisReport) -> dict[str, str]:
    quality = (report.forensics or {}).get("timeline_quality", {})
    start, end = quality.get("span_start"), quality.get("span_end")
    if start and end:
        text = (
            f"Records with complete timestamps run from {start} to {end} "
            f"({_human_duration(quality.get('span_seconds', 0))})."
        )
        buckets = report.time_buckets
        if buckets:
            busiest = max(buckets, key=lambda key: buckets[key])
            text += (
                f" The busiest hour is {busiest} with {buckets[busiest]:,} record(s)."
            )
        if report.time_buckets_truncated:
            text += " Only the 72 most recent hourly buckets are shown."
        if quality.get("out_of_order"):
            text += (
                f" {quality['out_of_order']:,} record(s) carry a timestamp earlier than a "
                "record before them, so the sequence is not strictly chronological."
            )
        if quality.get("gaps_over_threshold"):
            text += (
                f" The largest interval between consecutive records is "
                f"{_human_duration(quality.get('largest_gap_seconds', 0))}, which is a window "
                "this file cannot describe."
            )
        return _sentence("Time", text)
    return _sentence(
        "Time",
        "No record carried a complete timestamp, so no timeline could be built and every "
        "time-based panel is empty. This is expected for logs without a date (for example "
        "syslog lines that omit the year).",
    )


def _severity(report: AnalysisReport) -> dict[str, str]:
    levels = report.levels
    critical = levels.get("CRITICAL", 0)
    error = levels.get("ERROR", 0)
    warning = levels.get("WARNING", 0)
    total = critical + error + warning
    if not total:
        text = (
            "No record was classified above INFO, so nothing is explained by an error "
            "message. That does not by itself mean the system was healthy."
        )
    else:
        parts = []
        if critical:
            parts.append(f"{critical:,} critical")
        if error:
            parts.append(f"{error:,} error")
        if warning:
            parts.append(f"{warning:,} warning")
        share = total / report.parsed_entries * 100 if report.parsed_entries else 0
        text = f"{', '.join(parts)} record(s) — {share:.1f}% of everything parsed."
    if report.top_errors:
        message, count = report.top_errors[0]
        if count > 1:
            preview = message if len(message) <= 120 else message[:117] + "…"
            text += f' The most repeated of them is "{preview}" ({count:,}×).'
    return _sentence("Severity", text)


def _http(report: AnalysisReport) -> dict[str, str] | None:
    if not report.http_status_classes:
        return None
    classes = report.http_status_classes
    total = sum(classes.values())
    order = ("2xx", "3xx", "4xx", "5xx")
    breakdown = ", ".join(
        f"{classes.get(name, 0):,} {name}" for name in order if classes.get(name)
    )
    verb = "was" if total == 1 else "were"
    text = f"{total:,} HTTP response(s): {breakdown}."
    client_errors = classes.get("4xx", 0)
    if client_errors:
        text += (
            f" {client_errors:,} {verb} client errors, which is what scanning, broken "
            "links and rejected credentials all look like."
        )
    return _sentence("HTTP", text)


def _actors(report: AnalysisReport) -> dict[str, str] | None:
    parts: list[str] = []
    if report.ip_activity:
        top = report.ip_activity[0]
        share = top["events"] / report.parsed_entries * 100 if report.parsed_entries else 0
        parts.append(
            f"the busiest source address is {top['ip']} with {top['events']:,} record(s) "
            f"({share:.1f}% of the input) and {top['suspicious_events']:,} rule match(es)"
        )
    if report.top_users:
        name, count = report.top_users[0]
        parts.append(f"the most frequent account is {name} ({count:,})")
    if report.top_hosts:
        name, count = report.top_hosts[0]
        parts.append(f"the most frequent host is {name} ({count:,})")
    if not parts:
        return None
    text = "Concentration: " + "; ".join(parts) + "."
    if len(report.ip_activity) > 1:
        text += f" {report.unique_ip_count:,} distinct address(es) appear in total."
    return _sentence("Who", text)


def _detections(report: AnalysisReport) -> dict[str, str]:
    total = report.suspicious_event_count
    rules = report.alert_rules
    if not total:
        return _sentence(
            "Detections",
            "No configured detection rule matched any record. That means nothing matched the "
            "specific patterns this tool knows about — not that the activity was benign. "
            "Check parser coverage above: a format that parsed generically had its fields "
            "read loosely.",
        )
    highest = next(
        (level for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW") if report.alert_severities.get(level)),
        "LOW",
    )
    text = (
        f"{_plural(total, 'record')} matched {_plural(len(rules), 'distinct rule')}; "
        f"the highest severity present is {highest}."
    )
    if rules:
        top_rule = max(rules, key=lambda key: rules[key])
        text += f" The most frequent is {top_rule} ({rules[top_rule]:,})."
    # Evidence-quality notes describe the data, not an attack, so they are
    # excluded from the "correlated" claim.
    correlated = [
        finding
        for finding in report.findings
        if finding.get("category") != "evidence-quality"
    ]
    if correlated:
        text += (
            f" {_plural(len(correlated), 'pattern')} were correlated across records, "
            "which is stronger evidence than any single matching line."
        )
    return _sentence("Detections", text)


def _forensic_extras(report: AnalysisReport) -> dict[str, str] | None:
    forensics = report.forensics or {}
    indicators = (forensics.get("indicators") or {}).get("kinds") or []
    entities = (forensics.get("entities") or {}).get("groups") or []
    if not indicators and not entities:
        return None
    parts = []
    if indicators:
        total = sum(kind["distinct"] for kind in indicators)
        names = ", ".join(kind["label"].lower() for kind in indicators[:4])
        parts.append(f"{total:,} distinct indicator value(s) ({names})")
    if entities:
        total = sum(group["distinct"] for group in entities)
        parts.append(f"{total:,} distinct address/account/host value(s) with first and last seen")
    return _sentence("Evidence", "Extracted " + "; ".join(parts) + ".")


def _triage(report: AnalysisReport) -> list[dict[str, Any]]:
    """The few things worth looking at first, most severe first.

    One entry per rule. A rule that fires 1,381 times is one pattern to
    investigate, not 1,381 separate items, and three slots must not be spent on
    the same rule. Correlated patterns are preferred over single records.
    """
    by_rule: dict[str, dict[str, Any]] = {}

    def offer(rule_id: str, entry: dict[str, Any]) -> None:
        """Keep one entry per rule, preferring the largest instance.

        A rule like repeated-authentication-failures produces one finding per
        source address; the useful one to show is the busiest, not whichever
        happened to be counted first.
        """
        existing = by_rule.get(rule_id)
        if existing is None:
            by_rule[rule_id] = entry
            return
        if entry["kind"] == "pattern" and existing["kind"] != "pattern":
            by_rule[rule_id] = entry
            return
        if entry["kind"] == existing["kind"]:
            new_count = entry.get("count") or 0
            old_count = existing.get("count") or 0
            if new_count > old_count:
                by_rule[rule_id] = entry

    for finding in report.findings:
        rule_id = str(finding.get("rule_id", ""))
        if not rule_id:
            continue
        offer(
            rule_id,
            {
                "kind": "pattern",
                "severity": finding.get("severity", "LOW"),
                "title": finding.get("title", ""),
                "why": finding.get("message", ""),
                "action": finding.get("recommendation", ""),
                "rule_id": rule_id,
                "count": finding.get("count"),
                "ip": finding.get("ip"),
                "line_number": finding.get("line_number"),
            },
        )

    for event in report.suspicious_events:
        rule_id = str(event.get("rule_id", ""))
        if not rule_id:
            continue
        offer(
            rule_id,
            {
                "kind": "record",
                "severity": event.get("severity", "LOW"),
                "title": event.get("title", ""),
                "why": event.get("message", ""),
                "action": event.get("recommendation", ""),
                "rule_id": rule_id,
                "ip": event.get("ip"),
                "line_number": event.get("line_number"),
                "file": event.get("file"),
            },
        )

    candidates = list(by_rule.values())
    candidates.sort(
        key=lambda item: (
            -SEVERITY_RANK.get(str(item.get("severity", "LOW")), 0),
            0 if item["kind"] == "pattern" else 1,
        )
    )
    chosen = candidates[:MAX_TRIAGE_ITEMS]
    for rank, item in enumerate(chosen, start=1):
        item["rank"] = rank
    return chosen


def _caveats(report: AnalysisReport) -> list[str]:
    notes: list[str] = []
    if not report.parsed_entries:
        notes.append(
            "No non-empty record was found, so there was nothing to analyze. An empty "
            "report is not a clean bill of health."
        )
    if report.generic_entries:
        notes.append(
            f"{report.generic_entries:,} record(s) used generic fallback parsing. They were "
            "still scanned for indicators, but their structured fields may be missing."
        )
    if report.decoding_replacement_lines:
        notes.append(
            f"{report.decoding_replacement_lines:,} line(s) contained the Unicode replacement "
            "character, which usually means invalid bytes for the assumed encoding. Confirm "
            "the source encoding before trusting text comparisons."
        )
    if report.alerts_truncated or report.findings_truncated or report.event_rows_truncated:
        notes.append(
            "Detailed evidence was capped to bound memory. Scan and alert totals are exact; "
            "the stored examples are not the complete set."
        )
    if not report.timestamped_entries:
        notes.append(
            "No record had a usable timestamp, so ordering and duration cannot be assessed."
        )
    if report.unique_ips_truncated or report.entity_tracking_truncated:
        notes.append(
            "Distinct-value tracking reached its cap, so some rankings are partial. Totals "
            "remain exact."
        )
    if (report.forensics or {}).get("timeline_quality", {}).get("out_of_order"):
        notes.append(
            "Timestamps move backwards at least once, which a merged file, a clock change or "
            "an edited log can all cause."
        )
    notes.append(
        "These are heuristic indicators. A LOW rating means no higher-severity rule matched "
        "— it is not proof that the system is uncompromised."
    )
    return notes


def _headline(report: AnalysisReport) -> str:
    top = _top_source(report)
    kind = top[0] if top else "unrecognized"
    if report.suspicious_event_count:
        highest = next(
            (
                level
                for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
                if report.alert_severities.get(level)
            ),
            "LOW",
        )
        return (
            f"{report.suspicious_event_count:,} of {report.parsed_entries:,} records matched a "
            f"detection rule in this {kind} log (highest severity {highest})."
        )
    if report.parsed_entries:
        return (
            f"{report.parsed_entries:,} {kind} records were scanned and no configured "
            "detection rule matched."
        )
    return "No non-empty records were found in the input."


def build_narrative(report: AnalysisReport) -> dict[str, Any]:
    """Turn a finished report into sentences, triage and applicable caveats."""
    sentences = [_scope(report), _window(report), _severity(report)]
    for builder in (_http, _actors, _forensic_extras):
        produced = builder(report)
        if produced:
            sentences.append(produced)
    sentences.append(_detections(report))
    return {
        "headline": _headline(report),
        "sentences": sentences,
        "triage": _triage(report),
        "caveats": _caveats(report),
        "nothing_detected": not report.suspicious_event_count,
    }
