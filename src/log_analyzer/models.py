import json
from dataclasses import dataclass, field
from typing import Any


@dataclass
class LogEntry:
    line_number: int
    raw: str
    level: str
    message: str
    source: str = "generic"
    status_code: int | None = None
    ip: str | None = None
    timestamp: str | None = None
    parser_recognized: bool = True
    host: str | None = None
    process: str | None = None
    username: str | None = None
    http_method: str | None = None
    http_path: str | None = None
    # Name of the uploaded/opened file this record came from, when known.
    file: str | None = None
    # Format-specific fields decoded beyond the normalized model (thread,
    # pid, tid, component, block id, and similar). Reported generically by
    # the statistics engine so new parsers need no report code.
    extra: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "line_number": self.line_number,
            "level": self.level,
            "message": self.message,
            "source": self.source,
            "status_code": self.status_code,
            "ip": self.ip,
            "timestamp": self.timestamp,
            "host": self.host,
            "process": self.process,
            "username": self.username,
            "http_method": self.http_method,
            "http_path": self.http_path,
            "file": self.file,
            "extra": dict(self.extra),
        }


@dataclass
class AnalysisReport:
    total_lines: int = 0
    parsed_entries: int = 0
    blank_lines: int = 0
    generic_entries: int = 0
    decoding_replacement_lines: int = 0
    # Lines containing a NUL byte, which usually means binary or truncated input.
    nul_lines: int = 0
    # Lines longer than the bounded scan window, whose tail was not scanned.
    scan_truncated_lines: int = 0
    levels: dict[str, int] = field(default_factory=dict)
    status_codes: dict[str, int] = field(default_factory=dict)
    http_methods: dict[str, int] = field(default_factory=dict)
    http_status_classes: dict[str, int] = field(default_factory=dict)
    unique_ips: list[str] = field(default_factory=list)
    suspicious_events: list[dict[str, Any]] = field(default_factory=list)
    top_errors: list[tuple[str, int]] = field(default_factory=list)
    sources: dict[str, int] = field(default_factory=dict)
    findings: list[dict[str, Any]] = field(default_factory=list)
    ip_activity: list[dict[str, Any]] = field(default_factory=list)
    top_users: list[tuple[str, int]] = field(default_factory=list)
    top_hosts: list[tuple[str, int]] = field(default_factory=list)
    top_processes: list[tuple[str, int]] = field(default_factory=list)
    entity_tracking_truncated: bool = False
    timestamped_entries: int = 0
    risk_level: str = "LOW"
    suspicious_event_count: int = 0
    alerts_truncated: bool = False
    findings_truncated: bool = False
    ip_activity_truncated: bool = False
    event_rows: list[dict[str, Any]] = field(default_factory=list)
    event_rows_truncated: bool = False
    time_buckets: dict[str, int] = field(default_factory=dict)
    level_timeline: dict[str, dict[str, int]] = field(default_factory=dict)
    time_buckets_truncated: bool = False
    alert_severities: dict[str, int] = field(default_factory=dict)
    alert_rules: dict[str, int] = field(default_factory=dict)
    unique_ip_count: int = 0
    findings_count: int = 0
    unique_ips_truncated: bool = False
    # Generic per-field statistics and cross-reference reports, produced by
    # log_analyzer.stats for every recognized format.
    statistics: dict[str, Any] = field(default_factory=dict)
    # Indicators, entity timelines and timeline quality, produced by
    # log_analyzer.forensics.
    forensics: dict[str, Any] = field(default_factory=dict)
    # Plain-language reading of the result: sentences, ranked triage, caveats.
    narrative: dict[str, Any] = field(default_factory=dict)
    # Digest and byte count of every input as analysed, so a report can be
    # tied to the exact artifact it describes.
    input_integrity: list[dict[str, Any]] = field(default_factory=list)
    analysis_started_at: str | None = None
    analysis_completed_at: str | None = None
    # Display names of every input that contributed records.
    input_files: list[str] = field(default_factory=list)
    # Records attributed to each input file, aligned with input_files.
    input_file_records: list[int] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": {
                "total_lines": self.total_lines,
                "parsed_entries": self.parsed_entries,
                "recognized_entries": self.parsed_entries - self.generic_entries,
                "generic_entries": self.generic_entries,
                "blank_lines": self.blank_lines,
                "decoding_replacement_lines": self.decoding_replacement_lines,
                "nul_lines": self.nul_lines,
                "scan_truncated_lines": self.scan_truncated_lines,
                "timestamped_entries": self.timestamped_entries,
                "parsed_percent": round(
                    (
                        (self.parsed_entries - self.generic_entries)
                        / self.parsed_entries * 100
                    )
                    if self.parsed_entries else 0,
                    1,
                ),
                "warning_error_entries": (
                    self.levels.get("WARNING", 0)
                    + self.levels.get("ERROR", 0)
                    + self.levels.get("CRITICAL", 0)
                ),
                "unique_ips": self.unique_ip_count or len(self.unique_ips),
                "suspicious_events": self.suspicious_event_count or len(self.suspicious_events),
                "findings": self.findings_count or len(self.findings),
                "risk_level": self.risk_level,
            },
            "total_lines": self.total_lines,
            "timestamped_entries": self.timestamped_entries,
            "parsed_entries": self.parsed_entries,
            "recognized_entries": self.parsed_entries - self.generic_entries,
            "generic_entries": self.generic_entries,
            "blank_lines": self.blank_lines,
            "decoding_replacement_lines": self.decoding_replacement_lines,
            "levels": dict(sorted(self.levels.items())),
            "status_codes": dict(sorted(self.status_codes.items())),
            "http_methods": dict(sorted(self.http_methods.items())),
            "http_status_classes": dict(sorted(self.http_status_classes.items())),
            "sources": dict(sorted(self.sources.items())),
            "unique_ips": self.unique_ips,
            "unique_ip_count": self.unique_ip_count or len(self.unique_ips),
            "ip_activity": self.ip_activity,
            "event_rows": self.event_rows,
            "event_rows_truncated": self.event_rows_truncated,
            "entity_tracking_truncated": self.entity_tracking_truncated,
            "top_users": [
                {"name": name, "count": count} for name, count in self.top_users
            ],
            "top_hosts": [
                {"name": name, "count": count} for name, count in self.top_hosts
            ],
            "top_processes": [
                {"name": name, "count": count} for name, count in self.top_processes
            ],
            "suspicious_events": self.suspicious_events,
            "alerts_truncated": self.alerts_truncated,
            "findings_truncated": self.findings_truncated,
            "ip_activity_truncated": self.ip_activity_truncated,
            "time_buckets": dict(sorted(self.time_buckets.items())),
            "level_timeline": {
                bucket: dict(sorted(counts.items()))
                for bucket, counts in sorted(self.level_timeline.items())
            },
            "time_buckets_truncated": self.time_buckets_truncated,
            "alert_severities": dict(sorted(self.alert_severities.items())),
            "alert_rules": dict(sorted(self.alert_rules.items())),
            "findings": self.findings,
            "findings_count": self.findings_count or len(self.findings),
            "unique_ips_truncated": self.unique_ips_truncated,
            "statistics": self.statistics,
            "forensics": self.forensics,
            "narrative": self.narrative,
            "input_integrity": list(self.input_integrity),
            "analysis_started_at": self.analysis_started_at,
            "analysis_completed_at": self.analysis_completed_at,
            "input_files": list(self.input_files),
            "input_file_records": list(self.input_file_records),
            "top_errors": [
                {"message": message, "count": count}
                for message, count in self.top_errors
            ],
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)
