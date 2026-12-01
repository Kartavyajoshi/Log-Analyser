from __future__ import annotations

import ipaddress
import json
import re
import heapq
from collections import Counter
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from .format_detection import confirmed_custom_pattern
from .forensics import (
    EntityTimeline,
    HashingTextStream,
    IndicatorStore,
    TimelineQuality,
    integrity_record,
)
from .models import AnalysisReport, LogEntry
from .narrative import build_narrative
from .rules import (
    CATEGORY_LABELS,
    CONFIDENCE_LABELS,
    MITRE_TECHNIQUES,
    RULES,
    RULE_BY_ID,
)
from .stats import StatisticsEngine, time_bucket

MAX_STORED_ALERTS = 5_000
MAX_STORED_FINDINGS = 1_000
MAX_STORED_IP_ACTIVITY = 500
MAX_TRACKED_ERROR_MESSAGES = 10_000
MAX_TRACKED_ENTITIES = 10_000
MAX_STORED_UNIQUE_IPS = 5_000
MAX_STORED_TIME_BUCKETS = 72
MAX_STORED_EVENT_ROWS = 1_000
# Longest prefix of a record handed to the detection and indicator patterns.
# Real log records are far shorter; this bounds the damage a single
# pathological line (a minified blob, a base64 payload) can do.
MAX_SCAN_CHARS = 8_192
LOG_LEVELS = ("CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "TRACE")
IP_PATTERN = re.compile(
    r"(?<![A-Fa-f0-9:.])(?:\d{1,3}\.){3}\d{1,3}"
    r"(?![A-Fa-f0-9:.])|(?<![A-Fa-f0-9:])(?:[A-Fa-f0-9]{0,4}:){2,7}[A-Fa-f0-9]{0,4}(?![A-Fa-f0-9:])"
)
APACHE_PATTERN = re.compile(
    r'(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+(?P<ident>\S+)\s+(?P<user>\S+)\s+'
    r'\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>[^"]+)\s+(?P<protocol>[^"]+)"\s+'
    r"(?P<status>\d{3})\s+(?P<size>\S+)"
    r'(?:\s+"(?P<referrer>[^"]*)"\s+"(?P<agent>[^"]*)")?'
)
ISO_LEVEL_PATTERN = re.compile(
    r"(?P<timestamp>\d{4}-\d{2}-\d{2}[T ][\d:.,+-]+Z?)\s+"
    r"(?P<level>[A-Za-z]+)\s+(?P<message>.*)"
)
SYSLOG_PATTERN = re.compile(
    r"(?P<timestamp>[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<process>[\w./()-]+(?:\s+[\w./()-]+)*?)"
    r"(?:\[\d+\])?(?:\s+\([^)]*\))?(?:\s+\d+(?:\.\d+)*(?:\[\d+\])?)?:\s*(?P<message>.*)"
)
SYSLOG_PREFIX_PATTERN = re.compile(r"^[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+")
LEVEL_PATTERN = re.compile(
    r"\b(CRITICAL|FATAL|ERROR|ERR|WARNING|WARN|NOTICE|INFO|DEBUG|TRACE|"
    r"EMERG|ALERT|CRIT|SEVERE)\b",
    re.IGNORECASE,
)
AUTH_FAILURE_PATTERN = re.compile(
    r"\b(?:failed password|authentication failure|authentication failed|"
    r"login failed|failed login|invalid user|user unknown|preauth failure|"
    r"failed to log on|logon failure|event.?id.?4625)\b",
    re.IGNORECASE,
)
SUCCESSFUL_LOGIN_PATTERN = re.compile(
    r"\b(?:accepted password|accepted publickey|successful login|login successful|"
    r"successful logon|event.?id.?4624)\b",
    re.IGNORECASE,
)
WEB_REQUEST_PATTERN = re.compile(
    r'"[A-Z]+\s+(?P<path>/[^"]*)\s+HTTP/[^"]+"\s*(?:status:\s*)?(?P<status>\d{3})',
    re.IGNORECASE,
)
HTTP_METHOD_PATTERN = re.compile(r'"(?P<method>[A-Z]+)\s+\S+\s+HTTP/\d(?:\.\d)?"', re.IGNORECASE)
HTTP_DETAILS_PATTERN = re.compile(
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+HTTP/\d(?:\.\d)?"',
    re.IGNORECASE,
)
AUTH_USERNAME_PATTERN = re.compile(
    r"\bfor\s+(?:(?:invalid\s+)?user\s+)?(?P<username>[A-Za-z0-9_.@$-]+)(?=\s+(?:from|port|by)\b|$)",
    re.IGNORECASE,
)
PROXIFIER_PATTERN = re.compile(
    r"^\[(?P<timestamp>\d{2}\.\d{2}\s+\d{2}:\d{2}:\d{2})\]\s+"
    r"(?P<process>.+?)\s+-\s+(?P<message>.*)$"
)
THUNDERBIRD_PATTERN = re.compile(
    r"^-\s+\d{9,}\s+(?P<date>\d{4}\.\d{2}\.\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<syslog_timestamp>[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<process>[^:]+):\s*(?P<message>.*)$"
)
# Format-specific shapes whose fields would otherwise be discarded. Each
# parser below is deliberately conservative: it only sets a field when the
# sampled records make the meaning unambiguous.
BGL_PATTERN = re.compile(
    r"^(?P<prefix>-|[A-Z0-9]+)\s+(?P<epoch>\d{9,})\s+(?P<date>\d{4}\.\d{2}\.\d{2})\s+"
    r"(?P<node_first>\S+)\s+"
    r"(?P<fancy>\d{4}-\d{2}-\d{2}-\d{2}\.\d{2}\.\d{2}\.\d{6})\s+(?P<node>\S+)\s+"
    r"(?P<component>\S+)\s+(?P<subcomponent>\S+)\s+(?P<level>\w+)\s+(?P<message>.*)$"
)
HADOOP_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2},\d+)\s+"
    r"(?P<level>\w+)\s+\[(?P<thread>[^\]]*)\]\s+(?P<component>[^:]+):\s*(?P<message>.*)$"
)
OPENSTACK_PATTERN = re.compile(
    r"^\S+\.log(?:\.\d+)?\.\d{4}-\d{2}-\d{2}_\d{2}:\d{2}:\d{2}\s+"
    r"(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+)\s+"
    r"(?P<pid>\d+)\s+(?P<level>\w+)\s+(?P<component>\S+)\s+(?P<rest>.*)$"
)
APACHE_ERROR_PATTERN = re.compile(
    r"^\[(?P<timestamp>[^\]]+)\]\s+\[(?P<level>\w+)\]"
    r"(?:\s+\[(?:pid\s+(?P<pid>\d+))(?:,\s*client\s+(?P<client>[^\]:]+)(?::\d+)?)?\])?\s*"
    r"(?P<message>.*)$"
)
APACHE_CLIENT_PATTERN = re.compile(r"\[client (?P<client>[^\]:]+)(?::\d+)?\]")
APACHE_MODULE_PATTERN = re.compile(r"\b(mod_[a-z0-9_]+)\b")
ANDROID_PATTERN = re.compile(
    r"^(?P<timestamp>\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+)\s+"
    r"(?P<pid>\d+)\s+(?P<tid>\d+)\s+(?P<level>[VDIWEA])\s+"
    r"(?:(?P<tag>[^:]+):\s*)?(?P<message>.*)$"
)
HDFS_PATTERN = re.compile(
    r"^(?P<date>\d{6})\s+(?P<time>\d{6})\s+(?P<pid>\d+)\s+(?P<level>\w+)\s+"
    r"(?P<component>[^:]+):\s*(?P<message>.*)$"
)
SPARK_PATTERN = re.compile(
    r"^(?P<timestamp>\d{2}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+(?P<level>\w+)\s+"
    r"(?:(?P<component>[^:]+):\s*)?(?P<message>.*)$"
)
ZOOKEEPER_PATTERN = re.compile(
    # The thread label can itself contain brackets, as in
    # "[QuorumPeer[myid=1]/...:FastLeaderElection@774]", so the thread group
    # is greedy up to the last "] - " separator on the line.
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2},\d+)\s+-\s+"
    r"(?P<level>\w+)\s+\[(?P<thread>.*)\]\s+-\s+(?P<message>.*)$"
)
HEALTHAPP_PATTERN = re.compile(
    r"^(?P<timestamp>\d{8}-\d{1,2}:\d{1,2}:\d{1,2}:\d+)\|"
    r"(?P<component>[^|]+)\|(?P<session>[^|]+)\|(?P<message>.*)$"
)
WINDOWS_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}),\s*"
    r"(?P<level>Info|Warning|Error|Failure)\s+(?P<component>\S+)\s+(?P<message>.*)$",
    re.IGNORECASE,
)
HEALTHAPP_TIMESTAMP_PATTERN = re.compile(
    r"^(?P<date>\d{8})-(?P<clock>\d{1,2}:\d{1,2}:\d{1,2}):(?P<millis>\d+)$"
)
BGL_TIMESTAMP_PATTERN = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2})-(?P<hour>\d{2})\.(?P<minute>\d{2})\.(?P<second>\d{2})(?:\.(?P<frac>\d+))?$"
)
ZOOKEEPER_CLASS_PATTERN = re.compile(r"(?:^|[/:])([A-Za-z_][\w$]*)(?:@\d+)?$")


SOURCE_MARKERS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("android", re.compile(r"^\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+\s+\d+\s+\d+\s+[VDIWEA]\s")),
    ("windows", re.compile(r"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2},\s*(?:Info|Warning|Error|Failure)\b", re.I)),
    ("hdfs", re.compile(r"^\d{6}\s+\d{6}\s+\d+\s+(?:INFO|WARN|ERROR|DEBUG)\b", re.I)),
    ("hadoop", re.compile(r"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2},\d+\s+\w+\s+\[", re.I)),
    ("zookeeper", re.compile(r"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2},\d+\s+-\s+\w+\s+\[", re.I)),
    ("spark", re.compile(r"^\d{2}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}\s+\w+\s")),
    ("openstack", re.compile(r"^\S+\.log(?:\.\d+)?\.\d{4}-\d{2}-\d{2}_\d{2}:\d{2}:\d{2}\s")),
    ("apache", re.compile(r"^\[[A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4}\]\s+\[(?:emerg|alert|crit|error|warn|notice|info|debug)\]", re.I)),
    (
        "hpc",
        re.compile(
            r"^\d+\s+(?:(?:node|Interconnect)-\S+\s+\S+\s+\S+|"
            r"\d+\s+\S+\s+\S+|\S+\s+\S+\s+\S+)"
            r"\s+\d{10}\s+-?\d+\s"
        ),
    ),
    ("healthapp", re.compile(r"^\d{8}-\d{1,2}:\d{1,2}:\d{1,2}:\d+\|")),
    ("proxifier", re.compile(r"^\[\d{2}\.\d{2}\s+\d{2}:\d{2}:\d{2}\]")),
    ("thunderbird", re.compile(r"^-\s+\d{9,}\s+\d{4}\.\d{2}\.\d{2}\s+\S+\s+[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}")),
    (
        "bgl",
        re.compile(
            r"^(?:-\s+\d{9,}\s+\d{4}\.\d{2}\.\d{2}\s+\S+|"
            r"[A-Z0-9]+\s+\d{9,}\s+\d{4}\.\d{2}\.\d{2}\s+\S+)"
        ),
    ),
    ("web", APACHE_PATTERN),
    ("linux", SYSLOG_PREFIX_PATTERN),
)


def _normalize_level(raw_level: str | None) -> str:
    if raw_level is None:
        return "INFO"
    upper = raw_level.strip().upper()
    aliases = {
        "FATAL": "CRITICAL",
        "EMERG": "CRITICAL",
        "ALERT": "CRITICAL",
        "CRIT": "CRITICAL",
        "SEVERE": "ERROR",
        "ERR": "ERROR",
        "FAILURE": "ERROR",
        "WARN": "WARNING",
        "NOTICE": "INFO",
        "D": "DEBUG",
        "I": "INFO",
        "W": "WARNING",
        "E": "ERROR",
        "V": "TRACE",
        "A": "ERROR",
    }
    return aliases.get(upper, upper if upper in LOG_LEVELS else "INFO")


def _infer_level(raw_line: str) -> str:
    if AUTH_FAILURE_PATTERN.search(raw_line):
        return "WARNING"
    if re.search(r"\b(?:fatal|panic|emerg|critical)\b", raw_line, re.IGNORECASE):
        return "CRITICAL"
    if re.search(r"\b(?:error|failed|failure|denied|unavailable|timeout)\b", raw_line, re.IGNORECASE):
        return "ERROR"
    if re.search(r"\b(?:warn|warning)\b", raw_line, re.IGNORECASE):
        return "WARNING"
    return "INFO"


def _extract_ip(text: str) -> str | None:
    for candidate in IP_PATTERN.findall(text):
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        return str(address)
    return None


def _epoch_seconds_to_iso(value: str) -> str | None:
    """Convert a 10-digit epoch-seconds field to an ISO-ish timestamp.

    The source timezone is unknown for formats that log epoch seconds, so
    the value is interpreted as UTC. That is an explicit assumption, not a
    claim about the host's local time.
    """
    try:
        seconds = int(value)
    except (TypeError, ValueError):
        return None
    try:
        return datetime.fromtimestamp(seconds, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return None


def _strptime_to_iso(value: str, shape: str) -> str | None:
    """Convert a known timestamp shape into ``YYYY-MM-DD HH:MM:SS``.

    Formats such as HDFS and Spark omit a timezone and log a two-digit
    year; the value is normalized only so that it can be charted, and the
    original text stays in the raw evidence.
    """
    try:
        return datetime.strptime(value, shape).strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def _healthapp_timestamp_to_iso(value: str) -> str | None:
    """Normalize ``YYYYMMDD-H:MM:SS:mmm`` into ``YYYY-MM-DD HH:MM:SS``."""
    match = HEALTHAPP_TIMESTAMP_PATTERN.match(value.strip())
    if not match:
        return None
    date = match.group("date")
    clock = match.group("clock")
    return f"{date[0:4]}-{date[4:6]}-{date[6:8]} {clock}"


def _bgl_timestamp_to_iso(value: str) -> str | None:
    """Normalize ``YYYY-MM-DD-HH.MM.SS.ffffff`` into ``YYYY-MM-DD HH:MM:SS``."""
    match = BGL_TIMESTAMP_PATTERN.match(value.strip())
    if not match:
        return None
    return (
        f'{match.group("date")} '
        f'{match.group("hour")}:{match.group("minute")}:{match.group("second")}'
    )


def _zookeeper_process(thread: str) -> str | None:
    """Extract the logging class from a ZooKeeper thread label."""
    match = ZOOKEEPER_CLASS_PATTERN.search(thread.strip())
    return match.group(1) if match else None


def _detect_source(line: str) -> str:
    for source, pattern in SOURCE_MARKERS:
        if pattern.search(line):
            return source
    if line.lstrip().startswith("{"):
        return "json"
    return "generic"


def _entry(
    line: str,
    line_number: int,
    source: str,
    message: str,
    timestamp: str | None = None,
    level: str | None = None,
    status_code: int | None = None,
    ip: str | None = None,
    parser_recognized: bool = True,
    host: str | None = None,
    process: str | None = None,
    username: str | None = None,
    http_method: str | None = None,
    http_path: str | None = None,
    extra: dict[str, str] | None = None,
) -> LogEntry:
    http_details = HTTP_DETAILS_PATTERN.search(line)
    auth_match = AUTH_USERNAME_PATTERN.search(line)
    normalized_http_method = http_method.upper() if http_method else None
    if normalized_http_method is None and http_details:
        normalized_http_method = http_details.group("method").upper()
    cleaned_extra = {
        key: value for key, value in (extra or {}).items() if value
    }
    return LogEntry(
        line_number=line_number,
        raw=line,
        level=_normalize_level(level) if level is not None else _infer_level(line),
        message=message.strip(),
        source=source,
        status_code=status_code,
        ip=ip or _extract_ip(line),
        timestamp=timestamp,
        parser_recognized=parser_recognized,
        host=host,
        process=process,
        username=username or (auth_match.group("username") if auth_match else None),
        http_method=normalized_http_method,
        http_path=http_path or (http_details.group("path") if http_details else None),
        extra=cleaned_extra,
    )


def _parse_json_entry(line: str, line_number: int) -> LogEntry | None:
    try:
        payload = json.loads(line)
    except json.JSONDecodeError:
        return None
    except (ValueError, TypeError, RecursionError):
        # json.loads raises beyond JSONDecodeError on hostile-but-valid JSON:
        # an integer literal past the int-conversion limit raises ValueError,
        # and deeply nested input raises RecursionError. Untrusted input must
        # not abort the whole scan, so this line simply falls back to text.
        return None
    if not isinstance(payload, dict):
        return None

    def first_value(*keys: str) -> Any:
        return next((payload[key] for key in keys if payload.get(key) is not None), None)

    message = first_value("message", "msg", "event", "log", "text")
    timestamp = first_value("timestamp", "@timestamp", "time", "datetime", "ts")
    level = first_value("level", "severity", "log_level", "loglevel")
    source = first_value("source", "service", "logger", "name") or "json"
    status_code = first_value("status_code", "status", "http_status")
    try:
        status_code = int(status_code) if status_code is not None else None
    except (TypeError, ValueError):
        status_code = None
    if status_code is not None and not 100 <= status_code <= 599:
        status_code = None
    if message is None:
        message = json.dumps(payload, ensure_ascii=False)
    return _entry(
        line,
        line_number,
        str(source).lower(),
        str(message),
        str(timestamp) if timestamp is not None else None,
        str(level) if level is not None else None,
        status_code=status_code,
        host=str(first_value("host", "hostname")) if first_value("host", "hostname") is not None else None,
        process=str(first_value("process", "process_name")) if first_value("process", "process_name") is not None else None,
        username=str(first_value("username", "user", "account")) if first_value("username", "user", "account") is not None else None,
        http_method=str(first_value("http_method", "method")) if first_value("http_method", "method") is not None else None,
        http_path=str(first_value("http_path", "path", "url")) if first_value("http_path", "path", "url") is not None else None,
    )


def parse_log_line(
    line: str,
    line_number: int,
    source_hint: str | None = None,
    custom_pattern: re.Pattern[str] | None = None,
    file: str | None = None,
) -> LogEntry | None:
    """Parse one log line into the normalized event model.

    ``file`` is recorded on the entry when the caller is reading from a
    named input, so multi-file analysis can attribute every record to its
    source file without threading the name through each parser.
    """
    entry = _parse_line_core(line, line_number, source_hint, custom_pattern)
    if entry is not None and file:
        entry.file = file
    return entry


def _parse_line_core(
    line: str,
    line_number: int,
    source_hint: str | None = None,
    custom_pattern: re.Pattern[str] | None = None,
) -> LogEntry | None:
    if not line or not line.strip():
        return None

    candidate = line.strip()
    if candidate.startswith("{"):
        entry = _parse_json_entry(candidate, line_number)
        if entry is not None:
            return entry

    source = _detect_source(candidate)
    if source == "generic" and source_hint:
        source = source_hint
    if source == "proxifier" and (match := PROXIFIER_PATTERN.match(candidate)):
        return _entry(
            candidate,
            line_number,
            source,
            match.group("message"),
            match.group("timestamp"),
            process=match.group("process"),
        )

    if source == "thunderbird" and (match := THUNDERBIRD_PATTERN.match(candidate)):
        try:
            date = datetime.strptime(match.group("date"), "%Y.%m.%d").strftime("%Y-%m-%d")
        except ValueError:
            date = ""
        clock_match = re.search(r"\d{2}:\d{2}:\d{2}", match.group("syslog_timestamp"))
        timestamp = f"{date} {clock_match.group(0)}" if date and clock_match else None
        return _entry(
            candidate,
            line_number,
            source,
            match.group("message"),
            timestamp,
            host=match.group("host"),
            process=match.group("process").split()[-1],
        )

    if match := APACHE_PATTERN.search(candidate):
        status_code = int(match.group("status"))
        level = "ERROR" if status_code >= 500 else "WARNING" if status_code >= 400 else "INFO"
        logged_user = match.group("user")
        referrer = match.group("referrer")
        agent = match.group("agent")
        return _entry(
            candidate,
            line_number,
            "web",
            f'{match.group("method")} {match.group("path")} -> {status_code}',
            match.group("timestamp"),
            level,
            status_code,
            match.group("ip"),
            username=logged_user if logged_user not in {"-", ""} else None,
            http_method=match.group("method"),
            http_path=match.group("path"),
            extra={
                "protocol": match.group("protocol"),
                "bytes": match.group("size"),
                "referrer": referrer if referrer not in {None, "-", ""} else None,
                "user_agent": agent if agent not in {None, "-", ""} else None,
            },
        )

    if source == "openstack":
        # Checked before the generic web-request shape below so that the
        # OpenStack service, pid, and logged severity are not discarded.
        match = OPENSTACK_PATTERN.match(candidate)
        if match:
            status_code = None
            level = match.group("level")
            request = WEB_REQUEST_PATTERN.search(candidate)
            if request:
                status_code = int(request.group("status"))
                level = (
                    "ERROR" if status_code >= 500
                    else "WARNING" if status_code >= 400
                    else level
                )
            return _entry(
                candidate,
                line_number,
                source,
                candidate,
                match.group("timestamp"),
                level,
                status_code=status_code,
                process=match.group("component"),
                extra={"pid": match.group("pid")},
            )

    if match := WEB_REQUEST_PATTERN.search(candidate):
        status_code = int(match.group("status"))
        level = "ERROR" if status_code >= 500 else "WARNING" if status_code >= 400 else "INFO"
        timestamp_match = re.search(r"\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+", candidate)
        return _entry(
            candidate,
            line_number,
            _detect_source(candidate),
            candidate,
            timestamp_match.group(0) if timestamp_match else None,
            level,
            status_code,
        )

    if source == "windows":
        match = WINDOWS_PATTERN.match(candidate)
        if match:
            return _entry(
                candidate,
                line_number,
                source,
                match.group("message"),
                match.group("timestamp"),
                match.group("level"),
                process=match.group("component"),
            )

    if source == "android":
        match = ANDROID_PATTERN.match(candidate)
        if match:
            return _entry(
                candidate,
                line_number,
                source,
                match.group("message"),
                match.group("timestamp"),
                match.group("level"),
                process=(match.group("tag") or "").strip() or None,
                extra={"pid": match.group("pid"), "tid": match.group("tid")},
            )

    if source == "hdfs":
        match = HDFS_PATTERN.match(candidate)
        if match:
            block = re.search(r"blk_-?\d+", candidate)
            raw_timestamp = f'{match.group("date")} {match.group("time")}'
            return _entry(
                candidate,
                line_number,
                source,
                match.group("message"),
                _strptime_to_iso(raw_timestamp, "%y%m%d %H%M%S") or raw_timestamp,
                match.group("level"),
                process=match.group("component"),
                extra={
                    "pid": match.group("pid"),
                    "block_id": block.group(0) if block else None,
                },
            )

    if source == "hpc":
        match = re.match(
            r"(?P<record>\d+)\s+(?P<host>\S+)\s+(?P<component>\S+)\s+"
            r"(?P<event>\S+)\s+(?P<timestamp>\d{10})\s+\d+\s+(?P<message>.*)",
            candidate,
        )
        if match:
            # The second column holds a node name on some records and a
            # numeric id on others; only treat it as a host when it cannot
            # be a bare number.
            node = match.group("host")
            return _entry(
                candidate,
                line_number,
                source,
                match.group("message"),
                _epoch_seconds_to_iso(match.group("timestamp")),
                host=node if not node.isdigit() else None,
                process=match.group("component"),
                extra={"event": match.group("event")},
            )
        match = re.match(
            r"(?P<record>\d+)\s+\d+\s+(?P<component>\S+)\s+(?P<event>\S+)\s+"
            r"(?P<timestamp>\d{10})\s+\d+\s+(?P<message>.*)",
            candidate,
        )
        if match:
            return _entry(
                candidate,
                line_number,
                source,
                match.group("message"),
                _epoch_seconds_to_iso(match.group("timestamp")),
                process=match.group("component"),
                extra={"event": match.group("event")},
            )
        match = re.match(
            r"(?P<record>\d+)\s+(?P<component>\S+)\s+(?P<event>\S+)\s+\S+\s+"
            r"(?P<timestamp>\d{10})\s+-?\d+\s+(?P<message>.*)",
            candidate,
        )
        if match:
            # Column meaning is ambiguous in this shape, so only the
            # unambiguous fields are set.
            return _entry(
                candidate,
                line_number,
                source,
                match.group("message"),
                _epoch_seconds_to_iso(match.group("timestamp")),
            )

    if source == "healthapp":
        match = HEALTHAPP_PATTERN.match(candidate)
        if match:
            return _entry(
                candidate,
                line_number,
                source,
                match.group("message"),
                _healthapp_timestamp_to_iso(match.group("timestamp")),
                process=match.group("component"),
                extra={"session": match.group("session")},
            )

    if source == "zookeeper":
        match = ZOOKEEPER_PATTERN.match(candidate)
        if match:
            return _entry(
                candidate,
                line_number,
                source,
                match.group("message"),
                match.group("timestamp"),
                match.group("level"),
                process=_zookeeper_process(match.group("thread")),
                extra={"thread": match.group("thread")},
            )

    if source == "spark":
        match = SPARK_PATTERN.match(candidate)
        if match:
            raw_timestamp = match.group("timestamp")
            return _entry(
                candidate,
                line_number,
                source,
                match.group("message"),
                _strptime_to_iso(raw_timestamp, "%y/%m/%d %H:%M:%S") or raw_timestamp,
                match.group("level"),
                process=(match.group("component") or "").strip() or None,
            )

    if source == "hadoop":
        match = HADOOP_PATTERN.match(candidate)
        if match:
            return _entry(
                candidate,
                line_number,
                source,
                match.group("message"),
                match.group("timestamp"),
                match.group("level"),
                process=match.group("component").strip(),
                extra={"thread": match.group("thread")},
            )

    if source == "bgl":
        match = BGL_PATTERN.match(candidate)
        if match:
            return _entry(
                candidate,
                line_number,
                source,
                match.group("message"),
                _bgl_timestamp_to_iso(match.group("fancy")),
                match.group("level"),
                host=match.group("node"),
                process=match.group("component"),
                extra={
                    "subcomponent": match.group("subcomponent"),
                    "epoch": match.group("epoch"),
                },
            )

    if match := ISO_LEVEL_PATTERN.match(candidate):
        return _entry(candidate, line_number, source, match.group("message"), match.group("timestamp"), match.group("level"))

    if source == "apache":
        match = APACHE_ERROR_PATTERN.match(candidate)
        if match:
            client = match.group("client")
            if not client:
                client_match = APACHE_CLIENT_PATTERN.search(candidate)
                client = client_match.group("client") if client_match else None
            module = APACHE_MODULE_PATTERN.search(match.group("message"))
            return _entry(
                candidate,
                line_number,
                source,
                match.group("message"),
                match.group("timestamp"),
                match.group("level"),
                ip=client,
                process=module.group(1) if module else None,
                extra={"pid": match.group("pid")},
            )

    if match := SYSLOG_PATTERN.match(candidate):
        process = match.group("process").lower()
        syslog_source = "openssh" if "ssh" in process else "linux"
        host = match.group("host").lower()
        if (
            "kernel" in process
            or "com.apple" in process
            or "mDNSResponder".lower() in process
            or process in {"qq", "symptomsd", "configd"}
            or "macbook" in host
            or "calvisitor" in host
        ):
            syslog_source = "mac"
        return _entry(
            candidate,
            line_number,
            syslog_source,
            match.group("message"),
            match.group("timestamp"),
            host=match.group("host"),
            process=match.group("process"),
        )

    root_login = re.match(
        r"(?P<timestamp>[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
        r"(?P<host>\S+)\s+--\s+(?P<process>\S+\[\d+\]):\s*(?P<message>.*)",
        candidate,
    )
    if root_login:
        return _entry(
            candidate,
            line_number,
            "linux",
            root_login.group("message"),
            root_login.group("timestamp"),
            host=root_login.group("host"),
            process=root_login.group("process"),
        )

    if match := LEVEL_PATTERN.search(candidate):
        source_name = source
        message = candidate
        if source == "openstack":
            timestamp_match = re.search(r"\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+", candidate)
            if timestamp_match:
                timestamp = timestamp_match.group(0)
            else:
                timestamp = None
        else:
            timestamp = None
        return _entry(candidate, line_number, source_name, message, timestamp, match.group(1))

    if custom_pattern and (custom_match := custom_pattern.fullmatch(candidate)):
        fields = {
            name: value.strip().strip("[]\"'")
            for name, value in custom_match.groupdict().items()
            if value is not None
        }
        try:
            status_code = int(fields["status_code"]) if fields.get("status_code") else None
        except ValueError:
            status_code = None
        return _entry(
            candidate,
            line_number,
            "custom",
            fields.get("message") or candidate,
            fields.get("timestamp"),
            fields.get("level"),
            status_code=status_code,
            ip=fields.get("ip"),
            parser_recognized=True,
            host=fields.get("host"),
            process=fields.get("process", "").rstrip(":") or None,
            username=fields.get("username"),
            http_method=fields.get("http_method"),
            http_path=fields.get("http_path"),
        )
    return _entry(candidate, line_number, source, candidate, parser_recognized=False)


def _make_alert(entry: LogEntry, scan_text: str | None = None) -> dict[str, Any] | None:
    haystack = entry.raw if scan_text is None else scan_text
    for rule in RULES:
        if rule.pattern.search(haystack):
            return {
                "rule_id": rule.rule_id,
                "title": rule.title,
                "severity": rule.severity,
                "category": rule.category,
                "category_label": CATEGORY_LABELS.get(rule.category, rule.category),
                "confidence": rule.confidence,
                "confidence_label": CONFIDENCE_LABELS.get(rule.confidence, rule.confidence),
                "rationale": rule.rationale,
                "mitre": rule.mitre_summary(),
                "line_number": entry.line_number,
                "file": entry.file,
                "level": entry.level,
                "source": entry.source,
                "host": entry.host,
                "username": entry.username,
                "process": entry.process,
                "http_method": entry.http_method,
                "http_path": entry.http_path,
                "status_code": entry.status_code,
                "timestamp": entry.timestamp,
                "message": entry.message[:2_000],
                "message_truncated": len(entry.message) > 2_000,
                "evidence": entry.raw[:2_000],
                "evidence_truncated": len(entry.raw) > 2_000,
                "ip": entry.ip,
                "recommendation": rule.recommendation,
            }
    return None


def _increment_bounded(counter: Counter[str], value: str, limit: int = MAX_TRACKED_ENTITIES) -> bool:
    if value in counter:
        counter[value] += 1
        return False
    if len(counter) >= limit:
        return True
    counter[value] = 1
    return False


def _finding(
    rule_id: str,
    title: str,
    severity: str,
    category: str,
    message: str,
    recommendation: str,
    *,
    confidence: str = "medium",
    rationale: str = "",
    mitre: tuple[tuple[str, str], ...] = (),
    **extra: Any,
) -> dict[str, Any]:
    """Build a correlated finding with the same explanatory fields as an alert."""
    finding: dict[str, Any] = {
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "category": category,
        "category_label": CATEGORY_LABELS.get(category, category),
        "confidence": confidence,
        "confidence_label": CONFIDENCE_LABELS.get(confidence, confidence),
        "rationale": rationale,
        "message": message,
        "recommendation": recommendation,
        "mitre": [
            {
                "technique": technique,
                "name": MITRE_TECHNIQUES.get(technique, "Unmapped technique"),
                "justification": justification,
            }
            for technique, justification in mitre
        ],
    }
    finding.update(extra)
    return finding


def _rules_in_category(alert_rules: Mapping[str, int], category: str) -> dict[str, int]:
    return {
        rule_id: count
        for rule_id, count in alert_rules.items()
        if (rule := RULE_BY_ID.get(rule_id)) is not None and rule.category == category
    }


def _build_behavioral_findings(
    failures_by_ip: Counter[str],
    web_errors_by_ip: Counter[str],
    web_not_found_by_ip: Counter[str],
    web_unauthorized_by_ip: Counter[str],
    successful_after_failures_by_ip: set[str],
    alert_rules: Mapping[str, int],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for ip, count in failures_by_ip.items():
        if count >= 5:
            findings.append(
                _finding(
                    "repeated-authentication-failures",
                    "Repeated authentication failures from one source",
                    "MEDIUM",
                    "authentication",
                    f"{count} authentication failures were recorded for {ip}.",
                    "Review which accounts were targeted, and consider rate limiting or "
                    "blocking this source.",
                    confidence="high",
                    rationale=(
                        "Volume, not a single event, is the signal: a run of failures from one "
                        "address is the shape of password guessing."
                    ),
                    mitre=(
                        ("T1110", "Repeated failed authentications from one source are the "
                                  "brute-force pattern this technique describes."),
                    ),
                    ip=ip,
                    count=count,
                )
            )
    for ip in sorted(successful_after_failures_by_ip):
        findings.append(
            _finding(
                "successful-login-after-failures",
                "Successful authentication after repeated failures",
                "HIGH",
                "credential-access",
                f"A successful login from {ip} followed {failures_by_ip[ip]} "
                "authentication failures from the same source.",
                "Treat this session as potentially compromised: confirm the account owner was "
                "the one who logged in, review what the session accessed, and reset the "
                "credentials if the login was not legitimate.",
                confidence="high",
                rationale=(
                    "The sequence carries more meaning than either event alone: repeated "
                    "failures followed by acceptance is what a successful guessing attempt "
                    "looks like, and it is also what a legitimate user who mistyped a password "
                    "produces. It is reported as HIGH because the consequence differs, not "
                    "because intent is proven."
                ),
                mitre=(
                    ("T1110", "The preceding failures are the brute-force attempt."),
                    ("T1078", "An accepted login uses valid account credentials, whether "
                              "supplied by the owner or guessed."),
                ),
                ip=ip,
                count=failures_by_ip[ip],
            )
        )
    for ip, count in web_not_found_by_ip.items():
        if count >= 10:
            findings.append(
                _finding(
                    "web-path-scan",
                    "Repeated HTTP 404 responses from one source",
                    "MEDIUM",
                    "reconnaissance",
                    f"{count} not-found responses were recorded for {ip}.",
                    "Review the requested paths and correlate with authentication and "
                    "application logs.",
                    confidence="medium",
                    rationale=(
                        "A high count of distinct not-found responses suggests path "
                        "enumeration. Broken links, favicon requests, and crawlers also "
                        "produce 404s, so confirm the paths look deliberately probed."
                    ),
                    mitre=(
                        ("T1595", "Enumerating paths to find exposed resources is active "
                                  "scanning."),
                        ("T1083", "The requests probe for files and directories."),
                    ),
                    ip=ip,
                    count=count,
                )
            )
    for ip, count in web_unauthorized_by_ip.items():
        if count >= 10:
            findings.append(
                _finding(
                    "web-authentication-guessing",
                    "Repeated HTTP 401 responses from one source",
                    "MEDIUM",
                    "authentication",
                    f"{count} unauthorized responses were recorded for {ip}.",
                    "Correlate with identity-provider logs and review which accounts were "
                    "targeted.",
                    confidence="medium",
                    rationale=(
                        "Repeated rejections from one address suggest credential guessing "
                        "against the application. An expired session, a misconfigured client, "
                        "or a broken integration produces the same pattern."
                    ),
                    mitre=(
                        ("T1110", "Repeated rejected authentications are the guessing pattern."),
                    ),
                    ip=ip,
                    count=count,
                )
            )
    for ip, count in web_errors_by_ip.items():
        if count >= 20 and web_not_found_by_ip[ip] < 10:
            findings.append(
                _finding(
                    "web-error-burst",
                    "High volume of HTTP client or server errors",
                    "LOW",
                    "access-control",
                    f"{count} HTTP error responses were recorded for {ip}.",
                    "Check whether this traffic is expected and inspect the affected endpoints.",
                    confidence="low",
                    rationale=(
                        "Error volume can reflect an attack, a broken client, or an outage. "
                        "It is reported so a human can tell which."
                    ),
                    ip=ip,
                    count=count,
                )
            )

    # Anti-forensic and defense-evasion behavior is reported per line already.
    # Several different evasion mechanisms in one input is a stronger signal
    # than any of them alone, so it also becomes a correlated finding.
    evasion = _rules_in_category(alert_rules, "defense-evasion")
    if len(evasion) >= 2 or sum(evasion.values()) >= 3:
        findings.append(
            _finding(
                "defense-evasion-cluster",
                "Multiple defense-evasion indicators in one input",
                "HIGH",
                "defense-evasion",
                (
                    f"{len(evasion)} distinct defense-evasion rule(s) matched "
                    f"{sum(evasion.values())} time(s): {', '.join(sorted(evasion))}."
                ),
                "Treat the evidence as potentially tampered with. Identify which account ran "
                "each action, capture volatile evidence now, and recover earlier records from "
                "any central log collector or backup.",
                confidence="medium",
                rationale=(
                    "Combining several different evasion mechanisms is much less likely to be "
                    "coincidence or routine maintenance than any single action, but the same "
                    "tools also appear in legitimate cleanup scripts and installer logs."
                ),
                mitre=(
                    ("T1070", "The matched actions remove or alter records of activity."),
                    ("T1562", "Disabling logging or security tooling impairs defenses."),
                ),
                count=sum(evasion.values()),
                rule_ids=sorted(evasion),
            )
        )

    credential = _rules_in_category(alert_rules, "credential-access")
    if len(credential) >= 2:
        findings.append(
            _finding(
                "credential-access-cluster",
                "Multiple credential-access indicators in one input",
                "HIGH",
                "credential-access",
                (
                    f"{len(credential)} distinct credential-access rule(s) matched: "
                    f"{', '.join(sorted(credential))}."
                ),
                "Determine which systems and accounts the credential material belonged to, and "
                "treat those credentials as exposed until proven otherwise.",
                confidence="medium",
                rationale=(
                    "Different credential-access techniques appearing together suggests "
                    "methodical collection rather than a single incidental match."
                ),
                mitre=(
                    ("T1003", "The matched indicators target stored credential material."),
                    ("T1552", "Exposed or unsecured credentials are the objective."),
                ),
                count=sum(credential.values()),
                rule_ids=sorted(credential),
            )
        )
    return findings


def _build_evidence_quality_findings(quality: TimelineQuality) -> list[dict[str, Any]]:
    """Data-integrity findings about the timeline itself, not about attacks.

    These are reported so an investigator knows how far the timeline can be
    trusted. They are deliberately LOW severity and never raise the risk
    rating, because they describe the evidence rather than an intrusion.
    """
    summary = quality.to_dict()
    findings: list[dict[str, Any]] = []
    if summary["out_of_order"]:
        example = (summary["out_of_order_examples"] or [{}])[0]
        where = (
            f' (for example {example.get("file") or "input"} line '
            f'{example.get("line_number")})'
            if example.get("line_number")
            else ""
        )
        findings.append(
            _finding(
                "timeline-out-of-order",
                "Records are not in timestamp order",
                "LOW",
                "evidence-quality",
                (
                    f"{summary['out_of_order']} record(s) carry a timestamp earlier than a "
                    f"record that precedes them{where}."
                ),
                "Confirm whether the input merges several sources or was edited. Treat any "
                "reconstructed sequence as approximate until the ordering is explained.",
                confidence="medium",
                rationale=(
                    "Most logging systems append in time order, so time moving backwards can "
                    "indicate a merged file, a clock change, buffered writes, or an edited "
                    "log. It is also common in logs collected from several hosts, which is "
                    "why it is a data-quality note rather than an attack indicator."
                ),
                count=summary["out_of_order"],
            )
        )
    threshold = summary["gap_threshold_seconds"]
    if summary["largest_gap_seconds"] >= threshold and summary["gaps_over_threshold"]:
        hours = summary["largest_gap_seconds"] / 3600
        findings.append(
            _finding(
                "log-continuity-gap",
                "Gap in log continuity",
                "LOW",
                "evidence-quality",
                (
                    f"The largest interval between consecutive records is {hours:.1f} hour(s), "
                    f"from {summary['largest_gap_from']} to {summary['largest_gap_to']}; "
                    f"{summary['gaps_over_threshold']} interval(s) exceed "
                    f"{threshold // 3600} hour(s)."
                ),
                "Check whether collection was interrupted, or whether records from that "
                "window exist somewhere else. An unexplained gap is an area where activity "
                "cannot be assessed from this input alone.",
                confidence="low",
                rationale=(
                    "A quiet period, a restarted collector, and deliberately removed records "
                    "all look the same from inside one file. The gap is reported so it is not "
                    "mistaken for evidence of inactivity."
                ),
                count=summary["gaps_over_threshold"],
            )
        )
    return findings


def analyze_lines(
    lines: Iterable[str],
    source_hint: str | None = None,
    custom_pattern: re.Pattern[str] | None = None,
    custom_sample: str | None = None,
    file: str | None = None,
    integrity: list[dict[str, Any]] | None = None,
) -> AnalysisReport:
    """Analyze an iterable of log lines without retaining all parsed records."""
    return _analyze_stream(
        ((index, file, raw) for index, raw in enumerate(lines, start=1)),
        source_hint=source_hint,
        custom_pattern=custom_pattern,
        custom_sample=custom_sample,
        integrity=integrity,
    )


def analyze_sources(
    sources: Iterable[tuple[str, Iterable[str]]],
    source_hint: str | None = None,
    custom_pattern: re.Pattern[str] | None = None,
    custom_sample: str | None = None,
    integrity: list[dict[str, Any]] | None = None,
    progress_callback: Callable[[int, int, str | None], None] | None = None,
) -> AnalysisReport:
    """Analyze several named inputs as a single report.

    Line numbers restart for each input so that evidence stays verifiable
    ("app.log line 42"), and every record carries the name of the file it
    came from. Inputs are consumed lazily one after another, so only one
    file's lines are in flight at a time.
    """

    def indexed() -> Iterable[tuple[int, str | None, str]]:
        for name, lines in sources:
            for index, raw in enumerate(lines, start=1):
                yield index, name, raw

    return _analyze_stream(
        indexed(),
        source_hint=source_hint,
        custom_pattern=custom_pattern,
        custom_sample=custom_sample,
        integrity=integrity,
        progress_callback=progress_callback,
    )


def _analyze_stream(
    indexed_lines: Iterable[tuple[int, str | None, str]],
    source_hint: str | None = None,
    custom_pattern: re.Pattern[str] | None = None,
    custom_sample: str | None = None,
    integrity: list[dict[str, Any]] | None = None,
    progress_callback: Callable[[int, int, str | None], None] | None = None,
) -> AnalysisReport:
    """Single streaming pass shared by analyze_lines and analyze_sources."""
    if custom_pattern is not None:
        if custom_sample is None:
            raise ValueError("A sample line is required to confirm a custom parser.")
        custom_pattern = confirmed_custom_pattern(
            custom_pattern.pattern,
            custom_sample,
        )
    started_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    levels: Counter[str] = Counter()
    sources: Counter[str] = Counter()
    status_codes: Counter[str] = Counter()
    http_methods: Counter[str] = Counter()
    http_status_classes: Counter[str] = Counter()
    error_messages: Counter[str] = Counter()
    users: Counter[str] = Counter()
    hosts: Counter[str] = Counter()
    processes: Counter[str] = Counter()
    ip_events: Counter[str] = Counter()
    ip_alerts: Counter[str] = Counter()
    failures_by_ip: Counter[str] = Counter()
    web_errors_by_ip: Counter[str] = Counter()
    web_not_found_by_ip: Counter[str] = Counter()
    web_unauthorized_by_ip: Counter[str] = Counter()
    successful_after_failures_by_ip: set[str] = set()
    time_buckets: Counter[str] = Counter()
    level_timeline: dict[str, Counter[str]] = {}
    time_buckets_truncated = False
    event_rows: list[dict[str, Any]] = []
    routine_alerts: list[dict[str, Any]] = []
    high_priority_alerts: list[dict[str, Any]] = []
    alert_severities: Counter[str] = Counter()
    alert_rules: Counter[str] = Counter()
    timestamped_entries = 0
    suspicious_event_count = 0
    total_lines = 0
    parsed_entries = 0
    blank_lines = 0
    generic_entries = 0
    decoding_replacement_lines = 0
    nul_lines = 0
    scan_truncated_lines = 0
    entity_tracking_truncated = False

    statistics = StatisticsEngine()
    indicators = IndicatorStore()
    entities = EntityTimeline()
    timeline_quality = TimelineQuality()
    file_records: Counter[str] = Counter()
    input_files: list[str] = []

    for line_number, file_name, raw_line in indexed_lines:
        total_lines += 1
        if progress_callback is not None and total_lines % 200 == 0:
            progress_callback(total_lines, suspicious_event_count, file_name)
        # Defensive: a caller may hand over bytes, and a stray non-str would
        # otherwise abort the whole scan.
        if isinstance(raw_line, (bytes, bytearray)):
            raw_line = bytes(raw_line).decode("utf-8", "replace")
        elif not isinstance(raw_line, str):
            raw_line = str(raw_line)
        line = raw_line.rstrip("\r\n")
        if "\ufffd" in line:
            decoding_replacement_lines += 1
        if "\x00" in line:
            nul_lines += 1
        # Bounded scan window: one pathological multi-megabyte line would
        # otherwise be handed to every rule and indicator pattern.
        if len(line) > MAX_SCAN_CHARS:
            scan_truncated_lines += 1
            scan_text = line[:MAX_SCAN_CHARS]
        else:
            scan_text = line
        entry = parse_log_line(
            line,
            line_number,
            source_hint=source_hint,
            custom_pattern=custom_pattern,
            file=file_name,
        )
        if entry is None:
            blank_lines += 1
            continue
        parsed_entries += 1
        if file_name:
            if file_name not in file_records:
                input_files.append(file_name)
            file_records[file_name] += 1
        # Parsed once and shared with the statistics pass, which needs the
        # same hour bucket for its time-of-day field report.
        bucket = time_bucket(entry.timestamp)
        statistics.observe(entry, bucket)
        indicators.observe(entry, scan_text)
        entities.observe(entry)
        timeline_quality.observe(entry)
        if len(event_rows) < MAX_STORED_EVENT_ROWS:
            event_rows.append(
                {
                    "line_number": entry.line_number,
                    "timestamp": entry.timestamp,
                    "level": entry.level,
                    "source": entry.source,
                    "ip": entry.ip,
                    "username": entry.username,
                    "host": entry.host,
                    "process": entry.process,
                    "http_method": entry.http_method,
                    "http_path": entry.http_path,
                    "status_code": entry.status_code,
                    "file": entry.file,
                    "extra": dict(entry.extra),
                    "message": entry.message[:500],
                    "message_truncated": len(entry.message) > 500,
                }
            )
        levels[entry.level] += 1
        sources[entry.source] += 1
        if not entry.parser_recognized:
            generic_entries += 1
        if entry.status_code is not None:
            status_codes[str(entry.status_code)] += 1
            http_status_classes[f"{entry.status_code // 100}xx"] += 1
        if method_match := HTTP_METHOD_PATTERN.search(entry.raw):
            http_methods[method_match.group("method").upper()] += 1
        if entry.username:
            entity_tracking_truncated |= _increment_bounded(users, entry.username)
        if entry.host:
            entity_tracking_truncated |= _increment_bounded(hosts, entry.host)
        if entry.process:
            entity_tracking_truncated |= _increment_bounded(processes, entry.process)
        if entry.level in {"ERROR", "CRITICAL", "WARNING"}:
            error_messages[entry.message.strip()] += 1
        if len(error_messages) > MAX_TRACKED_ERROR_MESSAGES:
            error_messages = Counter(dict(error_messages.most_common(MAX_TRACKED_ERROR_MESSAGES // 2)))
        if bucket:
            timestamped_entries += 1
            if bucket not in time_buckets and len(time_buckets) >= MAX_STORED_TIME_BUCKETS:
                oldest_bucket = min(time_buckets)
                if bucket <= oldest_bucket:
                    time_buckets_truncated = True
                    bucket = ""
                else:
                    del time_buckets[oldest_bucket]
                    del level_timeline[oldest_bucket]
                    time_buckets_truncated = True
            if bucket:
                time_buckets[bucket] += 1
                level_timeline.setdefault(bucket, Counter())[entry.level] += 1

        if entry.ip:
            ip_events[entry.ip] += 1
            if AUTH_FAILURE_PATTERN.search(entry.raw):
                failures_by_ip[entry.ip] += 1
            elif SUCCESSFUL_LOGIN_PATTERN.search(entry.raw) and failures_by_ip[entry.ip] >= 5:
                successful_after_failures_by_ip.add(entry.ip)
            if entry.status_code is not None and entry.status_code >= 400:
                web_errors_by_ip[entry.ip] += 1
            if entry.status_code == 404:
                web_not_found_by_ip[entry.ip] += 1
            if entry.status_code == 401:
                web_unauthorized_by_ip[entry.ip] += 1

        alert = _make_alert(entry, scan_text)
        if alert:
            suspicious_event_count += 1
            alert_severities[alert["severity"]] += 1
            alert_rules[alert["rule_id"]] += 1
            if entry.ip:
                ip_alerts[entry.ip] += 1
            if alert["severity"] in {"HIGH", "CRITICAL"}:
                if len(high_priority_alerts) < MAX_STORED_FINDINGS:
                    high_priority_alerts.append(alert)
            elif len(routine_alerts) < MAX_STORED_ALERTS - MAX_STORED_FINDINGS:
                routine_alerts.append(alert)

    findings = _build_behavioral_findings(
        failures_by_ip,
        web_errors_by_ip,
        web_not_found_by_ip,
        web_unauthorized_by_ip,
        successful_after_failures_by_ip,
        alert_rules,
    )
    findings.extend(_build_evidence_quality_findings(timeline_quality))
    findings_count = (
        alert_severities["HIGH"]
        + alert_severities["CRITICAL"]
        + len(findings)
    )
    severity_order = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
    findings.extend(high_priority_alerts)
    findings.sort(
        key=lambda finding: (
            -severity_order.get(str(finding.get("severity")), 0),
            int(finding.get("line_number", 0)),
        )
    )
    findings_truncated = findings_count > MAX_STORED_FINDINGS
    findings = findings[:MAX_STORED_FINDINGS]
    suspicious_events = sorted(
        high_priority_alerts + routine_alerts,
        key=lambda alert: int(alert["line_number"]),
    )
    unique_ip_count = len(ip_events)
    unique_ips = heapq.nsmallest(MAX_STORED_UNIQUE_IPS, ip_events)
    ip_activity = heapq.nlargest(
        MAX_STORED_IP_ACTIVITY,
        (
        {
            "ip": ip,
            "events": ip_events[ip],
            "suspicious_events": ip_alerts[ip],
        }
            for ip in ip_events
        ),
        key=lambda activity: (
            activity["suspicious_events"],
            activity["events"],
            activity["ip"],
        ),
    )
    ip_activity_truncated = unique_ip_count > MAX_STORED_IP_ACTIVITY
    ip_activity.sort(
        key=lambda activity: (
            -activity["suspicious_events"],
            -activity["events"],
            activity["ip"],
        )
    )
    ip_activity = ip_activity[:MAX_STORED_IP_ACTIVITY]
    risk_level = next(
        (
            severity
            for severity in ("CRITICAL", "HIGH", "MEDIUM")
            if alert_severities[severity]
            or any(finding["severity"] == severity for finding in findings)
        ),
        "LOW",
    )

    report = AnalysisReport(
        total_lines=total_lines,
        parsed_entries=parsed_entries,
        blank_lines=blank_lines,
        generic_entries=generic_entries,
        decoding_replacement_lines=decoding_replacement_lines,
        nul_lines=nul_lines,
        scan_truncated_lines=scan_truncated_lines,
        levels=dict(levels),
        status_codes=dict(status_codes),
        http_methods=dict(http_methods),
        http_status_classes=dict(http_status_classes),
        unique_ips=unique_ips,
        suspicious_events=suspicious_events,
        top_errors=error_messages.most_common(10),
        sources=dict(sources),
        findings=findings,
        ip_activity=ip_activity,
        top_users=users.most_common(10),
        top_hosts=hosts.most_common(10),
        top_processes=processes.most_common(10),
        entity_tracking_truncated=entity_tracking_truncated,
        timestamped_entries=timestamped_entries,
        risk_level=risk_level,
        suspicious_event_count=suspicious_event_count,
        unique_ip_count=unique_ip_count,
        alerts_truncated=suspicious_event_count > len(suspicious_events),
        findings_truncated=findings_truncated,
        ip_activity_truncated=ip_activity_truncated,
        time_buckets=dict(time_buckets),
        event_rows=event_rows,
        event_rows_truncated=parsed_entries > len(event_rows),
        level_timeline={
            bucket: dict(counts) for bucket, counts in sorted(level_timeline.items())
        },
        time_buckets_truncated=time_buckets_truncated,
        alert_severities=dict(alert_severities),
        alert_rules=dict(alert_rules),
        findings_count=findings_count,
        unique_ips_truncated=unique_ip_count > MAX_STORED_UNIQUE_IPS,
        statistics=statistics.to_dict(),
        forensics={
            "indicators": indicators.to_dict(),
            "entities": entities.to_dict(),
            "timeline_quality": timeline_quality.to_dict(),
        },
        input_integrity=list(integrity or []),
        analysis_started_at=started_at,
        analysis_completed_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        input_files=input_files,
        input_file_records=[file_records[name] for name in input_files],
    )
    # The narrative reads final counts, so it is built once, at the end.
    report.narrative = build_narrative(report)
    if progress_callback is not None:
        progress_callback(total_lines, suspicious_event_count, input_files[-1] if input_files else None)
    return report


def analyze_text(text: str) -> AnalysisReport:
    return analyze_lines(text.splitlines())


def analyze_log_file(path: str | Path) -> AnalysisReport:
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"Log file does not exist: {path}")
    if not file_path.is_file():
        raise IsADirectoryError(f"Log path is not a file: {path}")

    with file_path.open("rb") as binary:
        stream = HashingTextStream(binary)
        try:
            report = analyze_lines(stream, file=file_path.name)
        finally:
            digest, byte_count = stream.digest, stream.bytes_read
            stream.close()
    report.input_integrity = [
        integrity_record(file_path.name, digest, byte_count)
    ]
    return report


def analyze_log_files(paths: Iterable[str | Path]) -> AnalysisReport:
    """Analyze several local files as one report.

    Every path is validated before any reading starts, so a bad path fails
    fast instead of part-way through a long scan. Files are streamed one at
    a time and are closed even if analysis raises, and each file's SHA-256 is
    computed over the bytes as they are read.
    """
    file_paths = [Path(path) for path in paths]
    if not file_paths:
        raise ValueError("Provide at least one log file to analyze.")
    for file_path in file_paths:
        if not file_path.exists():
            raise FileNotFoundError(f"Log file does not exist: {file_path}")
        if not file_path.is_file():
            raise IsADirectoryError(f"Log path is not a file: {file_path}")

    integrity: list[dict[str, Any]] = []

    def sources() -> Iterable[tuple[str, Iterable[str]]]:
        with ExitStack() as stack:
            for file_path in file_paths:
                binary = stack.enter_context(file_path.open("rb"))
                stream = stack.enter_context(HashingTextStream(binary))
                record: dict[str, Any] = {
                    "file": file_path.name,
                    "algorithm": "sha256",
                    "digest": "",
                    "bytes": 0,
                }
                integrity.append(record)
                yield file_path.name, stream
                # The consumer has finished this file and the stream is still
                # open, so the digest can be finalized here.
                record["digest"] = stream.digest
                record["bytes"] = stream.bytes_read

    report = analyze_sources(sources())
    report.input_integrity = [
        integrity_record(item["file"], item["digest"], item["bytes"])
        for item in integrity
    ]
    return report
