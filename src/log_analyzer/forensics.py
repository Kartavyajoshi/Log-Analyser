"""Forensic collectors that run alongside the parsing pass.

Four capabilities, all bounded and all explicit about their limits:

* **Indicator extraction** - addresses, URLs, domain names, e-mail addresses,
  file hashes, file paths, registry keys and user agents found in record text.
  These are *strings that look like indicators*, not confirmed infrastructure.
* **Entity timelines** - first and last observation of each address, account and
  host, which is what triage needs before reading individual records.
* **Timeline quality** - records that move backwards in time, the largest gap
  between consecutive records, and the overall span. Out-of-order time is a
  data-integrity signal: it can indicate merged sources or edited logs.
* **Evidence integrity** - a digest of the exact bytes that were analysed, so a
  report can be tied to a specific artifact.

Nothing here decides that activity is malicious.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import ipaddress
import re
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Iterable

from .models import LogEntry
from .stats import parse_timestamp

# Distinct indicator values retained per kind.
MAX_INDICATORS_PER_KIND = 2_000
# Longest indicator value retained, to bound memory from a pathological record.
MAX_INDICATOR_LENGTH = 300
# Distinct entities tracked per kind for first/last-seen reporting.
MAX_TRACKED_ENTITIES = 10_000

INDICATOR_LABELS: dict[str, str] = {
    "url": "URLs",
    "domain": "Domain names",
    "ipv4": "IPv4 addresses",
    "ipv6": "IPv6 addresses",
    "email": "E-mail addresses",
    "md5": "MD5 hashes",
    "sha1": "SHA-1 hashes",
    "sha256": "SHA-256 hashes",
    "windows_path": "Windows file paths",
    "unix_path": "Unix file paths",
    "registry_key": "Registry keys",
    "user_agent": "User agents",
}

INDICATOR_ORDER: tuple[str, ...] = (
    "ipv4",
    "ipv6",
    "domain",
    "url",
    "email",
    "sha256",
    "sha1",
    "md5",
    "windows_path",
    "unix_path",
    "registry_key",
    "user_agent",
)

# Common TLDs only. This list is deliberately finite: an unknown TLD is a miss
# rather than a false positive, which is the right trade-off for evidence.
_TLDS = (
    "com|net|org|edu|gov|mil|int|info|biz|name|pro|aero|coop|museum|"
    "io|ai|app|dev|cloud|tech|online|site|shop|store|club|xyz|top|live|"
    "link|click|download|stream|host|press|space|website|fun|icu|work|"
    "co|uk|de|fr|jp|cn|ru|br|in|au|ca|nl|se|pl|it|es|ch|at|be|dk|no|fi|"
    "cz|gr|pt|ro|hu|ie|nz|za|mx|ar|tr|ir|vn|th|id|ph|my|sg|hk|tw|kr|ua|"
    "by|kz|su|pw|cc|tv|me|eu|is|lt|lv|ee|sk|si|hr|bg|rs|md|ge|am|az|"
    "onion"
)

_URL_PATTERN = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>()\[\]{},;]{4,}", re.IGNORECASE)
_DOMAIN_PATTERN = re.compile(
    r"(?<![\w.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:" + _TLDS + r"))(?![\w.-])",
    re.IGNORECASE,
)
_IPV4_PATTERN = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_IPV6_PATTERN = re.compile(r"(?<![\w:])(?:[A-Fa-f0-9]{0,4}:){2,7}[A-Fa-f0-9]{0,4}(?![\w:])")
_EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SHA256_PATTERN = re.compile(r"(?<![A-Fa-f0-9])[A-Fa-f0-9]{64}(?![A-Fa-f0-9])")
_SHA1_PATTERN = re.compile(r"(?<![A-Fa-f0-9])[A-Fa-f0-9]{40}(?![A-Fa-f0-9])")
_MD5_PATTERN = re.compile(r"(?<![A-Fa-f0-9])[A-Fa-f0-9]{32}(?![A-Fa-f0-9])")
_WINDOWS_PATH_PATTERN = re.compile(
    r"(?<![\w])(?:[A-Za-z]:\\|\\\\[A-Za-z0-9._-]+\\\\)[^\s\"'<>|*?]{2,}"
)
_UNIX_PATH_PATTERN = re.compile(
    r"(?<![\w:/])/(?:etc|var|tmp|home|root|usr|opt|dev/shm|proc|boot|srv|bin|sbin)"
    r"(?:/[^\s\"'<>|*?]+)*"
)
_REGISTRY_PATTERN = re.compile(
    r"\bHK(?:LM|CU|CR|U|CC)\\[^\s\"'<>|]{2,}", re.IGNORECASE
)
_USER_AGENT_PATTERN = re.compile(
    r"\"(Mozilla/[^\"\r\n]{4,}|curl/[^\"\r\n]{1,}|Wget/[^\"\r\n]{1,}|"
    r"python-requests/[^\"\r\n]{1,}|Go-http-client/[^\"\r\n]{1,}|"
    r"sqlmap/[^\"\r\n]{1,}|Nikto[^\"\r\n]{1,}|masscan[^\"\r\n]{1,})\""
)

# Cheap gates. Each one is a *necessary* condition of the pattern it guards, so
# skipping the regex when the gate is false cannot change the result. They exist
# because running twelve patterns over every record dominated the scan:
#   url          -> the pattern requires "://"
#   domain       -> requires a dot followed by a TLD of two or more letters
#   ipv4         -> requires three dots
#   ipv6         -> requires at least two colons
#   email        -> requires "@"
#   hashes       -> every hash pattern contains a 32-character hex run
#   windows_path -> requires a drive ":\" or a UNC "\\"
#   unix_path    -> requires one of the literal prefixes in the alternation
#   registry     -> requires the case-insensitive literal "hk"
#   user_agent   -> every alternative sits inside double quotes
_HEX_RUN = re.compile(r"[A-Fa-f0-9]{32}")
_DOT_BEFORE_TLD = re.compile(r"\.[A-Za-z]{2,}")
_UNIX_PATH_PREFIXES = (
    "/etc", "/var", "/tmp", "/home", "/root", "/usr", "/opt",
    "/dev/shm", "/proc", "/boot", "/srv", "/bin", "/sbin",
)


def _clean(value: str) -> str | None:
    text = value.strip().strip("\"'<>(),;")
    text = text.rstrip(".")
    if not text or len(text) > MAX_INDICATOR_LENGTH:
        return None
    return text


def extract_indicators(text: str) -> dict[str, set[str]]:
    """Find indicator-shaped strings in one piece of record text.

    Every extractor is guarded by a cheap check that the pattern cannot match
    without, so gating changes cost but never results.
    """
    found: dict[str, set[str]] = {}
    if not text:
        return found

    def collect(kind: str, pattern: re.Pattern[str], source: str = text) -> None:
        for match in pattern.finditer(source):
            value = _clean(match.group(0))
            if value:
                found.setdefault(kind, set()).add(value)

    urls: set[str] = set()
    if "://" in text:
        for match in _URL_PATTERN.finditer(text):
            value = _clean(match.group(0))
            if value:
                urls.add(value)
    if urls:
        found["url"] = urls

    # Domain extraction skips anything already captured as a URL so that a URL
    # does not also appear as a bare domain.
    remainder = text
    for url in urls:
        remainder = remainder.replace(url, " ")
    if _DOT_BEFORE_TLD.search(remainder):
        collect("domain", _DOMAIN_PATTERN, remainder)

    if text.count(".") >= 3:
        for match in _IPV4_PATTERN.finditer(text):
            value = _clean(match.group(0))
            if not value:
                continue
            try:
                if isinstance(ipaddress.ip_address(value), ipaddress.IPv4Address):
                    found.setdefault("ipv4", set()).add(value)
            except ValueError:
                continue

    if text.count(":") >= 2:
        for match in _IPV6_PATTERN.finditer(text):
            value = _clean(match.group(0))
            if not value or ":" not in value:
                continue
            try:
                if isinstance(ipaddress.ip_address(value), ipaddress.IPv6Address):
                    found.setdefault("ipv6", set()).add(value)
            except ValueError:
                continue

    if "@" in text:
        collect("email", _EMAIL_PATTERN)

    if _HEX_RUN.search(text):
        collect("sha256", _SHA256_PATTERN)
        collect("sha1", _SHA1_PATTERN)
        collect("md5", _MD5_PATTERN)

    if ":\\" in text or "\\\\" in text:
        collect("windows_path", _WINDOWS_PATH_PATTERN)

    lowered = text.lower()
    if any(prefix in lowered for prefix in _UNIX_PATH_PREFIXES):
        collect("unix_path", _UNIX_PATH_PATTERN)

    if "hk" in lowered:
        collect("registry_key", _REGISTRY_PATTERN)

    if '"' in text:
        collect("user_agent", _USER_AGENT_PATTERN)

    return found


@dataclass
class IndicatorValue:
    value: str
    count: int = 0
    first_line: int = 0
    last_line: int = 0


class IndicatorStore:
    """Bounded counts of indicator-shaped values, with first/last line seen."""

    def __init__(self, max_per_kind: int = MAX_INDICATORS_PER_KIND) -> None:
        self.max_per_kind = max_per_kind
        self._values: dict[str, dict[str, IndicatorValue]] = {}
        self._overflow: Counter[str] = Counter()
        self._capped: set[str] = set()

    def observe(self, entry: LogEntry, scan_text: str | None = None) -> None:
        # The message carries most indicators; the request path is included
        # because probes are usually recorded there rather than in prose, and
        # format-specific fields carry user agents and referrers.
        # `scan_text` lets the caller supply an already length-bounded window.
        if scan_text is not None:
            text = scan_text
        else:
            parts = [entry.message]
            if entry.http_path:
                parts.append(entry.http_path)
            if entry.extra:
                parts.extend(str(value) for value in entry.extra.values() if value)
            text = " ".join(parts)
        for kind, values in extract_indicators(text).items():
            bucket = self._values.setdefault(kind, {})
            for value in values:
                existing = bucket.get(value)
                if existing is not None:
                    existing.count += 1
                    existing.last_line = entry.line_number
                elif len(bucket) < self.max_per_kind:
                    bucket[value] = IndicatorValue(
                        value=value,
                        count=1,
                        first_line=entry.line_number,
                        last_line=entry.line_number,
                    )
                else:
                    self._capped.add(kind)
                    self._overflow[kind] += 1

    def to_dict(self, top_n: int = 25) -> dict[str, Any]:
        kinds = []
        total = 0
        for kind in INDICATOR_ORDER:
            bucket = self._values.get(kind)
            if not bucket:
                continue
            ordered = sorted(
                bucket.values(), key=lambda item: (-item.count, item.value)
            )
            distinct = len(bucket)
            total += distinct
            shown = ordered[:top_n]
            kinds.append(
                {
                    "kind": kind,
                    "label": INDICATOR_LABELS.get(kind, kind),
                    "distinct": distinct,
                    "occurrences": sum(item.count for item in bucket.values()),
                    "values": [
                        {
                            "value": item.value,
                            "count": item.count,
                            "first_line": item.first_line,
                            "last_line": item.last_line,
                        }
                        for item in shown
                    ],
                    "values_truncated": distinct > len(shown),
                    "distinct_capped": kind in self._capped,
                    "untracked_occurrences": self._overflow.get(kind, 0),
                }
            )
        return {
            "kinds": kinds,
            "kind_count": len(kinds),
            "distinct_total": total,
            "max_per_kind": self.max_per_kind,
            "top_n": top_n,
            "any_capped": bool(self._capped),
        }


@dataclass
class EntityObservation:
    value: str
    kind: str
    occurrences: int = 0
    first_line: int = 0
    first_timestamp: str | None = None
    last_line: int = 0
    last_timestamp: str | None = None
    first_file: str | None = None
    last_file: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "value": self.value,
            "occurrences": self.occurrences,
            "first_line": self.first_line,
            "first_timestamp": self.first_timestamp,
            "first_file": self.first_file,
            "last_line": self.last_line,
            "last_timestamp": self.last_timestamp,
            "last_file": self.last_file,
        }


class EntityTimeline:
    """First and last observation of each address, account and host."""

    KINDS = ("ip", "username", "host")

    def __init__(self, max_entities: int = MAX_TRACKED_ENTITIES) -> None:
        self.max_entities = max_entities
        self._entities: dict[str, dict[str, EntityObservation]] = {
            kind: {} for kind in self.KINDS
        }
        self.capped = False

    def observe(self, entry: LogEntry) -> None:
        for kind in self.KINDS:
            value = getattr(entry, kind, None)
            if not value:
                continue
            bucket = self._entities[kind]
            existing = bucket.get(value)
            if existing is None:
                if len(bucket) >= self.max_entities:
                    self.capped = True
                    continue
                bucket[value] = EntityObservation(
                    value=value,
                    kind=kind,
                    occurrences=1,
                    first_line=entry.line_number,
                    first_timestamp=entry.timestamp,
                    last_line=entry.line_number,
                    last_timestamp=entry.timestamp,
                    first_file=entry.file,
                    last_file=entry.file,
                )
                continue
            existing.occurrences += 1
            existing.last_line = entry.line_number
            existing.last_timestamp = entry.timestamp
            existing.last_file = entry.file

    def to_dict(self, top_n: int = 15) -> dict[str, Any]:
        groups = []
        total = 0
        for kind in self.KINDS:
            bucket = self._entities[kind]
            if not bucket:
                continue
            total += len(bucket)
            ordered = sorted(
                bucket.values(), key=lambda item: (-item.occurrences, item.value)
            )
            groups.append(
                {
                    "kind": kind,
                    "label": {
                        "ip": "Source addresses",
                        "username": "Accounts",
                        "host": "Hosts",
                    }[kind],
                    "distinct": len(bucket),
                    "entities": [item.to_dict() for item in ordered[:top_n]],
                    "entities_truncated": len(bucket) > top_n,
                }
            )
        return {
            "groups": groups,
            "distinct_total": total,
            "capped": self.capped,
            "max_entities": self.max_entities,
            "top_n": top_n,
        }


class TimelineQuality:
    """Out-of-order records and collection gaps, per input file."""

    def __init__(self, gap_threshold_seconds: int = 3_600) -> None:
        self.gap_threshold_seconds = gap_threshold_seconds
        self.parsed_timestamps = 0
        self.out_of_order = 0
        self.out_of_order_examples: list[dict[str, Any]] = []
        self.span_start: datetime | None = None
        self.span_end: datetime | None = None
        self.largest_gap_seconds = 0
        self.largest_gap_from: datetime | None = None
        self.largest_gap_to: datetime | None = None
        self.gaps_over_threshold = 0
        self._previous: datetime | None = None
        self._previous_file: str | None = None
        self._high_water: dict[str, datetime] = {}

    def observe(self, entry: LogEntry) -> None:
        parsed = parse_timestamp(entry.timestamp)
        if parsed is None:
            return
        key = entry.file or ""
        if key != self._previous_file:
            # Line numbering restarts per file, so ordering is judged per file.
            self._previous = None
            self._previous_file = key

        self.parsed_timestamps += 1
        if self.span_start is None or parsed < self.span_start:
            self.span_start = parsed
        if self.span_end is None or parsed > self.span_end:
            self.span_end = parsed

        high_water = self._high_water.get(key)
        if high_water is not None and parsed < high_water:
            self.out_of_order += 1
            if len(self.out_of_order_examples) < 5:
                self.out_of_order_examples.append(
                    {
                        "line_number": entry.line_number,
                        "file": entry.file,
                        "timestamp": entry.timestamp,
                        "previous_timestamp": high_water.isoformat(sep=" "),
                    }
                )
        else:
            self._high_water[key] = parsed

        previous = self._previous
        if previous is not None:
            delta = int((parsed - previous).total_seconds())
            if delta > self.largest_gap_seconds:
                self.largest_gap_seconds = delta
                self.largest_gap_from = previous
                self.largest_gap_to = parsed
            if delta >= self.gap_threshold_seconds:
                self.gaps_over_threshold += 1
        self._previous = parsed

    def to_dict(self) -> dict[str, Any]:
        span_seconds = 0
        if self.span_start and self.span_end:
            span_seconds = int((self.span_end - self.span_start).total_seconds())
        return {
            "parsed_timestamps": self.parsed_timestamps,
            "out_of_order": self.out_of_order,
            "out_of_order_examples": self.out_of_order_examples,
            "span_start": self.span_start.isoformat(sep=" ") if self.span_start else None,
            "span_end": self.span_end.isoformat(sep=" ") if self.span_end else None,
            "span_seconds": span_seconds,
            "largest_gap_seconds": self.largest_gap_seconds,
            "largest_gap_from": self.largest_gap_from.isoformat(sep=" ")
            if self.largest_gap_from
            else None,
            "largest_gap_to": self.largest_gap_to.isoformat(sep=" ")
            if self.largest_gap_to
            else None,
            "gaps_over_threshold": self.gaps_over_threshold,
            "gap_threshold_seconds": self.gap_threshold_seconds,
        }


class HashingRawReader(io.RawIOBase):
    """Read-through binary wrapper that digests every byte it yields.

    Used so that evidence integrity is computed over the exact bytes read,
    without buffering the whole input or reading it twice.
    """

    def __init__(self, raw: Any, algorithm: str = "sha256") -> None:
        super().__init__()
        self._raw = raw
        self._hash = hashlib.new(algorithm)
        self.algorithm = algorithm
        self.bytes_read = 0

    def readable(self) -> bool:  # pragma: no cover - trivial
        return True

    def readinto(self, buffer: Any) -> int:
        view = memoryview(buffer)
        chunk = self._raw.read(len(view))
        if not chunk:
            return 0
        view[: len(chunk)] = chunk
        self._hash.update(chunk)
        self.bytes_read += len(chunk)
        return len(chunk)

    def close(self) -> None:
        try:
            self._raw.close()
        finally:
            super().close()

    @property
    def hexdigest(self) -> str:
        return self._hash.hexdigest()


class HashingTextStream(io.TextIOWrapper):
    """Text stream over :class:`HashingRawReader`, exposing the digest.

    Automatically decompresses gzip-compressed inputs (magic header ``1f 8b``)
    on the fly while computing the SHA-256 digest over the exact raw bytes read.
    """

    def __init__(self, raw: Any, encoding: str = "utf-8-sig", errors: str = "replace") -> None:
        self._hasher = HashingRawReader(raw)
        buffered = io.BufferedReader(self._hasher, buffer_size=65536)
        self._gzip_stream: gzip.GzipFile | None = None
        self.is_compressed = False
        byte_stream: Any = buffered
        if buffered.peek(2)[:2] == b"\x1f\x8b":
            self._gzip_stream = gzip.GzipFile(fileobj=buffered, mode="rb")
            byte_stream = io.BufferedReader(self._gzip_stream, buffer_size=65536)
            self.is_compressed = True
        super().__init__(byte_stream, encoding=encoding, errors=errors)

    def close(self) -> None:
        try:
            super().close()
        finally:
            if self._gzip_stream is not None:
                try:
                    self._gzip_stream.close()
                except Exception:
                    pass

    @property
    def digest(self) -> str:
        # Flush the text layer so every byte read has reached the digest.
        self.flush()
        return self._hasher.hexdigest

    @property
    def bytes_read(self) -> int:
        return self._hasher.bytes_read


def integrity_record(
    name: str,
    digest: str,
    bytes_read: int,
    algorithm: str = "sha256",
) -> dict[str, Any]:
    """One evidence-integrity entry for the report."""
    return {
        "file": name,
        "algorithm": algorithm,
        "digest": digest,
        "bytes": bytes_read,
    }


def collect_forensics(
    entries: Iterable[LogEntry],
) -> dict[str, Any]:  # pragma: no cover - convenience for callers/tests
    """Run every collector over a materialised iterable of entries."""
    indicators = IndicatorStore()
    entities = EntityTimeline()
    quality = TimelineQuality()
    for entry in entries:
        indicators.observe(entry)
        entities.observe(entry)
        quality.observe(entry)
    return {
        "indicators": indicators.to_dict(),
        "entities": entities.to_dict(),
        "timeline_quality": quality.to_dict(),
    }


__all__ = [
    "EntityTimeline",
    "HashingRawReader",
    "HashingTextStream",
    "IndicatorStore",
    "TimelineQuality",
    "collect_forensics",
    "extract_indicators",
    "integrity_record",
]
