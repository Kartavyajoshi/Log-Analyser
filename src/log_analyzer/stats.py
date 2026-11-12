"""Generic, format-agnostic field statistics and cross-reference reports.

Sawmill-style log tools work by treating every recognized field as a
reportable dimension: any field can produce a "top values" report, and any
two fields can be cross-referenced into a matrix. This module implements
that idea generically so that adding a new log format automatically gives
it statistics reports without writing any report code for it.

Everything here is bounded. Counters cap how many distinct values they
retain, and the cap is reported honestly rather than silently dropping
data. Counts that are not affected by a cap (total events, present/missing
per field) stay exact.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Iterable, Mapping

from .models import LogEntry

# Distinct values retained per field for top-N reporting. Bounded so that a
# high-cardinality field (a unique request id, say) cannot exhaust memory.
MAX_TRACKED_DISTINCT = 10_000

# Values shown per field in the rendered report and in exports.
DEFAULT_TOP_N = 10
MAX_TOP_N = 100

# Cross-reference (crosstab) bounds: rows x columns of retained distinct
# values. Everything beyond the cap is accumulated into an "(other)" bucket
# so row and column totals remain exact.
MAX_CROSSTAB_ROWS = 40
MAX_CROSSTAB_COLS = 20

OTHER_LABEL = "(other)"
MISSING_LABEL = "(missing)"

# Human labels for the normalized event model, used by the report and the
# statistics export. Field ids stay stable so filters and exports agree.
FIELD_LABELS: dict[str, str] = {
    "source": "Parser / source",
    "level": "Severity level",
    "ip": "Source address",
    "host": "Host",
    "process": "Process / service",
    "username": "Username",
    "http_method": "HTTP method",
    "http_path": "Request path",
    "status_code": "HTTP status",
    "message": "Message",
    "file": "Source file",
    "time_bucket": "Hour bucket (as logged)",
}

# Order fields are presented in. Extra (format-specific) fields follow.
PREFERRED_FIELD_ORDER: tuple[str, ...] = (
    "level",
    "source",
    "ip",
    "host",
    "process",
    "username",
    "http_method",
    "status_code",
    "http_path",
    "file",
    "message",
    "time_bucket",
)

# Cross-reference pairs computed for the whole input by default. These are
# the combinations that most often answer "what happened, and from where?".
# Pairs whose fields are absent from the input produce no report.
DEFAULT_CROSSTAB_PAIRS: tuple[tuple[str, str], ...] = (
    ("ip", "level"),
    ("ip", "status_code"),
    ("username", "level"),
    ("host", "level"),
    ("source", "level"),
    ("http_method", "status_code"),
    ("process", "level"),
)

_MONTHS = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}

# Timestamp shapes are matched with precompiled patterns and the datetime is
# built directly. This runs once per record (twice before the bucket was
# shared with the statistics pass), and datetime.strptime re-parses the
# format string on every call, which made it the hottest function in the
# whole analysis.
_ISO_TIMESTAMP = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})")
_DATE_ONLY_TIMESTAMP = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")
_APACHE_ACCESS_TIMESTAMP = re.compile(
    r"^(\d{2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})"
)
_APACHE_ERROR_TIMESTAMP = re.compile(
    r"^[A-Za-z]{3} ([A-Za-z]{3}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) (\d{4})"
)

# Sentinel so callers can pass a bucket they already computed (including
# None for "unparseable") without triggering a second parse.
UNSET = object()


def _build_datetime(
    year: str, month: int | str, day: str, hour: str, minute: str, second: str
) -> datetime | None:
    try:
        return datetime(
            int(year), int(month), int(day), int(hour), int(minute), int(second)
        )
    except (TypeError, ValueError):
        return None


def parse_timestamp(timestamp: str | None) -> datetime | None:
    """Parse a supported log timestamp into a naive datetime.

    Returns ``None`` when the shape is not understood. Timestamps without a
    timezone keep their logged wall-clock value; no conversion is applied.
    """
    if not timestamp:
        return None
    candidate = timestamp.strip()
    if not candidate:
        return None

    if match := _ISO_TIMESTAMP.match(candidate):
        return _build_datetime(*match.groups())
    if match := _DATE_ONLY_TIMESTAMP.match(candidate):
        return _build_datetime(match.group(1), match.group(2), match.group(3), "0", "0", "0")
    if match := _APACHE_ACCESS_TIMESTAMP.match(candidate):
        month = _MONTHS.get(match.group(2).lower())
        if month is not None:
            return _build_datetime(
                match.group(3), month, match.group(1),
                match.group(4), match.group(5), match.group(6),
            )
        return None
    if match := _APACHE_ERROR_TIMESTAMP.match(candidate):
        month = _MONTHS.get(match.group(1).lower())
        if month is not None:
            return _build_datetime(
                match.group(6), month, match.group(2),
                match.group(3), match.group(4), match.group(5),
            )
    return None


def time_bucket(timestamp: str | None) -> str | None:
    """Return the ``YYYY-MM-DD HH:00`` hour bucket for a log timestamp.

    Returns ``None`` when the timestamp is missing or its shape is not
    understood, so callers can distinguish "unparseable" from "absent"
    instead of silently bucketing everything into one bucket. Timestamps
    without a timezone are bucketed by their logged wall-clock value; the
    value is not converted between timezones.
    """
    parsed = parse_timestamp(timestamp)
    if parsed is None:
        return None
    return parsed.strftime("%Y-%m-%d %H:00")


def event_fields(entry: LogEntry, bucket: object = UNSET) -> dict[str, str]:
    """Flatten an entry into the field map that statistics observe.

    Only present, non-empty values are returned, so a missing field is
    distinguishable from an empty one. ``timestamp`` is exposed as the
    derived ``time_bucket`` field because raw timestamps are near-unique
    and would make a useless top-N report.

    Pass ``bucket`` to reuse a bucket the caller already computed; the
    default re-derives it from the entry's timestamp.
    """
    values: dict[str, str] = {}
    for name in (
        "source",
        "level",
        "ip",
        "host",
        "process",
        "username",
        "http_method",
        "http_path",
        "message",
        "file",
    ):
        raw = getattr(entry, name, None)
        if raw is None:
            continue
        text = str(raw).strip()
        if text:
            values[name] = text
    if entry.status_code is not None:
        values["status_code"] = str(entry.status_code)
    resolved = time_bucket(entry.timestamp) if bucket is UNSET else bucket
    if resolved:
        values["time_bucket"] = str(resolved)
    for key, raw in (entry.extra or {}).items():
        if raw is None:
            continue
        text = str(raw).strip()
        if text:
            values[f"extra.{key}"] = text
    return values


def field_label(name: str) -> str:
    """Human label for a field id, including format-specific extra fields."""
    if name in FIELD_LABELS:
        return FIELD_LABELS[name]
    if name.startswith("extra."):
        raw = name[len("extra."):]
        return f"{raw.replace('_', ' ').capitalize()} (log-specific)"
    return name.replace("_", " ").capitalize()


@dataclass
class FieldValues:
    """Bounded value counter for one field."""

    name: str
    present: int = 0
    missing: int = 0
    counts: Counter[str] = field(default_factory=Counter)
    distinct_capped: bool = False
    untracked_events: int = 0
    max_distinct: int = MAX_TRACKED_DISTINCT

    def add(self, value: str) -> None:
        self.present += 1
        if value in self.counts:
            self.counts[value] += 1
        elif len(self.counts) < self.max_distinct:
            self.counts[value] = 1
        else:
            # The distinct-value cap is reached. The event is still counted
            # as present; only its value is no longer tracked.
            self.distinct_capped = True
            self.untracked_events += 1

    @property
    def distinct(self) -> int:
        return len(self.counts)

    def top(self, limit: int) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), MAX_TOP_N))
        rows = []
        for value, count in self.counts.most_common(limit):
            rows.append(
                {
                    "value": value,
                    "count": count,
                    "percent": round(count / self.present * 100, 2) if self.present else 0.0,
                }
            )
        return rows

    def to_dict(self, top_n: int = DEFAULT_TOP_N) -> dict[str, Any]:
        rows = self.top(top_n)
        shown = sum(row["count"] for row in rows)
        return {
            "field": self.name,
            "label": field_label(self.name),
            "present": self.present,
            "missing": self.missing,
            "distinct": self.distinct,
            "distinct_is_minimum": self.distinct_capped,
            "untracked_events": self.untracked_events,
            "top": rows,
            # Counts of values beyond the displayed top-N plus any value the
            # distinct cap prevented us from tracking. Keeps totals exact.
            "other_count": self.present - shown,
            "coverage_percent": round(shown / self.present * 100, 2) if self.present else 0.0,
        }


class FieldStatistics:
    """Accumulates bounded value statistics for many fields at once."""

    def __init__(
        self,
        max_distinct: int = MAX_TRACKED_DISTINCT,
        observed_events: int = 0,
    ) -> None:
        self.max_distinct = max_distinct
        self.observed_events = observed_events
        self._fields: dict[str, FieldValues] = {}

    def observe(self, fields: Mapping[str, str]) -> None:
        self.observed_events += 1
        seen = set(fields)
        for name, counter in self._fields.items():
            if name not in seen:
                counter.missing += 1
        for name, value in fields.items():
            counter = self._fields.get(name)
            if counter is None:
                counter = FieldValues(name=name, max_distinct=self.max_distinct)
                # Fields discovered mid-stream start with the events already
                # observed counted as missing, so present + missing stays
                # equal to the number of observed events for every field.
                counter.missing = self.observed_events - 1
                self._fields[name] = counter
            counter.add(value)

    def ordered_fields(self) -> list[str]:
        def sort_key(name: str) -> tuple[int, int, str]:
            if name in PREFERRED_FIELD_ORDER:
                return (0, PREFERRED_FIELD_ORDER.index(name), name)
            if name.startswith("extra."):
                return (1, 0, name)
            return (2, 0, name)

        return sorted(self._fields, key=sort_key)

    def to_dict(self, top_n: int = DEFAULT_TOP_N) -> dict[str, Any]:
        reports = [
            self._fields[name].to_dict(top_n) for name in self.ordered_fields()
        ]
        return {
            "observed_events": self.observed_events,
            "top_n": max(1, min(int(top_n), MAX_TOP_N)),
            "field_count": len(reports),
            "max_tracked_distinct": self.max_distinct,
            "fields": reports,
            "any_truncated": any(
                report["distinct_is_minimum"] or report["untracked_events"]
                for report in reports
            ),
        }


class Crosstab:
    """Bounded cross-reference (two-field) matrix with exact totals."""

    def __init__(
        self,
        row_field: str,
        col_field: str,
        max_rows: int = MAX_CROSSTAB_ROWS,
        max_cols: int = MAX_CROSSTAB_COLS,
    ) -> None:
        if row_field == col_field:
            raise ValueError("A cross-reference needs two different fields.")
        self.row_field = row_field
        self.col_field = col_field
        self.max_rows = max_rows
        self.max_cols = max_cols
        self.cells: Counter[tuple[str, str]] = Counter()
        self.row_order: list[str] = []
        self.col_order: list[str] = []
        self.row_totals: Counter[str] = Counter()
        self.col_totals: Counter[str] = Counter()
        self.grand_total = 0
        self.skipped_missing = 0
        self.rows_truncated = False
        self.cols_truncated = False

    def _row_key(self, value: str) -> str:
        if value in self.row_order:
            return value
        if len(self.row_order) < self.max_rows:
            self.row_order.append(value)
            return value
        self.rows_truncated = True
        if OTHER_LABEL not in self.row_order:
            self.row_order.append(OTHER_LABEL)
        return OTHER_LABEL

    def _col_key(self, value: str) -> str:
        if value in self.col_order:
            return value
        if len(self.col_order) < self.max_cols:
            self.col_order.append(value)
            return value
        self.cols_truncated = True
        if OTHER_LABEL not in self.col_order:
            self.col_order.append(OTHER_LABEL)
        return OTHER_LABEL

    def observe(self, fields: Mapping[str, str]) -> None:
        row_value = fields.get(self.row_field)
        col_value = fields.get(self.col_field)
        if not row_value or not col_value:
            self.skipped_missing += 1
            return
        row_key = self._row_key(row_value)
        col_key = self._col_key(col_value)
        self.cells[(row_key, col_key)] += 1
        self.row_totals[row_key] += 1
        self.col_totals[col_key] += 1
        self.grand_total += 1

    def to_dict(self) -> dict[str, Any]:
        rows = sorted(self.row_order, key=lambda key: (-self.row_totals[key], key))
        cols = sorted(self.col_order, key=lambda key: (-self.col_totals[key], key))
        grid = []
        for row_key in rows:
            cells = [self.cells.get((row_key, col_key), 0) for col_key in cols]
            total = self.row_totals[row_key]
            grid.append(
                {
                    "value": row_key,
                    "cells": cells,
                    "total": total,
                    "percent": round(total / self.grand_total * 100, 2)
                    if self.grand_total
                    else 0.0,
                }
            )
        return {
            "row_field": self.row_field,
            "col_field": self.col_field,
            "row_label": field_label(self.row_field),
            "col_label": field_label(self.col_field),
            "cols": cols,
            "col_totals": [self.col_totals[col_key] for col_key in cols],
            "rows": grid,
            "grand_total": self.grand_total,
            "skipped_missing": self.skipped_missing,
            "rows_truncated": self.rows_truncated,
            "cols_truncated": self.cols_truncated,
        }

    @property
    def has_data(self) -> bool:
        return self.grand_total > 0


class StatisticsEngine:
    """Feed normalized events in; get field reports and crosstabs out."""

    def __init__(
        self,
        crosstab_pairs: Iterable[tuple[str, str]] = DEFAULT_CROSSTAB_PAIRS,
        max_distinct: int = MAX_TRACKED_DISTINCT,
        max_crosstab_rows: int = MAX_CROSSTAB_ROWS,
        max_crosstab_cols: int = MAX_CROSSTAB_COLS,
    ) -> None:
        self.fields = FieldStatistics(max_distinct=max_distinct)
        seen: set[tuple[str, str]] = set()
        self._crosstabs: list[Crosstab] = []
        for row_field, col_field in crosstab_pairs:
            if row_field == col_field:
                continue
            key = (row_field, col_field)
            if key in seen:
                continue
            seen.add(key)
            self._crosstabs.append(
                Crosstab(
                    row_field,
                    col_field,
                    max_rows=max_crosstab_rows,
                    max_cols=max_crosstab_cols,
                )
            )

    def observe(self, entry: LogEntry, bucket: object = UNSET) -> None:
        fields = event_fields(entry, bucket)
        self.fields.observe(fields)
        for crosstab in self._crosstabs:
            crosstab.observe(fields)

    def to_dict(self, top_n: int = DEFAULT_TOP_N) -> dict[str, Any]:
        crosstabs = [
            crosstab.to_dict() for crosstab in self._crosstabs if crosstab.has_data
        ]
        return {
            "fields": self.fields.to_dict(top_n),
            "crosstabs": crosstabs,
            "crosstab_pairs_evaluated": len(self._crosstabs),
            "crosstab_pair_count": len(crosstabs),
        }
