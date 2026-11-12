from __future__ import annotations

import ipaddress
import re
from collections import Counter

MAX_DETECTION_SAMPLE_BYTES = 256 * 1024
MAX_CUSTOM_SAMPLE_LENGTH = 2_000
MAX_FORMAT_SAMPLE_LINES = 12

_TOKEN_PATTERN = re.compile(r'\[[^\]]*\]|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|\S+')
_LEVELS = {
    "ALERT", "CRITICAL", "CRIT", "DEBUG", "EMERG", "ERROR", "ERR",
    "FATAL", "INFO", "NOTICE", "SEVERE", "TRACE", "WARN", "WARNING",
}
_HTTP_METHODS = {
    "CONNECT", "DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT", "TRACE",
}
_KEY_FIELDS = {
    "timestamp": "timestamp",
    "time": "timestamp",
    "datetime": "timestamp",
    "host": "host",
    "hostname": "host",
    "process": "process",
    "proc": "process",
    "user": "username",
    "username": "username",
    "ip": "ip",
    "client_ip": "ip",
    "status": "status_code",
    "status_code": "status_code",
    "method": "http_method",
    "path": "http_path",
}


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[],'\""))
    except ValueError:
        return False
    return True


def _field_for_token(value: str) -> str | None:
    unwrapped = value.strip("[],'\"")
    key_value = re.match(r"([A-Za-z_][A-Za-z0-9_-]*)=(.*)", unwrapped)
    if key_value:
        return _KEY_FIELDS.get(key_value.group(1).lower())
    if _is_ip(value):
        return "ip"
    if unwrapped.upper() in _LEVELS:
        return "level"
    if unwrapped.upper() in _HTTP_METHODS:
        return "http_method"
    if unwrapped.isdigit() and len(unwrapped) == 3 and 100 <= int(unwrapped) <= 599:
        return "status_code"
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?", unwrapped):
        return "timestamp"
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", unwrapped):
        return "timestamp"
    if re.fullmatch(r"\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}", unwrapped):
        return "timestamp"
    if re.fullmatch(r"\[\d{4}-\d{2}-\d{2}[^\]]*\]", value):
        return "timestamp"
    if re.fullmatch(r"[A-Za-z0-9_.-]+\[\d+\]:?", value):
        return "process"
    return None


def generate_custom_regex(sample_line: str) -> str:
    """Build a conservative, line-shaped regex with inferred named fields."""
    line = sample_line.strip()
    if not line:
        raise ValueError("Choose a non-empty sample line.")
    if len(line) > MAX_CUSTOM_SAMPLE_LENGTH:
        raise ValueError(
            f"Choose a sample line no longer than {MAX_CUSTOM_SAMPLE_LENGTH:,} characters."
        )

    delimiter = "|" if "|" in line else "\t" if "\t" in line else None
    if delimiter:
        tokens = [token.strip() for token in line.split(delimiter)]
        separator = r"\s*\|\s*" if delimiter == "|" else r"\t"
    else:
        tokens = _TOKEN_PATTERN.findall(line)
        separator = r"\s+"
    if not tokens:
        raise ValueError("The selected sample line has no recognizable fields.")

    fields: dict[int, str] = {}
    spans: dict[int, tuple[int, str]] = {}
    for index, token in enumerate(tokens):
        field = _field_for_token(token)
        if field and field not in fields.values():
            fields[index] = field
        if index == 0 and re.fullmatch(r"[A-Za-z]{3}", token) and len(tokens) >= 3:
            if (
                re.fullmatch(r"\d{1,2}", tokens[1])
                and re.fullmatch(r"\d{2}:\d{2}:\d{2}", tokens[2])
                and "timestamp" not in fields.values()
            ):
                spans[index] = (3, "timestamp")
                fields.pop(index, None)
                fields.pop(index + 1, None)
                fields.pop(index + 2, None)

    timestamp_indexes = [
        index for index, field in fields.items() if field == "timestamp"
    ]
    if timestamp_indexes:
        timestamp_index = timestamp_indexes[0]
        host_index = timestamp_index + 1
        if fields.get(host_index) == "level":
            host_index += 1
        if host_index < len(tokens) and "host" not in fields.values():
            if _field_for_token(tokens[host_index]) is None:
                fields[host_index] = "host"

    message_index: int | None = None
    for index, token in enumerate(tokens):
        if index in fields and fields[index] == "process" and token.endswith(":"):
            message_index = index + 1 if index + 1 < len(tokens) else None
            break
        if token in {":", "-"} and index > 0 and index + 1 < len(tokens):
            if fields.get(index - 1) in {"process", "level", "host"}:
                message_index = index + 1
                break

    fragments: list[str] = ["^"]
    index = 0
    used_fields: set[str] = set()
    while index < len(tokens):
        if index:
            fragments.append(separator)
        if message_index == index and "message" not in used_fields:
            fragments.append("(?P<message>.*)")
            used_fields.add("message")
            break
        span = spans.get(index)
        if span and span[1] not in used_fields:
            width, name = span
            fragments.append(
                r"(?P<timestamp>[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
            )
            used_fields.add(name)
            index += width
            continue
        field = fields.get(index)
        token = tokens[index]
        if field and field not in used_fields:
            key_match = re.match(r"([A-Za-z_][A-Za-z0-9_-]*)=", token)
            if key_match:
                process_colon = field == "process" and token.endswith(":")
                value_pattern = (
                    r"[^\s:]*" if process_colon
                    else r"[^\s]*" if token.endswith("=")
                    else r"[^\s]+"
                )
                suffix = ":" if process_colon else ""
                fragments.append(
                    re.escape(key_match.group(0))
                    + f"(?P<{field}>{value_pattern})"
                    + suffix
                )
            elif field == "timestamp" and token.startswith("["):
                fragments.append(r"(?P<timestamp>\[[^\]]+\])")
            elif field == "process" and token.endswith(":"):
                fragments.append(r"(?P<process>\S+):")
            else:
                fragments.append(f"(?P<{field}>\\S+)")
            used_fields.add(field)
        elif token.startswith('"') and token.endswith('"'):
            fragments.append(r'"(?:\\.|[^"\\])*"')
        elif token.startswith("'") and token.endswith("'"):
            fragments.append(r"'(?:\\.|[^'\\])*'")
        else:
            fragments.append(r"\S*" if not token else r"\S+")
        index += 1
    fragments.append("$")
    pattern = "".join(fragments)
    if re.fullmatch(pattern, line) is None:
        raise ValueError("The generated pattern could not match the selected sample line.")
    return pattern


def confirmed_custom_pattern(pattern: str, sample_line: str) -> re.Pattern[str]:
    expected = generate_custom_regex(sample_line)
    if pattern != expected:
        raise ValueError("The custom pattern no longer matches the selected sample. Refresh the format preview.")
    compiled = re.compile(expected)
    if compiled.fullmatch(sample_line.strip()) is None:
        raise ValueError("The generated pattern did not match its sample line.")
    return compiled


def inspect_log_sample(sample_text: str) -> dict[str, object]:
    from .analyzer import parse_log_line

    lines = sample_text.splitlines()
    sources: Counter[str] = Counter()
    generic_samples: list[dict[str, object]] = []
    parsed = 0
    generic = 0
    for line_number, line in enumerate(lines, start=1):
        entry = parse_log_line(line, line_number)
        if entry is None:
            continue
        parsed += 1
        sources[entry.source] += 1
        if not entry.parser_recognized:
            generic += 1
            if len(generic_samples) < MAX_FORMAT_SAMPLE_LINES:
                preview = line[:MAX_CUSTOM_SAMPLE_LENGTH]
                pattern = ""
                if len(line) <= MAX_CUSTOM_SAMPLE_LENGTH:
                    try:
                        pattern = generate_custom_regex(preview)
                    except ValueError:
                        pass
                generic_samples.append(
                    {
                        "line_number": line_number,
                        "text": preview,
                        "truncated": len(line) > MAX_CUSTOM_SAMPLE_LENGTH,
                        "pattern": pattern,
                    }
                )
    recognized = parsed - generic
    ratio = generic / parsed if parsed else 0
    return {
        "parsed": parsed,
        "recognized": recognized,
        "generic": generic,
        "sources": dict(sources),
        "generic_samples": generic_samples,
        "uncertain": not parsed or ratio >= 0.25,
    }
