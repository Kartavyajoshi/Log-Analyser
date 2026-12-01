"""Reproducible streaming throughput and bounded-memory benchmark harness."""

from __future__ import annotations

import argparse
import gc
import json
import platform
import sys
import time
import tracemalloc
from typing import Any

from .analyzer import analyze_lines

_WORKLOAD_TEMPLATES = (
    '198.51.100.{ip} - alice [09/Oct/2026:10:{mm:02d}:{ss:02d} +0000] "GET /api/v1/orders?page={idx} HTTP/1.1" 200 1420',
    '203.0.113.{ip} - - [09/Oct/2026:10:{mm:02d}:{ss:02d} +0000] "GET /.env HTTP/1.1" 404 196',
    'Oct 09 10:{mm:02d}:{ss:02d} web-edge-01 sshd[4120]: Failed password for invalid user admin from 192.0.2.{ip} port 51234 ssh2',
    '{{"timestamp":"2026-10-09T10:{mm:02d}:{ss:02d}Z","level":"INFO","service":"checkout","host":"app-01","message":"processed order {idx}"}}',
    '2026-10-09T10:{mm:02d}:{ss:02d}Z WARNING worker-pool queue latency reached 310ms on shard {ip}',
)


def generate_workload(line_count: int) -> list[str]:
    """Generate a deterministic mixed-format log workload of ``line_count`` lines."""
    lines: list[str] = []
    tmpl_len = len(_WORKLOAD_TEMPLATES)
    for idx in range(line_count):
        template = _WORKLOAD_TEMPLATES[idx % tmpl_len]
        lines.append(
            template.format(
                idx=idx,
                ip=(idx % 200) + 1,
                mm=(idx // 60) % 60,
                ss=idx % 60,
            )
        )
    return lines


def run_benchmark(sizes: tuple[int, ...] = (10_000, 25_000, 50_000)) -> dict[str, Any]:
    """Run the streaming analyzer across ``sizes`` and measure throughput & peak memory.

    Wall-clock throughput is measured without ``tracemalloc`` instrumentation so
    tracer hooks do not skew records/sec; peak traced Python memory is measured
    separately under ``tracemalloc`` on the same workload.
    """
    results: list[dict[str, Any]] = []
    for count in sizes:
        lines = generate_workload(count)
        payload_bytes = sum(len(line.encode("utf-8")) + 1 for line in lines)
        gc.collect()
        started = time.perf_counter()
        report = analyze_lines(lines)
        elapsed = max(time.perf_counter() - started, 1e-6)

        gc.collect()
        tracemalloc.start()
        analyze_lines(lines)
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        results.append(
            {
                "lines": count,
                "payload_mib": round(payload_bytes / (1024 * 1024), 2),
                "elapsed_seconds": round(elapsed, 3),
                "records_per_second": int(round(count / elapsed)),
                "mib_per_second": round((payload_bytes / (1024 * 1024)) / elapsed, 2),
                "peak_traced_mib": round(peak_bytes / (1024 * 1024), 2),
                "alerts_matched": report.suspicious_event_count,
                "findings_count": len(report.findings),
            }
        )

    return {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "processor": platform.processor() or "unknown",
        "runs": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Benchmark Log Analyser streaming throughput and memory.")
    parser.add_argument(
        "--sizes",
        type=int,
        nargs="+",
        default=[10_000, 25_000, 50_000],
        help="Workload line counts to benchmark",
    )
    parser.add_argument("--json", action="store_true", help="Emit benchmark results as JSON")
    args = parser.parse_args(argv)

    data = run_benchmark(tuple(args.sizes))
    if args.json:
        print(json.dumps(data, indent=2))
        return 0

    print(f"Log Analyser Benchmark (Python {data['python']} on {data['platform']})")
    print("-" * 78)
    print(f"{'Lines':>10} | {'Payload':>9} | {'Elapsed':>8} | {'Throughput':>12} | {'Rate':>10} | {'Peak Mem':>9}")
    print("-" * 78)
    for row in data["runs"]:
        print(
            f"{row['lines']:>10,} | {row['payload_mib']:>6.2f} MiB | {row['elapsed_seconds']:>6.3f} s | "
            f"{row['records_per_second']:>9,}/s | {row['mib_per_second']:>6.2f} MiB/s | {row['peak_traced_mib']:>6.2f} MiB"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
