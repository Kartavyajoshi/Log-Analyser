from __future__ import annotations

import os
import re
import secrets
import shutil
import tempfile
import threading
import time
import uuid
from contextlib import ExitStack
from typing import Any, Callable, Iterable

from flask import Flask, Response, flash, jsonify, redirect, render_template, request, url_for
from werkzeug.exceptions import RequestEntityTooLarge

from .analyzer import analyze_sources
from .forensics import HashingTextStream, integrity_record
from .format_detection import (
    MAX_DETECTION_SAMPLE_BYTES,
    confirmed_custom_pattern,
    generate_custom_regex,
    inspect_log_sample,
)
from .markdown_export import render_markdown_report

FORMAT_HINTS = {
    "android", "apache", "bgl", "hadoop", "hdfs", "healthapp", "hpc", "json",
    "linux", "mac", "openstack", "openssh", "proxifier", "spark",
    "thunderbird", "web", "windows", "zookeeper",
}

# Number of files that may be submitted in one analysis. Rotated logs are
# commonly handed over in batches; this bounds request fan-out without
# limiting how large any single file may be.
MAX_UPLOAD_FILES = 20

# Browser upload cap. Local file analysis through the CLI has no such cap.
# 1 GiB (1024 MiB) allows large rotated batches and gzip-compressed archives
# while still failing cleanly on runaway requests. Override with
# LOG_ANALYSER_MAX_UPLOAD_BYTES (0 disables the cap).
DEFAULT_MAX_UPLOAD_BYTES = 1024 * 1024 * 1024

MAX_DISPLAY_NAME_LENGTH = 200
MAX_STORED_REPORTS = 25
MAX_STORED_JOBS = 50

# In-memory store for completed analyses. Each entry is:
# {"report": <dict>, "filename": <str>, "filenames": <list[str]>}
_reports: dict[str, dict[str, Any]] = {}
_reports_lock = threading.Lock()
_jobs: dict[str, dict[str, Any]] = {}
_jobs_lock = threading.Lock()


def _store_report(
    report_id: str,
    report_dict: dict[str, Any],
    filename: str,
    filenames: list[str],
) -> None:
    """Save a completed report in the bounded in-memory workspace store."""
    with _reports_lock:
        _reports[report_id] = {
            "report": report_dict,
            "filename": filename,
            "filenames": list(filenames),
        }
        while len(_reports) > MAX_STORED_REPORTS:
            oldest = next(iter(_reports))
            del _reports[oldest]


def _update_job(target_job_id: str, **updates: Any) -> dict[str, Any] | None:
    """Thread-safely update or initialize an async parsing job record."""
    with _jobs_lock:
        if target_job_id not in _jobs:
            _jobs[target_job_id] = {"job_id": target_job_id, **updates}
            while len(_jobs) > MAX_STORED_JOBS:
                oldest = next(iter(_jobs))
                del _jobs[oldest]
        else:
            _jobs[target_job_id].update(updates)
        return dict(_jobs[target_job_id])


def _primary_source(report_dict: dict[str, Any]) -> str:
    sources = report_dict.get("sources") or {}
    if not sources:
        return "generic"
    return max(sources.items(), key=lambda pair: pair[1])[0]


def _history_items() -> list[dict[str, Any]]:
    """Return newest-first summaries of reports currently held in memory."""
    items: list[dict[str, Any]] = []
    for report_id, stored in reversed(list(_reports.items())):
        report = stored["report"]
        summary = report.get("summary", {})
        items.append(
            {
                "report_id": report_id,
                "filename": stored["filename"],
                "filenames": stored["filenames"],
                "file_count": len(stored["filenames"]),
                "primary_format": _primary_source(report),
                "risk_level": summary.get("risk_level", "LOW"),
                "total_lines": summary.get("total_lines", 0),
                "parsed_entries": summary.get("parsed_entries", 0),
                "parsed_percent": summary.get("parsed_percent", 0),
                "suspicious_events": summary.get("suspicious_events", 0),
                "findings_count": summary.get("findings", 0),
                "unique_ips": summary.get("unique_ips", 0),
                "completed_at": report.get("analysis_completed_at") or "",
            }
        )
    return items


def _compare_reports(
    left_id: str,
    left_stored: dict[str, Any],
    right_id: str,
    right_stored: dict[str, Any],
) -> dict[str, Any]:
    """Build a structured side-by-side comparison between two stored reports."""
    left_report = left_stored["report"]
    right_report = right_stored["report"]
    left_sum = left_report.get("summary", {})
    right_sum = right_report.get("summary", {})

    metrics = []
    metric_specs = [
        ("total_lines", "Lines scanned", ""),
        ("parsed_entries", "Parsed records", ""),
        ("parsed_percent", "Parser coverage", "%"),
        ("warning_error_entries", "Error / warning", ""),
        ("suspicious_events", "Alert matches", ""),
        ("findings", "Prioritized findings", ""),
        ("unique_ips", "Unique IPs", ""),
    ]
    for key, label, unit in metric_specs:
        left_val = left_sum.get(key, 0) or 0
        right_val = right_sum.get(key, 0) or 0
        delta = round(right_val - left_val, 1) if isinstance(left_val, float) or isinstance(right_val, float) else right_val - left_val
        metrics.append(
            {
                "key": key,
                "label": label,
                "unit": unit,
                "left": left_val,
                "right": right_val,
                "delta": delta,
            }
        )

    def finding_map(report_dict: dict[str, Any]) -> dict[str, dict[str, Any]]:
        mapped: dict[str, dict[str, Any]] = {}
        for item in report_dict.get("findings") or []:
            key = f"{item.get('rule_id', '')}:{item.get('ip') or ''}"
            if key not in mapped:
                mapped[key] = item
        return mapped

    left_findings = finding_map(left_report)
    right_findings = finding_map(right_report)
    only_left_keys = [k for k in left_findings if k not in right_findings]
    only_right_keys = [k for k in right_findings if k not in left_findings]
    shared_keys = [k for k in left_findings if k in right_findings]

    left_ips = set(left_report.get("unique_ips") or [])
    right_ips = set(right_report.get("unique_ips") or [])

    all_levels = sorted(
        set((left_report.get("levels") or {}).keys())
        | set((right_report.get("levels") or {}).keys())
    )
    level_rows = [
        {
            "level": level,
            "left": (left_report.get("levels") or {}).get(level, 0),
            "right": (right_report.get("levels") or {}).get(level, 0),
        }
        for level in all_levels
    ]

    return {
        "left": {
            "id": left_id,
            "filename": left_stored["filename"],
            "filenames": left_stored["filenames"],
            "risk_level": left_sum.get("risk_level", "LOW"),
            "primary_format": _primary_source(left_report),
            "completed_at": left_report.get("analysis_completed_at") or "",
        },
        "right": {
            "id": right_id,
            "filename": right_stored["filename"],
            "filenames": right_stored["filenames"],
            "risk_level": right_sum.get("risk_level", "LOW"),
            "primary_format": _primary_source(right_report),
            "completed_at": right_report.get("analysis_completed_at") or "",
        },
        "metrics": metrics,
        "findings_diff": {
            "only_left": [left_findings[k] for k in only_left_keys[:50]],
            "only_right": [right_findings[k] for k in only_right_keys[:50]],
            "shared": [
                {"left": left_findings[k], "right": right_findings[k]}
                for k in shared_keys[:50]
            ],
            "only_left_count": len(only_left_keys),
            "only_right_count": len(only_right_keys),
            "shared_count": len(shared_keys),
        },
        "ips_diff": {
            "shared": sorted(left_ips & right_ips)[:30],
            "only_left": sorted(left_ips - right_ips)[:30],
            "only_right": sorted(right_ips - left_ips)[:30],
            "shared_count": len(left_ips & right_ips),
            "only_left_count": len(left_ips - right_ips),
            "only_right_count": len(right_ips - left_ips),
        },
        "level_rows": level_rows,
    }


def max_upload_bytes() -> int | None:
    """Resolve the configured upload cap from the environment.

    ``0`` disables the cap. An unparseable value falls back to the default
    rather than silently removing the limit.
    """
    raw = os.environ.get("LOG_ANALYSER_MAX_UPLOAD_BYTES")
    if raw is None or not raw.strip():
        return DEFAULT_MAX_UPLOAD_BYTES
    try:
        value = int(raw.strip())
    except ValueError:
        return DEFAULT_MAX_UPLOAD_BYTES
    return None if value <= 0 else value


def safe_display_name(filename: str) -> str:
    """Reduce a user-supplied filename to a safe display label.

    Only the final path component is kept, control characters are dropped,
    and the result is length-capped. The value is never used to build a
    filesystem path; this exists so that displayed and exported names
    cannot carry directory syntax or terminal control characters.
    """
    name = (filename or "").replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(char for char in name if char.isprintable())
    name = name.strip()
    if not name:
        return "log file"
    return name[:MAX_DISPLAY_NAME_LENGTH]


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    app = Flask(__name__)
    app.config.from_mapping(
        SECRET_KEY=secrets.token_hex(32),
        MAX_CONTENT_LENGTH=max_upload_bytes(),
        MAX_UPLOAD_FILES=MAX_UPLOAD_FILES,
    )
    if test_config:
        app.config.update(test_config)

    @app.context_processor
    def inject_workspace_context():
        return {"history_count": len(_reports)}

    def render_index(error: str | None = None, status: int = 200):
        return (
            render_template(
                "index.html",
                error=error,
                max_upload_bytes=app.config.get("MAX_CONTENT_LENGTH"),
                max_upload_files=app.config.get("MAX_UPLOAD_FILES", MAX_UPLOAD_FILES),
            ),
            status,
        )

    def render_upload(error: str | None = None, status: int = 200):
        return (
            render_template(
                "upload.html",
                error=error,
                max_upload_bytes=app.config.get("MAX_CONTENT_LENGTH"),
                max_upload_files=app.config.get("MAX_UPLOAD_FILES", MAX_UPLOAD_FILES),
            ),
            status,
        )

    def _render_report(report_id: str, template: str, active_tab: str):
        stored = _reports.get(report_id)
        if stored is None:
            flash("That analysis has expired or does not exist. Please upload your logs again.", "error")
            return redirect(url_for("upload"))
        return render_template(
            template,
            report=stored["report"],
            filename=stored["filename"],
            filenames=stored["filenames"],
            report_id=report_id,
            active_tab=active_tab,
        )

    @app.get("/")
    def index():
        return render_index()

    @app.get("/upload")
    def upload():
        return render_upload()

    @app.get("/docs")
    def docs():
        return render_template("docs.html")

    @app.get("/sample/<sample_name>")
    def sample(sample_name: str):
        sample_map = {
            "web": ("sample_logs/web_server_access.log", "web_server_access.log"),
            "ssh": ("sample_logs/linux_auth_ssh.log", "linux_auth_ssh.log"),
            "microservice": ("sample_logs/application_microservice.json", "application_microservice.json"),
        }
        if sample_name not in sample_map:
            flash(f"Unknown sample log: {sample_name}", "error")
            return redirect(url_for("upload"))

        rel_path, display_name = sample_map[sample_name]
        candidate_paths = [
            os.path.join(os.getcwd(), rel_path),
            os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), rel_path),
        ]
        target_path = next((p for p in candidate_paths if os.path.isfile(p)), None)
        if not target_path:
            flash(f"Sample log file '{rel_path}' not found.", "error")
            return redirect(url_for("upload"))

        with open(target_path, "rb") as stream_raw:
            with HashingTextStream(stream_raw) as stream:
                def sources():
                    yield display_name, stream
                report = analyze_sources(sources())
                report.input_integrity = [
                    integrity_record(display_name, stream.digest, stream.bytes_read)
                ]

        report_id = uuid.uuid4().hex[:12]
        _store_report(report_id, report.to_dict(), display_name, [display_name])
        return redirect(url_for("report_overview", report_id=report_id))

    @app.errorhandler(RequestEntityTooLarge)
    def handle_too_large(_error: RequestEntityTooLarge):
        cap = app.config.get("MAX_CONTENT_LENGTH")
        limit = (
            f"{cap / (1024 * 1024):.0f} MiB"
            if isinstance(cap, int)
            else "the configured limit"
        )
        return render_index(
            f"That upload is larger than the {limit} web upload limit. "
            "Split the file, raise LOG_ANALYSER_MAX_UPLOAD_BYTES, or analyze the "
            "file locally with the command-line tool, which has no size cap.",
            413,
        )

    @app.post("/detect-format")
    def detect_format():
        if (
            request.content_length is None
            or request.content_length > MAX_DETECTION_SAMPLE_BYTES * 2
        ):
            return jsonify(error="The format-detection request must be at most 512 KiB."), 413
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify(error="Send a JSON sample of the selected log file."), 400
        sample_text = payload.get("sample_text")
        sample_line = payload.get("sample_line")
        if sample_line is not None:
            if not isinstance(sample_line, str):
                return jsonify(error="The selected sample line must be text."), 400
            try:
                return jsonify(pattern=generate_custom_regex(sample_line))
            except ValueError as exc:
                return jsonify(error=str(exc)), 400
        if not isinstance(sample_text, str):
            return jsonify(error="The upload sample must be text."), 400
        if len(sample_text.encode("utf-8")) > MAX_DETECTION_SAMPLE_BYTES:
            return jsonify(error="The format-detection sample is larger than 256 KiB."), 413
        return jsonify(inspect_log_sample(sample_text))

    @app.post("/analyze")
    def analyze():
        parsed, err = _validate_upload_request()
        if err is not None:
            message, status_code = err
            return render_index(message, status_code)
        uploaded_files, source_hint, custom_regex, custom_sample = parsed

        display_names = [safe_display_name(item.filename or "") for item in uploaded_files]
        integrity: list[dict[str, Any]] = []

        def sources() -> Iterable[tuple[str, Iterable[str]]]:
            # Streamed one file at a time. Each upload is wrapped so its
            # SHA-256 is computed over the exact bytes read, and the wrappers
            # close the underlying upload streams even if analysis raises
            # part-way through.
            with ExitStack() as stack:
                for name, storage in zip(display_names, uploaded_files):
                    stream = stack.enter_context(HashingTextStream(storage.stream))
                    record: dict[str, Any] = {
                        "file": name,
                        "algorithm": "sha256",
                        "digest": "",
                        "bytes": 0,
                    }
                    integrity.append(record)
                    yield name, stream
                    record["digest"] = stream.digest
                    record["bytes"] = stream.bytes_read

        report = analyze_sources(
            sources(),
            source_hint=source_hint,
            custom_pattern=custom_regex,
            custom_sample=custom_sample,
        )
        report.input_integrity = [
            integrity_record(item["file"], item["digest"], item["bytes"])
            for item in integrity
        ]

        report_id = uuid.uuid4().hex[:12]
        report_dict = report.to_dict()
        _store_report(report_id, report_dict, display_names[0], display_names)
        if request.form.get("redirect") == "true":
            return redirect(url_for("report_overview", report_id=report_id))

        return render_template(
            "report.html",
            report=report_dict,
            filename=display_names[0],
            filenames=display_names,
            report_id=report_id,
            active_tab="all",
        )

    @app.get("/report/<report_id>")
    def report_overview(report_id):
        return _render_report(report_id, "report/overview.html", "overview")

    @app.get("/report/<report_id>/charts")
    def report_charts(report_id):
        return _render_report(report_id, "report/charts.html", "charts")

    @app.get("/report/<report_id>/findings")
    def report_findings(report_id):
        return _render_report(report_id, "report/findings.html", "findings")

    @app.get("/report/<report_id>/records")
    def report_records(report_id):
        return _render_report(report_id, "report/records.html", "records")

    @app.get("/report/<report_id>/forensics")
    def report_forensics(report_id):
        return _render_report(report_id, "report/forensics.html", "forensics")

    @app.get("/report/<report_id>/full")
    def report_full(report_id):
        return _render_report(report_id, "report.html", "all")

    @app.get("/report/<report_id>/export.md")
    def report_export_markdown(report_id):
        stored = _reports.get(report_id)
        if stored is None:
            flash("That analysis has expired or does not exist. Please upload your logs again.", "error")
            return redirect(url_for("upload"))
        md_text = render_markdown_report(stored["report"], title=stored["filename"])
        base = re.sub(r"[^A-Za-z0-9._-]+", "-", stored["filename"]).strip("-.")[:60] or "log-analysis"
        return Response(
            md_text,
            mimetype="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{base}-brief.md"'},
        )

    @app.get("/history")
    def history():
        return render_template(
            "history.html",
            items=_history_items(),
            max_reports=MAX_STORED_REPORTS,
        )

    @app.post("/history/clear")
    def history_clear():
        _reports.clear()
        flash("Cleared in-memory analysis history.", "info")
        return redirect(url_for("history"))

    @app.post("/report/<report_id>/delete")
    def report_delete(report_id):
        if report_id in _reports:
            del _reports[report_id]
            flash("Removed analysis from in-memory workspace.", "info")
        return redirect(url_for("history"))

    @app.get("/compare")
    def compare():
        items = _history_items()
        left_id = request.args.get("left", "").strip()
        right_id = request.args.get("right", "").strip()
        if not left_id and not right_id and len(items) >= 2:
            left_id = items[1]["report_id"]
            right_id = items[0]["report_id"]
        comparison = None
        compare_error = None
        if left_id and right_id:
            if left_id == right_id:
                compare_error = "Select two different analyses to compare."
            elif left_id not in _reports or right_id not in _reports:
                compare_error = "One or both selected analyses are no longer in memory."
            else:
                comparison = _compare_reports(left_id, _reports[left_id], right_id, _reports[right_id])
        return render_template(
            "compare.html",
            items=items,
            left_id=left_id,
            right_id=right_id,
            comparison=comparison,
            compare_error=compare_error,
        )

    def _validate_upload_request():
        uploaded_files = [
            storage
            for storage in request.files.getlist("log_file")
            if storage is not None and storage.filename
        ]
        if not uploaded_files:
            return None, ("Choose at least one log file to analyze.", 400)
        file_limit = app.config.get("MAX_UPLOAD_FILES", MAX_UPLOAD_FILES)
        if len(uploaded_files) > file_limit:
            return None, (
                f"Analyze at most {file_limit} files at a time. "
                f"{len(uploaded_files)} were submitted.",
                400,
            )
        selected_format = request.form.get("log_format", "auto")
        if selected_format not in {"auto", "custom", "generic", *FORMAT_HINTS}:
            return None, ("Choose one of the listed log format options.", 400)
        source_hint = selected_format if selected_format in FORMAT_HINTS else None
        custom_regex = None
        custom_sample = None
        if selected_format == "custom":
            custom_pattern = request.form.get("custom_pattern", "")
            custom_sample = request.form.get("custom_sample", "")
            try:
                custom_regex = confirmed_custom_pattern(custom_pattern, custom_sample)
            except (re.error, ValueError) as exc:
                return None, (f"Could not confirm the generated custom parser: {exc}", 400)
        return (uploaded_files, source_hint, custom_regex, custom_sample), None

    @app.get("/api/health")
    def api_health():
        from . import __version__

        return jsonify(
            status="ok",
            version=__version__,
            max_upload_bytes=app.config.get("MAX_CONTENT_LENGTH"),
            max_upload_files=app.config.get("MAX_UPLOAD_FILES", MAX_UPLOAD_FILES),
            reports_in_memory=len(_reports),
        )

    @app.get("/api/reports")
    def api_reports():
        return jsonify(reports=_history_items())

    @app.get("/api/report/<report_id>")
    def api_report_detail(report_id: str):
        stored = _reports.get(report_id)
        if stored is None:
            return jsonify(error="Report not found or expired."), 404
        return jsonify(
            report_id=report_id,
            filename=stored["filename"],
            filenames=stored["filenames"],
            report=stored["report"],
        )

    @app.post("/api/analyze-async")
    def api_analyze_async():
        parsed, err = _validate_upload_request()
        if err is not None:
            message, status_code = err
            return jsonify(error=message), status_code
        uploaded_files, source_hint, custom_regex, custom_sample = parsed
        display_names = [safe_display_name(item.filename or "") for item in uploaded_files]

        staged: list[tuple[str, Any]] = []
        total_bytes = 0
        try:
            for name, storage in zip(display_names, uploaded_files):
                spool = tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024)
                shutil.copyfileobj(storage.stream, spool, length=128 * 1024)
                total_bytes += spool.tell()
                spool.seek(0)
                staged.append((name, spool))
        except Exception:
            for _, spool in staged:
                spool.close()
            raise

        job_id = uuid.uuid4().hex[:12]
        started_monotonic = time.perf_counter()
        _update_job(
            job_id,
            status="running",
            stage="Ingesting & hashing input stream",
            stage_index=1,
            lines_scanned=0,
            alerts_found=0,
            current_file=display_names[0],
            file_count=len(display_names),
            bytes_total=total_bytes,
            elapsed_seconds=0.0,
            throughput_lps=0,
            report_id=None,
            redirect_url=None,
            error=None,
        )

        def worker() -> None:
            integrity: list[dict[str, Any]] = []

            def on_progress(lines: int, alerts: int, active_file: str | None) -> None:
                elapsed = max(time.perf_counter() - started_monotonic, 0.001)
                if lines < 500:
                    stage, idx = "Normalizing records & inferring schema", 2
                elif alerts > 0:
                    stage, idx = "Evaluating detection rules & MITRE ATT&CK", 3
                else:
                    stage, idx = "Computing field statistics & forensic timelines", 3
                _update_job(
                    job_id,
                    stage=stage,
                    stage_index=idx,
                    lines_scanned=lines,
                    alerts_found=alerts,
                    current_file=active_file or display_names[0],
                    elapsed_seconds=round(elapsed, 2),
                    throughput_lps=int(lines / elapsed),
                )

            def sources() -> Iterable[tuple[str, Iterable[str]]]:
                with ExitStack() as stack:
                    for name, spool in staged:
                        stream = stack.enter_context(HashingTextStream(spool))
                        record: dict[str, Any] = {
                            "file": name,
                            "algorithm": "sha256",
                            "digest": "",
                            "bytes": 0,
                        }
                        integrity.append(record)
                        yield name, stream
                        record["digest"] = stream.digest
                        record["bytes"] = stream.bytes_read

            try:
                report = analyze_sources(
                    sources(),
                    source_hint=source_hint,
                    custom_pattern=custom_regex,
                    custom_sample=custom_sample,
                    progress_callback=on_progress,
                )
                _update_job(
                    job_id,
                    stage="Synthesizing narrative & priority triage",
                    stage_index=4,
                    lines_scanned=report.total_lines,
                    alerts_found=report.suspicious_event_count,
                )
                report.input_integrity = [
                    integrity_record(item["file"], item["digest"], item["bytes"])
                    for item in integrity
                ]
                report_id = uuid.uuid4().hex[:12]
                report_dict = report.to_dict()
                _store_report(report_id, report_dict, display_names[0], display_names)
                elapsed = max(time.perf_counter() - started_monotonic, 0.001)
                _update_job(
                    job_id,
                    status="done",
                    stage="Analysis complete",
                    stage_index=5,
                    lines_scanned=report.total_lines,
                    alerts_found=report.suspicious_event_count,
                    elapsed_seconds=round(elapsed, 2),
                    throughput_lps=int(report.total_lines / elapsed),
                    report_id=report_id,
                    redirect_url=f"/report/{report_id}",
                )
            except Exception as exc:
                _update_job(
                    job_id,
                    status="error",
                    stage="Analysis failed",
                    error=str(exc),
                )
            finally:
                for _, spool in staged:
                    try:
                        spool.close()
                    except Exception:
                        pass

        threading.Thread(target=worker, daemon=True).start()
        return jsonify(job_id=job_id, poll_url=url_for("api_job_status", job_id=job_id)), 202

    @app.get("/api/jobs/<job_id>")
    def api_job_status(job_id: str):
        with _jobs_lock:
            job = _jobs.get(job_id)
            snapshot = dict(job) if job is not None else None
        if snapshot is None:
            return jsonify(error="Analysis job not found."), 404
        return jsonify(snapshot)

    return app


def main() -> None:
    """Run the local dashboard.

    The port can be overridden with ``LOG_ANALYSER_PORT`` when the default
    is already taken. The bind address is deliberately not configurable:
    the whole privacy story is that this serves your own machine only.
    """
    raw_port = (os.environ.get("LOG_ANALYSER_PORT") or "").strip()
    try:
        port = int(raw_port) if raw_port else 5000
    except ValueError:
        port = 5000
    if not 0 < port < 65536:
        port = 5000
    create_app().run(host="127.0.0.1", port=port, debug=False, threaded=True)


if __name__ == "__main__":
    main()
