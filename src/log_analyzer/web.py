from __future__ import annotations

import os
import re
import secrets
import uuid
from contextlib import ExitStack
from typing import Any, Iterable

from flask import Flask, flash, jsonify, redirect, render_template, request, url_for
from werkzeug.exceptions import RequestEntityTooLarge

from .analyzer import analyze_sources
from .forensics import HashingTextStream, integrity_record
from .format_detection import (
    MAX_DETECTION_SAMPLE_BYTES,
    confirmed_custom_pattern,
    generate_custom_regex,
    inspect_log_sample,
)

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
# 256 MiB is deliberately generous for a local tool while still failing
# with a clear message instead of exhausting memory on an accidental huge
# upload. Override with LOG_ANALYSER_MAX_UPLOAD_BYTES (0 disables the cap).
DEFAULT_MAX_UPLOAD_BYTES = 256 * 1024 * 1024

MAX_DISPLAY_NAME_LENGTH = 200

# In-memory store for completed analyses. Each entry is:
# {"report": <dict>, "filename": <str>, "filenames": <list[str]>}
_reports: dict[str, dict[str, Any]] = {}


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
        _reports[report_id] = {
            "report": report.to_dict(),
            "filename": display_name,
            "filenames": [display_name],
        }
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
        uploaded_files = [
            storage
            for storage in request.files.getlist("log_file")
            if storage is not None and storage.filename
        ]
        if not uploaded_files:
            return render_index("Choose at least one log file to analyze.", 400)
        file_limit = app.config.get("MAX_UPLOAD_FILES", MAX_UPLOAD_FILES)
        if len(uploaded_files) > file_limit:
            return render_index(
                f"Analyze at most {file_limit} files at a time. "
                f"{len(uploaded_files)} were submitted.",
                400,
            )

        selected_format = request.form.get("log_format", "auto")
        if selected_format not in {"auto", "custom", "generic", *FORMAT_HINTS}:
            return render_index("Choose one of the listed log format options.", 400)
        source_hint = selected_format if selected_format in FORMAT_HINTS else None
        custom_regex = None
        custom_sample = None
        if selected_format == "custom":
            custom_pattern = request.form.get("custom_pattern", "")
            custom_sample = request.form.get("custom_sample", "")
            try:
                custom_regex = confirmed_custom_pattern(custom_pattern, custom_sample)
            except (re.error, ValueError) as exc:
                return render_index(
                    f"Could not confirm the generated custom parser: {exc}",
                    400,
                )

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
        _reports[report_id] = {
            "report": report.to_dict(),
            "filename": display_names[0],
            "filenames": display_names,
        }
        if request.form.get("redirect") == "true":
            return redirect(url_for("report_overview", report_id=report_id))

        return render_template(
            "report.html",
            report=report.to_dict(),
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
    create_app().run(host="127.0.0.1", port=port, debug=False)


if __name__ == "__main__":
    main()
