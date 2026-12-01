from __future__ import annotations

from typing import TYPE_CHECKING, Any

from .analyzer import (
    analyze_lines,
    analyze_log_file,
    analyze_log_files,
    analyze_sources,
    analyze_text,
    parse_log_line,
)
from .markdown_export import render_markdown_report
from .models import AnalysisReport, LogEntry
from .stats import DEFAULT_TOP_N, FieldStatistics, StatisticsEngine, time_bucket

if TYPE_CHECKING:
    from flask import Flask

__all__ = [
    "AnalysisReport",
    "DEFAULT_TOP_N",
    "FieldStatistics",
    "LogEntry",
    "StatisticsEngine",
    "analyze_lines",
    "analyze_log_file",
    "analyze_log_files",
    "analyze_sources",
    "analyze_text",
    "create_app",
    "parse_log_line",
    "render_markdown_report",
    "run_gui",
    "time_bucket",
]

__version__ = "2.0.0"


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    from .web import create_app as create_flask_app

    return create_flask_app(test_config)


def run_gui() -> None:
    from .gui import run_gui as launch_gui

    launch_gui()
