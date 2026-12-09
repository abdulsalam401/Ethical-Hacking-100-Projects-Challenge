"""JSON and HTML investigation report writers."""

from .html import render_html_dashboard, write_html_dashboard
from .json_report import write_json_report

__all__ = ["render_html_dashboard", "write_html_dashboard", "write_json_report"]
