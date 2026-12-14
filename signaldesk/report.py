"""Assemble a standalone report without making any network requests."""

import json
from pathlib import Path

ASSETS = Path(__file__).parent


def render_html(report: dict) -> str:
    """Keep all log content inside a non-executable JSON script element."""
    template = (ASSETS / "template.html").read_text(encoding="utf-8")
    styles = (ASSETS / "style.css").read_text(encoding="utf-8")
    script = (ASSETS / "app.js").read_text(encoding="utf-8")
    if "monitor" in report:
        script += "\n" + (ASSETS / "monitor.js").read_text(encoding="utf-8")
    payload = json.dumps(report, separators=(",", ":")).replace("<", r"\u003c")
    return (template.replace("/* STYLE */", styles)
            .replace("/* APP */", script)
            .replace("<!-- DATA -->", payload))
