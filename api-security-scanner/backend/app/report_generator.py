"""Module 6 (reporting half) — renders the HTML report shown in the dashboard's
Reports tab and used for PDF export. Evidence is already redacted by the time
it reaches a finding row (see redact.py), so this module just formats it."""
import io
import json
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .vuln_analysis import sort_by_severity, severity_counts

TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"

_env = Environment(
    loader=FileSystemLoader(str(TEMPLATE_DIR)),
    autoescape=select_autoescape(["html"]),
)


def _prep_findings(findings: list[dict]) -> list[dict]:
    out = []
    for f in sort_by_severity(findings):
        f = dict(f)
        ev = f.get("evidence")
        if isinstance(ev, str):
            try:
                ev = json.loads(ev)
            except json.JSONDecodeError:
                ev = {}
        f["evidence_pretty"] = json.dumps(ev, indent=2)[:3000] if ev else ""
        out.append(f)
    return out


def render_html_report(scan: dict, endpoints: list[dict], findings: list[dict]) -> str:
    template = _env.get_template("report.html")
    return template.render(
        scan=scan,
        endpoints=endpoints,
        findings=_prep_findings(findings),
        severity_counts=severity_counts(findings),
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
    )


def render_pdf_report(scan: dict, endpoints: list[dict], findings: list[dict]) -> bytes:
    html = render_html_report(scan, endpoints, findings)
    try:
        from xhtml2pdf import pisa
    except ImportError as e:
        raise RuntimeError(
            "xhtml2pdf is not installed. Run `pip install -r requirements.txt` in backend/."
        ) from e
    buf = io.BytesIO()
    result = pisa.CreatePDF(src=html, dest=buf)
    if result.err:
        raise RuntimeError("Failed to render PDF report (xhtml2pdf reported an error).")
    return buf.getvalue()
