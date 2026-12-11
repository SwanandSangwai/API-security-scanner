import json

from fastapi import FastAPI, HTTPException, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, Response

from . import database as db
from .openapi_parser import parse_spec
from .auth_tests import run_auth_tests
from .authz_tests import run_authz_tests
from .config_tests import run_config_tests
from .vuln_analysis import sort_by_severity, severity_counts
from .report_generator import render_html_report, render_pdf_report
from .schemas import ScanCreate, AuthTestRequest, AuthzTestRequest, ConfigTestRequest

app = FastAPI(title="API Security Scanner")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def _startup():
    db.init_db()


# ---------------------------------------------------------------- helpers --
def _get_scan_or_404(conn, scan_id: int) -> dict:
    row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if not row:
        raise HTTPException(404, f"Scan {scan_id} not found")
    return db.row_to_dict(row)


def _load_endpoints(conn, scan_id: int) -> list[dict]:
    rows = conn.execute("SELECT * FROM endpoints WHERE scan_id = ? ORDER BY path, method", (scan_id,)).fetchall()
    endpoints = []
    for r in rows:
        d = db.row_to_dict(r)
        endpoints.append({
            "db_id": d["id"],
            "path": d["path"],
            "method": d["method"],
            "summary": d["summary"] or "",
            "operation_id": d["operation_id"] or "",
            "tags": db.jload(d["tags"], []),
            "parameters": db.jload(d["parameters"], []),
            "request_body": db.jload(d["request_body"], None),
            "responses": db.jload(d["responses"], {}),
            "security_schemes": db.jload(d["security_schemes"], []),
            "auth_required": bool(d["auth_required"]),
        })
    return endpoints


def _save_findings(conn, findings: list[dict]) -> int:
    saved = 0
    for f in findings:
        try:
            conn.execute(
                """INSERT INTO findings
                   (scan_id, endpoint_id, module, owasp_category, title, description,
                    severity, cvss_score, cvss_vector, evidence, remediation, dedupe_hash, created_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    f["scan_id"], f.get("endpoint_id"), f["module"], f["owasp_category"],
                    f["title"], f["description"], f["severity"], f.get("cvss_score"),
                    f.get("cvss_vector"), db.jdump(f.get("evidence")), f.get("remediation"),
                    f["dedupe_hash"], db.now(),
                ),
            )
            saved += 1
        except Exception as e:
            # UNIQUE constraint on dedupe_hash -> finding already recorded from a prior run
            if "UNIQUE" not in str(e):
                raise
    return saved


def _load_findings(conn, scan_id: int) -> list[dict]:
    rows = conn.execute("SELECT * FROM findings WHERE scan_id = ?", (scan_id,)).fetchall()
    out = []
    for r in rows:
        d = db.row_to_dict(r)
        d["evidence"] = db.jload(d["evidence"], {})
        out.append(d)
    return sort_by_severity(out)


# ------------------------------------------------------------------ scans --
@app.post("/api/scans")
def create_scan(payload: ScanCreate):
    with db.db_session() as conn:
        cur = conn.execute(
            "INSERT INTO scans (name, base_url, created_at) VALUES (?, ?, ?)",
            (payload.name, payload.base_url.rstrip("/"), db.now()),
        )
        return {"id": cur.lastrowid, "name": payload.name, "base_url": payload.base_url}


@app.get("/api/scans")
def list_scans():
    with db.db_session() as conn:
        rows = conn.execute("SELECT * FROM scans ORDER BY created_at DESC").fetchall()
        return [db.row_to_dict(r) for r in rows]


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: int):
    with db.db_session() as conn:
        return _get_scan_or_404(conn, scan_id)


@app.delete("/api/scans/{scan_id}")
def delete_scan(scan_id: int):
    with db.db_session() as conn:
        _get_scan_or_404(conn, scan_id)
        conn.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))
        conn.execute("DELETE FROM endpoints WHERE scan_id = ?", (scan_id,))
        conn.execute("DELETE FROM test_history WHERE scan_id = ?", (scan_id,))
        conn.execute("DELETE FROM security_schemes WHERE scan_id = ?", (scan_id,))
        conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        return {"status": "deleted"}


# --------------------------------------------------- Module 1: Discovery --
@app.post("/api/scans/{scan_id}/import-spec")
async def import_spec(scan_id: int, file: UploadFile = File(...)):
    with db.db_session() as conn:
        scan = _get_scan_or_404(conn, scan_id)
        raw = await file.read()
        try:
            spec = json.loads(raw)
        except json.JSONDecodeError as e:
            raise HTTPException(400, f"Not valid JSON: {e}")

        try:
            parsed = parse_spec(spec)
        except Exception as e:
            raise HTTPException(400, f"Could not parse OpenAPI/Swagger spec: {e}")

        conn.execute("DELETE FROM endpoints WHERE scan_id = ?", (scan_id,))
        conn.execute("DELETE FROM security_schemes WHERE scan_id = ?", (scan_id,))

        for name, s in parsed["schemes"].items():
            conn.execute(
                """INSERT INTO security_schemes (scan_id, name, type, scheme, bearer_format, in_location, details)
                   VALUES (?,?,?,?,?,?,?)""",
                (scan_id, name, s.get("type"), s.get("scheme"), s.get("bearer_format"),
                 s.get("in"), db.jdump(s.get("details"))),
            )

        for e in parsed["endpoints"]:
            conn.execute(
                """INSERT INTO endpoints
                   (scan_id, path, method, summary, operation_id, tags, parameters,
                    request_body, responses, security_schemes, auth_required)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    scan_id, e["path"], e["method"], e["summary"], e["operation_id"],
                    db.jdump(e["tags"]), db.jdump(e["parameters"]), db.jdump(e["request_body"]),
                    db.jdump(e["responses"]), db.jdump(e["security_schemes"]), int(e["auth_required"]),
                ),
            )

        conn.execute("UPDATE scans SET spec_filename = ? WHERE id = ?", (file.filename, scan_id))
        if not scan["base_url"] and parsed.get("base_url"):
            conn.execute("UPDATE scans SET base_url = ? WHERE id = ?", (parsed["base_url"], scan_id))

        return {
            "title": parsed["title"],
            "endpoint_count": len(parsed["endpoints"]),
            "security_schemes": list(parsed["schemes"].keys()),
        }


@app.get("/api/scans/{scan_id}/inventory")
def get_inventory(scan_id: int):
    with db.db_session() as conn:
        _get_scan_or_404(conn, scan_id)
        endpoints = _load_endpoints(conn, scan_id)
        schemes = conn.execute("SELECT * FROM security_schemes WHERE scan_id = ?", (scan_id,)).fetchall()
        return {
            "endpoints": endpoints,
            "security_schemes": [db.row_to_dict(r) for r in schemes],
        }


# -------------------------------------------- Module 2: Authentication --
@app.post("/api/scans/{scan_id}/test/auth")
async def test_auth(scan_id: int, payload: AuthTestRequest):
    with db.db_session() as conn:
        scan = _get_scan_or_404(conn, scan_id)
        endpoints = _load_endpoints(conn, scan_id)

    started = db.now()
    result = await run_auth_tests(
        scan_id, scan["base_url"], endpoints,
        valid_token=payload.valid_token,
        auth_header_name=payload.auth_header_name,
        auth_scheme=payload.auth_scheme,
    )

    with db.db_session() as conn:
        saved = _save_findings(conn, result["findings"])
        conn.execute(
            """INSERT INTO test_history (scan_id, module, started_at, finished_at,
               endpoints_tested, findings_created, summary) VALUES (?,?,?,?,?,?,?)""",
            (scan_id, "auth", started, db.now(), result["tested"], saved,
             f"Tested {result['tested']} auth-required endpoints, {saved} new findings."),
        )
    return {"tested": result["tested"], "new_findings": saved, "findings": result["findings"]}


# --------------------------------------------- Module 3: Authorization --
@app.post("/api/scans/{scan_id}/test/authz")
async def test_authz(scan_id: int, payload: AuthzTestRequest):
    with db.db_session() as conn:
        scan = _get_scan_or_404(conn, scan_id)
        endpoints = _load_endpoints(conn, scan_id)

    started = db.now()
    result = await run_authz_tests(
        scan_id, scan["base_url"], endpoints,
        low_token=payload.low_token,
        high_token=payload.high_token,
        object_id_low=payload.object_id_low,
        object_id_high=payload.object_id_high,
        auth_header_name=payload.auth_header_name,
        auth_scheme=payload.auth_scheme,
        allow_mutating_tests=payload.allow_mutating_tests,
    )

    with db.db_session() as conn:
        saved = _save_findings(conn, result["findings"])
        conn.execute(
            """INSERT INTO test_history (scan_id, module, started_at, finished_at,
               endpoints_tested, findings_created, summary) VALUES (?,?,?,?,?,?,?)""",
            (scan_id, "authz", started, db.now(), result["tested"], saved,
             f"Tested {result['tested']} auth-required endpoints, {saved} new findings."),
        )
    return {"tested": result["tested"], "new_findings": saved, "findings": result["findings"]}


# --------------------------------------------- Module 4: Configuration --
@app.post("/api/scans/{scan_id}/test/config")
async def test_config(scan_id: int, payload: ConfigTestRequest):
    with db.db_session() as conn:
        scan = _get_scan_or_404(conn, scan_id)
        endpoints = _load_endpoints(conn, scan_id)

    started = db.now()
    result = await run_config_tests(
        scan_id, scan["base_url"], endpoints,
        token=payload.token,
        auth_header_name=payload.auth_header_name,
        auth_scheme=payload.auth_scheme,
        rate_limit_burst=payload.rate_limit_burst,
        rate_limit_endpoints=payload.rate_limit_endpoints,
    )

    with db.db_session() as conn:
        saved = _save_findings(conn, result["findings"])
        conn.execute(
            """INSERT INTO test_history (scan_id, module, started_at, finished_at,
               endpoints_tested, findings_created, summary) VALUES (?,?,?,?,?,?,?)""",
            (scan_id, "config", started, db.now(), result["tested"], saved,
             f"Tested {result['tested']} endpoints, {saved} new findings."),
        )
    return {"tested": result["tested"], "new_findings": saved, "findings": result["findings"]}


# -------------------------------------------- Module 5 / 6: results --
@app.get("/api/scans/{scan_id}/findings")
def get_findings(scan_id: int):
    with db.db_session() as conn:
        _get_scan_or_404(conn, scan_id)
        findings = _load_findings(conn, scan_id)
        return {"findings": findings, "severity_counts": severity_counts(findings)}


@app.get("/api/scans/{scan_id}/history")
def get_history(scan_id: int):
    with db.db_session() as conn:
        _get_scan_or_404(conn, scan_id)
        rows = conn.execute(
            "SELECT * FROM test_history WHERE scan_id = ? ORDER BY started_at DESC", (scan_id,)
        ).fetchall()
        return [db.row_to_dict(r) for r in rows]


@app.get("/api/scans/{scan_id}/report.html", response_class=HTMLResponse)
def get_report_html(scan_id: int):
    with db.db_session() as conn:
        scan = _get_scan_or_404(conn, scan_id)
        endpoints = _load_endpoints(conn, scan_id)
        findings = _load_findings(conn, scan_id)
    return render_html_report(scan, endpoints, findings)


@app.get("/api/scans/{scan_id}/report.pdf")
def get_report_pdf(scan_id: int):
    with db.db_session() as conn:
        scan = _get_scan_or_404(conn, scan_id)
        endpoints = _load_endpoints(conn, scan_id)
        findings = _load_findings(conn, scan_id)
    try:
        pdf_bytes = render_pdf_report(scan, endpoints, findings)
    except RuntimeError as e:
        raise HTTPException(500, str(e))
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="scan-{scan_id}-report.pdf"'},
    )


@app.get("/api/health")
def health():
    return {"status": "ok"}
