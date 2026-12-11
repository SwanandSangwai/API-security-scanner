# API Security Scanner

A self-hosted tool for testing the security of APIs you own or are authorized to test,
built around the six modules below. It imports an OpenAPI/Swagger spec, builds an
endpoint inventory, runs authentication/authorization/configuration checks against a
target base URL, classifies findings against the OWASP API Security Top 10, and
serves a dashboard with HTML/PDF reporting.

> **Authorized testing only.** Point this at APIs you own or have explicit written
> permission to test. Running the authorization and configuration modules sends real
> requests (including writes, if your spec has them) to the target.

## Modules

1. **API Discovery** — import OpenAPI/Swagger JSON, extract endpoints, methods,
   parameters, headers and declared auth schemes, and build an inventory.
2. **Authentication Testing** — missing auth, malformed/garbage tokens, expired-looking
   tokens, weak JWT validation (`alg: none`, unsigned, bad signature acceptance),
   session/cookie behavior.
3. **Authorization Testing** — BOLA (object-level), BFLA (function-level), privilege
   escalation between a low-privilege and high-privilege credential.
4. **Configuration Testing** — rate limiting, missing security headers, unexpected/
   unsafe HTTP methods, verbose error messages, CORS misconfiguration.
5. **Vulnerability Analysis** — every raw test result is normalized into a finding
   tagged with an OWASP API Top 10 (2023) category, a severity and an approximate
   CVSS 3.1 vector/score, deduplicated, and paired with remediation guidance.
6. **Reporting Dashboard** — a local web UI showing the inventory, findings by
   severity, scan/test history, and HTML/PDF report export with request/response
   evidence (secrets redacted automatically).

## Project layout

```
api-security-scanner/
  backend/
    app/
      main.py              FastAPI app & routes
      database.py           SQLite connection + schema
      openapi_parser.py      Module 1
      auth_tests.py          Module 2
      authz_tests.py         Module 3
      config_tests.py        Module 4
      vuln_analysis.py       Module 5 (OWASP mapping, CVSS, dedupe, remediation)
      report_generator.py    Module 6 (HTML/PDF rendering, redaction)
      redact.py              shared secret-redaction helper
      schemas.py             pydantic request/response models
    requirements.txt
  frontend/
    index.html, app.js, style.css    Module 6 dashboard (static, calls the API)
  samples/
    sample_openapi.json       a small spec to try the tool against
  README.md
```

## Setup

Requires Python 3.10+.

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

Then open `frontend/index.html` directly in a browser (it talks to
`http://localhost:8000` by default — change the `API_BASE` constant at the top of
`frontend/app.js` if you run the backend elsewhere).

The database is a single SQLite file created at `backend/scanner.db` on first run.

## Quick walkthrough

1. **New Scan** in the dashboard → give it a name and the target's base URL
   (e.g. `https://api.example.com`).
2. **Import Spec** → upload an OpenAPI/Swagger JSON file (try
   `samples/sample_openapi.json` first). This populates the inventory (Module 1).
3. **Authentication Testing** tab → optionally provide a valid bearer token for an
   authenticated endpoint, then run the tests. This checks what happens with no
   token, a garbage token, a tampered/expired-shaped JWT, and an `alg:none` JWT.
4. **Authorization Testing** tab → provide two credentials: a lower-privileged
   "User A" token and a higher-privileged "User B"/admin token, plus a sample
   object ID. This drives the BOLA/BFLA/privilege-escalation checks.
5. **Configuration Testing** tab → run rate-limit, header, HTTP-method, verbose
   error and CORS checks against the inventory.
6. **Findings** tab → see every finding, deduplicated, with OWASP category,
   severity, CVSS, evidence and remediation.
7. **Reports** tab → export the current state as an HTML report, or download a PDF.

## Notes & limitations

- This is a testing aid, not a guarantee of security. A clean run does not mean an
  API is safe; a flagged finding should be verified by a human before action.
- Tests that mutate data (POST/PUT/PATCH/DELETE in your spec) are only invoked
  by the Authorization module, and only against the endpoints and parameters you
  choose to test — review `backend/app/authz_tests.py` if you want to restrict this
  further (e.g. to read-only methods) before pointing it at anything you care about.
- Rate-limit testing sends a short burst of requests (configurable in the UI); keep
  the burst size reasonable for production targets.
- CVSS scores produced by Module 5 are heuristic estimates based on the test type,
  not a formal CVSS calculation — treat them as a severity ranking aid.
