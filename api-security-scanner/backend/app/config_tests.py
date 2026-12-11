"""Module 4 — API Configuration Testing.

Checks that apply regardless of business logic: rate limiting, standard
security headers, exposed/unsafe HTTP methods, verbose error disclosure, and
CORS configuration.
"""
import asyncio
import re

import httpx

from .request_builder import build_url, build_header_params, build_sample_body, endpoint_key
from .vuln_analysis import build_finding

TIMEOUT = 10.0

EXPECTED_HEADERS = {
    "strict-transport-security": "Enforces HTTPS on supporting browsers.",
    "x-content-type-options": "Prevents MIME-type sniffing.",
    "content-security-policy": "Mitigates injection-based attacks.",
}
# X-Frame-Options is only meaningful for responses that could be framed; we still
# check it since many APIs serve HTML error pages.
EXPECTED_HEADERS["x-frame-options"] = "Mitigates clickjacking (or use CSP frame-ancestors)."

STACK_TRACE_PATTERNS = [
    re.compile(r"Traceback \(most recent call last\)"),
    re.compile(r"\bat [\w.$]+\([\w.]+:\d+\)"),            # Java/Node style
    re.compile(r"File \"[^\"]+\", line \d+, in"),           # Python
    re.compile(r"System\.\w+Exception"),                     # .NET
    re.compile(r"org\.springframework"),
    re.compile(r"django\.(db|core)"),
    re.compile(r"PDOException|SQLSTATE\[", re.IGNORECASE),
    re.compile(r"<b>Warning</b>:.*on line", re.IGNORECASE),  # PHP
    re.compile(r"NullPointerException"),
]

SUSPICIOUS_ORIGIN = "https://attacker-controlled-test.example"


async def _send(client, method, url, headers, body):
    try:
        resp = await client.request(method, url, headers=headers, json=body if body else None)
        return resp, None
    except httpx.HTTPError as e:
        return None, str(e)


def _evidence(method, url, headers, body, resp, error):
    req = {"method": method, "url": url, "headers": headers, "body": body}
    if error:
        return {"request": req, "response": {"error": error}}
    try:
        text = resp.text[:2000]
    except Exception:
        text = ""
    return {"request": req, "response": {"status": resp.status_code, "headers": dict(resp.headers), "body": text}}


def _unique_paths(endpoints: list[dict]) -> list[dict]:
    seen = set()
    out = []
    for e in endpoints:
        if e["path"] not in seen:
            seen.add(e["path"])
            out.append(e)
    return out


async def run_config_tests(
    scan_id: int,
    base_url: str,
    endpoints: list[dict],
    token: str | None = None,
    auth_header_name: str = "Authorization",
    auth_scheme: str = "Bearer",
    rate_limit_burst: int = 15,
    rate_limit_endpoints: int = 2,
) -> dict:
    findings = []
    tested = 0
    auth_hdr = {auth_header_name: f"{auth_scheme} {token}"} if token else {}
    unique_eps = _unique_paths(endpoints)

    async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=False) as client:
        for ep in endpoints:
            tested += 1
            key = endpoint_key(ep)
            url = build_url(base_url, ep)
            headers = {**build_header_params(ep), **(auth_hdr if ep.get("auth_required") else {})}
            body = build_sample_body(ep)

            resp, err = await _send(client, ep["method"], url, headers, body)
            if resp is None:
                continue

            # --- Security headers (per endpoint) ---
            resp_headers_lower = {k.lower(): v for k, v in resp.headers.items()}
            missing = [h for h in EXPECTED_HEADERS if h not in resp_headers_lower]
            if missing:
                findings.append(build_finding(
                    scan_id, "config", "missing_security_headers", ep.get("db_id"), key,
                    title=f"{key} is missing recommended security headers",
                    description=(
                        "Missing: " + ", ".join(f"`{h}`" for h in missing) + ". " +
                        " ".join(EXPECTED_HEADERS[h] for h in missing)
                    ),
                    evidence=_evidence(ep["method"], url, headers, body, resp, err),
                ))

            # --- Verbose error messages: try to trigger one with a bad query/body ---
            bad_headers = dict(headers)
            bad_body = {"__probe__": "'" + "A" * 300 + "<script>"} if ep.get("request_body") else None
            bad_url = url + ("&" if "?" in url else "?") + "__probe__=" + "%27%22%3B%3C%3E"
            eresp, eerr = await _send(client, ep["method"], bad_url, bad_headers, bad_body)
            if eresp is not None:
                text = ""
                try:
                    text = eresp.text[:4000]
                except Exception:
                    pass
                if any(p.search(text) for p in STACK_TRACE_PATTERNS):
                    findings.append(build_finding(
                        scan_id, "config", "verbose_error", ep.get("db_id"), key,
                        title=f"{key} returns a stack trace / verbose error to the client",
                        description=(
                            f"Sending a malformed probe value triggered HTTP {eresp.status_code} "
                            "with what looks like an internal stack trace or framework debug "
                            "output in the response body."
                        ),
                        evidence=_evidence(ep["method"], bad_url, bad_headers, bad_body, eresp, eerr),
                    ))

            # --- CORS ---
            cors_headers = dict(headers)
            cors_headers["Origin"] = SUSPICIOUS_ORIGIN
            cresp, cerr = await _send(client, ep["method"], url, cors_headers, body)
            if cresp is not None:
                acao = cresp.headers.get("access-control-allow-origin", "")
                acac = cresp.headers.get("access-control-allow-credentials", "").lower() == "true"
                if acao == SUSPICIOUS_ORIGIN and acac:
                    findings.append(build_finding(
                        scan_id, "config", "cors_misconfiguration", ep.get("db_id"), key,
                        title=f"{key} reflects an arbitrary Origin with credentials allowed",
                        description=(
                            f"Sending `Origin: {SUSPICIOUS_ORIGIN}` (an arbitrary, untrusted "
                            "origin) caused the server to reflect it back in "
                            "`Access-Control-Allow-Origin` together with "
                            "`Access-Control-Allow-Credentials: true`. This lets any website "
                            "make credentialed requests to this API on a victim's behalf."
                        ),
                        evidence=_evidence(ep["method"], url, cors_headers, body, cresp, cerr),
                    ))
                elif acao == "*" and acac:
                    findings.append(build_finding(
                        scan_id, "config", "cors_misconfiguration", ep.get("db_id"), key,
                        title=f"{key} sends a wildcard CORS origin with credentials allowed",
                        description=(
                            "`Access-Control-Allow-Origin: *` combined with "
                            "`Access-Control-Allow-Credentials: true` is invalid per the Fetch "
                            "spec and, where browsers accept it, exposes the endpoint to any origin."
                        ),
                        evidence=_evidence(ep["method"], url, cors_headers, body, cresp, cerr),
                        severity_override="Medium",
                    ))

        # --- HTTP methods: TRACE / unexpected verbs, once per unique path ---
        for ep in unique_eps:
            url = build_url(base_url, ep)
            key = endpoint_key(ep)
            tresp, terr = await _send(client, "TRACE", url, {}, None)
            if tresp is not None and tresp.status_code in range(200, 300):
                findings.append(build_finding(
                    scan_id, "config", "unsafe_http_method", ep.get("db_id"), key,
                    title=f"TRACE method is enabled on {ep['path']}",
                    description=(
                        f"An HTTP TRACE request to {ep['path']} returned "
                        f"{tresp.status_code}. TRACE can be abused for cross-site tracing "
                        "(XST) style attacks and should be disabled."
                    ),
                    evidence=_evidence("TRACE", url, {}, None, tresp, terr),
                ))

            documented_methods = {e["method"] for e in endpoints if e["path"] == ep["path"]}
            for probe_method in ["DELETE", "PUT", "PATCH"]:
                if probe_method in documented_methods:
                    continue
                presp, perr = await _send(client, probe_method, url, dict(auth_hdr), None)
                if presp is not None and presp.status_code in range(200, 300):
                    findings.append(build_finding(
                        scan_id, "config", "unsafe_http_method", ep.get("db_id"), key,
                        title=f"Undocumented method {probe_method} works on {ep['path']}",
                        description=(
                            f"{probe_method} is not declared in the spec for {ep['path']} but "
                            f"returned HTTP {presp.status_code} instead of 404/405. Verify "
                            "this is intentional and documented."
                        ),
                        evidence=_evidence(probe_method, url, dict(auth_hdr), None, presp, perr),
                    ))

        # --- Rate limiting: burst a couple of endpoints ---
        for ep in unique_eps[:rate_limit_endpoints]:
            url = build_url(base_url, ep)
            key = endpoint_key(ep)
            headers = {**build_header_params(ep), **(auth_hdr if ep.get("auth_required") else {})}
            statuses = []
            tasks = [client.request(ep["method"], url, headers=headers) for _ in range(rate_limit_burst)]
            try:
                responses = await asyncio.gather(*tasks, return_exceptions=True)
            except Exception:
                responses = []
            for r in responses:
                if isinstance(r, httpx.Response):
                    statuses.append(r.status_code)
            if statuses and 429 not in statuses:
                findings.append(build_finding(
                    scan_id, "config", "rate_limit_missing", ep.get("db_id"), key,
                    title=f"No rate limiting observed on {key}",
                    description=(
                        f"{len(statuses)} rapid requests were sent and none received HTTP 429 "
                        f"(statuses seen: {sorted(set(statuses))}). This may allow brute-force, "
                        "credential-stuffing or resource-exhaustion attacks."
                    ),
                    evidence={"burst_size": len(statuses), "statuses": statuses},
                ))

    return {"findings": findings, "tested": tested}
