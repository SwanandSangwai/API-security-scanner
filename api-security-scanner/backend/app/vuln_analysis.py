"""Module 5 — Vulnerability Analysis.

Every test in Modules 2-4 reports a raw result through `build_finding()`, which:
  - tags it with an OWASP API Security Top 10 (2023) category,
  - assigns a severity and a heuristic CVSS 3.1 score/vector,
  - computes a dedupe hash so repeat runs don't create duplicate rows,
  - attaches a remediation recommendation.
"""
import hashlib

from .redact import redact_evidence

OWASP_API_TOP_10 = {
    "API1:2023": "Broken Object Level Authorization",
    "API2:2023": "Broken Authentication",
    "API3:2023": "Broken Object Property Level Authorization",
    "API4:2023": "Unrestricted Resource Consumption",
    "API5:2023": "Broken Function Level Authorization",
    "API6:2023": "Unrestricted Access to Sensitive Business Flows",
    "API7:2023": "Server Side Request Forgery",
    "API8:2023": "Security Misconfiguration",
    "API9:2023": "Improper Inventory Management",
    "API10:2023": "Unsafe Consumption of APIs",
}

SEVERITY_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}

# test_type -> (owasp_category, default_severity, cvss_score, cvss_vector, remediation)
TEST_TYPE_CATALOG = {
    # --- Module 2: Authentication ---
    "auth_missing_accepted": (
        "API2:2023", "Critical", 9.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "Require and validate authentication on every endpoint that is not explicitly "
        "public. Reject requests with no credential with 401 before any business logic runs.",
    ),
    "auth_malformed_accepted": (
        "API2:2023", "High", 8.2, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "Validate token structure and signature strictly; reject anything that does not "
        "parse as a well-formed, signed credential from your issuer.",
    ),
    "auth_expired_accepted": (
        "API2:2023", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "Enforce token expiry (`exp`) server-side on every request and reject expired "
        "tokens even if they are otherwise well-formed and signed.",
    ),
    "auth_alg_none_accepted": (
        "API2:2023", "Critical", 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "Explicitly allow-list accepted JWT signing algorithms server-side and reject "
        "`alg: none` and any algorithm not on that list, rather than trusting the token header.",
    ),
    "auth_weak_signature_accepted": (
        "API2:2023", "Critical", 9.4, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "Verify JWT signatures against the correct key/secret for the declared algorithm "
        "and reject tokens with a tampered or unverifiable signature.",
    ),
    "auth_inconsistent_response": (
        "API2:2023", "Low", 5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "Return a uniform 401 response (status, body and timing) for every authentication "
        "failure mode so clients can't fingerprint why a credential was rejected.",
    ),
    # --- Module 3: Authorization ---
    "bola": (
        "API1:2023", "Critical", 8.1, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        "Enforce an object-level ownership/authorization check on every request that "
        "accepts an object identifier, performed server-side against the authenticated "
        "subject, not derived from client-supplied data.",
    ),
    "bfla": (
        "API5:2023", "Critical", 8.4, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        "Enforce function/role-based authorization checks on every state-changing or "
        "administrative endpoint, independent of object-level checks.",
    ),
    "privilege_escalation": (
        "API5:2023", "Critical", 9.0, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N",
        "Re-validate the caller's role/claims on the server for every privileged action; "
        "never trust a role or permission field supplied in the request body or a client-held token claim without server-side verification.",
    ),
    "mass_assignment": (
        "API3:2023", "High", 7.7, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
        "Use an explicit allow-list of writable fields per endpoint instead of binding "
        "the full request body to an internal model, so clients cannot set properties "
        "like `role`, `isAdmin` or `price` that weren't intended to be user-settable.",
    ),
    # --- Module 4: Configuration ---
    "rate_limit_missing": (
        "API4:2023", "Medium", 5.9, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        "Apply per-credential and per-IP rate limiting at the gateway or application "
        "layer, with a 429 response and `Retry-After` header once the limit is hit.",
    ),
    "missing_security_headers": (
        "API8:2023", "Low", 4.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "Set standard security headers (Strict-Transport-Security, X-Content-Type-Options, "
        "Content-Security-Policy, X-Frame-Options/`frame-ancestors`, Cache-Control for "
        "sensitive responses) at the gateway or application middleware level.",
    ),
    "unsafe_http_method": (
        "API8:2023", "Medium", 5.4, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "Disable HTTP methods that are not explicitly required for an endpoint (e.g. "
        "TRACE, and any method absent from the OpenAPI spec) at the web server or "
        "framework routing layer.",
    ),
    "verbose_error": (
        "API8:2023", "Medium", 5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "Return generic error messages to clients and log stack traces, file paths and "
        "internal identifiers server-side only; disable framework debug/stack-trace "
        "pages in any non-development environment.",
    ),
    "cors_misconfiguration": (
        "API8:2023", "High", 6.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
        "Avoid reflecting `Access-Control-Allow-Origin: *` (or an arbitrary reflected "
        "origin) together with `Access-Control-Allow-Credentials: true`; restrict CORS "
        "to an explicit allow-list of trusted origins.",
    ),
    "undocumented_endpoint": (
        "API9:2023", "Low", 4.0, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "Keep the OpenAPI specification in sync with deployed routes, and remove or "
        "formally deprecate endpoints that are no longer part of the documented surface.",
    ),
}


def dedupe_hash(scan_id: int, endpoint_key: str, test_type: str) -> str:
    raw = f"{scan_id}|{endpoint_key}|{test_type}"
    return hashlib.sha256(raw.encode()).hexdigest()


def build_finding(
    scan_id: int,
    module: str,
    test_type: str,
    endpoint_id: int | None,
    endpoint_key: str,
    title: str,
    description: str,
    evidence: dict | None = None,
    severity_override: str | None = None,
) -> dict:
    category, default_sev, cvss_score, cvss_vector, remediation = TEST_TYPE_CATALOG.get(
        test_type,
        ("API8:2023", "Info", 0.0, "", "Review this finding manually."),
    )
    severity = severity_override or default_sev
    return {
        "scan_id": scan_id,
        "endpoint_id": endpoint_id,
        "module": module,
        "owasp_category": f"{category} - {OWASP_API_TOP_10[category]}",
        "title": title,
        "description": description,
        "severity": severity,
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vector,
        "evidence": redact_evidence(evidence or {}),
        "remediation": remediation,
        "dedupe_hash": dedupe_hash(scan_id, endpoint_key, test_type),
    }


def sort_by_severity(findings: list[dict]) -> list[dict]:
    return sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.get("severity", "Info"), 0), reverse=True)


def severity_counts(findings: list[dict]) -> dict:
    counts = {k: 0 for k in SEVERITY_ORDER}
    for f in findings:
        sev = f.get("severity", "Info")
        counts[sev] = counts.get(sev, 0) + 1
    return counts
