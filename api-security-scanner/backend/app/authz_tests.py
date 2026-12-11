"""Module 3 — Authorization Testing.

Needs two credentials to be meaningful: a lower-privileged "User A" token and,
optionally, a sample object ID each credential owns, plus a higher-privileged
or admin token for function-level checks. Without those this module still
runs the heuristic checks (mass assignment, destructive-method exposure) that
only need one credential.
"""
import re

import httpx

from .request_builder import build_url, build_header_params, build_sample_body, endpoint_key
from .vuln_analysis import build_finding

TIMEOUT = 10.0
ACCEPTED_STATUS = range(200, 300)
ID_PARAM_RE = re.compile(r"(^id$|_id$|Id$|ID$)")
PRIVILEGED_KEYWORDS = ("admin", "internal", "manage", "settings", "config", "role", "permission")
MASS_ASSIGN_FIELDS = {"role": "admin", "isAdmin": True, "is_admin": True, "admin": True, "permissions": ["*"]}
DESTRUCTIVE_METHODS = {"DELETE", "PUT", "PATCH"}


def _auth_header(token: str, header_name: str, scheme: str) -> dict:
    if not token:
        return {}
    return {header_name: f"{scheme} {token}" if scheme else token}


def _id_param_name(endpoint: dict) -> str | None:
    for p in endpoint.get("parameters", []):
        if p["in"] == "path" and ID_PARAM_RE.search(p["name"]):
            return p["name"]
    return None


def _is_privileged(endpoint: dict) -> bool:
    haystack = " ".join([
        endpoint.get("path", ""), endpoint.get("summary", ""),
        " ".join(endpoint.get("tags", [])), endpoint.get("operation_id", ""),
    ]).lower()
    return any(k in haystack for k in PRIVILEGED_KEYWORDS)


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


def _looks_like_data(resp) -> bool:
    try:
        return len(resp.content or b"") > 2
    except Exception:
        return False


async def run_authz_tests(
    scan_id: int,
    base_url: str,
    endpoints: list[dict],
    low_token: str | None = None,
    high_token: str | None = None,
    object_id_low: str | None = None,
    object_id_high: str | None = None,
    auth_header_name: str = "Authorization",
    auth_scheme: str = "Bearer",
    allow_mutating_tests: bool = False,
) -> dict:
    findings = []
    tested = 0
    target_endpoints = [e for e in endpoints if e.get("auth_required")]

    async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=False) as client:
        for ep in target_endpoints:
            method = ep["method"]
            key = endpoint_key(ep)
            id_param = _id_param_name(ep)
            tested += 1

            if method != "GET" and not allow_mutating_tests and method in DESTRUCTIVE_METHODS:
                mutate_allowed = False
            else:
                mutate_allowed = True

            # --- BOLA: fetch another identity's object with my (low-priv) token ---
            if low_token and id_param and object_id_high and (method == "GET" or mutate_allowed):
                url = build_url(base_url, ep, path_overrides={id_param: object_id_high})
                headers = {**build_header_params(ep), **_auth_header(low_token, auth_header_name, auth_scheme)}
                body = build_sample_body(ep)
                resp, err = await _send(client, method, url, headers, body)
                if resp is not None and resp.status_code in ACCEPTED_STATUS and _looks_like_data(resp):
                    findings.append(build_finding(
                        scan_id, "authz", "bola", ep.get("db_id"), key,
                        title=f"{key} allows access to another user's object (BOLA)",
                        description=(
                            f"Using User A's credential to request object id '{object_id_high}' "
                            f"(not User A's own object) returned HTTP {resp.status_code} with a "
                            "non-empty body, instead of 403/404. This indicates the endpoint does "
                            "not verify the caller owns the requested object."
                        ),
                        evidence=_evidence(method, url, headers, body, resp, err),
                    ))

            # --- BFLA: low-priv token calling an endpoint that looks admin/privileged ---
            if low_token and _is_privileged(ep) and mutate_allowed:
                url = build_url(base_url, ep, path_overrides={id_param: object_id_low} if id_param else None)
                headers = {**build_header_params(ep), **_auth_header(low_token, auth_header_name, auth_scheme)}
                body = build_sample_body(ep)
                resp, err = await _send(client, method, url, headers, body)
                if resp is not None and resp.status_code in ACCEPTED_STATUS:
                    findings.append(build_finding(
                        scan_id, "authz", "bfla", ep.get("db_id"), key,
                        title=f"{key} is reachable with a non-privileged credential (BFLA)",
                        description=(
                            f"This endpoint's path/summary suggests it is a privileged/admin "
                            f"function, but a low-privilege credential received HTTP "
                            f"{resp.status_code} instead of 403. Verify role-based access "
                            "control is enforced for this function."
                        ),
                        evidence=_evidence(method, url, headers, body, resp, err),
                    ))

            # --- Privilege escalation: destructive method reachable with low-priv token ---
            if low_token and method in DESTRUCTIVE_METHODS and allow_mutating_tests:
                url = build_url(base_url, ep, path_overrides={id_param: object_id_low} if id_param else None)
                headers = {**build_header_params(ep), **_auth_header(low_token, auth_header_name, auth_scheme)}
                body = build_sample_body(ep)
                resp, err = await _send(client, method, url, headers, body)
                if resp is not None and resp.status_code in ACCEPTED_STATUS:
                    findings.append(build_finding(
                        scan_id, "authz", "privilege_escalation", ep.get("db_id"), key,
                        title=f"{key} allows a destructive action with a low-privilege credential",
                        description=(
                            f"A {method} request (a state-changing/destructive operation) with "
                            f"the low-privilege credential returned HTTP {resp.status_code}. "
                            "Confirm this credential's role is actually meant to be able to "
                            "perform this action."
                        ),
                        evidence=_evidence(method, url, headers, body, resp, err),
                    ))

            # --- Mass assignment: inject privileged fields into a write body ---
            if ep.get("request_body") and method in {"POST", "PUT", "PATCH"} and (low_token or high_token) and allow_mutating_tests:
                token = low_token or high_token
                base_body = build_sample_body(ep) or {}
                if isinstance(base_body, dict):
                    injected_body = {**base_body, **MASS_ASSIGN_FIELDS}
                    url = build_url(base_url, ep, path_overrides={id_param: object_id_low} if id_param else None)
                    headers = {**build_header_params(ep), **_auth_header(token, auth_header_name, auth_scheme)}
                    resp, err = await _send(client, method, url, headers, injected_body)
                    if resp is not None and resp.status_code in ACCEPTED_STATUS:
                        reflected = _reflected_privileged_fields(resp)
                        if reflected:
                            findings.append(build_finding(
                                scan_id, "authz", "mass_assignment", ep.get("db_id"), key,
                                title=f"{key} may be vulnerable to mass assignment",
                                description=(
                                    "Sending extra, privileged-looking fields "
                                    f"({', '.join(reflected)}) alongside the expected body fields "
                                    "resulted in them being accepted and reflected back in the "
                                    f"response (HTTP {resp.status_code}). Confirm these fields "
                                    "are not actually being persisted/applied server-side."
                                ),
                                evidence=_evidence(method, url, headers, injected_body, resp, err),
                            ))

    return {"findings": findings, "tested": tested}


def _reflected_privileged_fields(resp) -> list[str]:
    try:
        data = resp.json()
    except Exception:
        return []
    if not isinstance(data, dict):
        return []
    found = []
    for field, injected_value in MASS_ASSIGN_FIELDS.items():
        if field in data and data[field] == injected_value:
            found.append(field)
    return found
