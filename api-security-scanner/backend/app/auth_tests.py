"""Module 2 — Authentication Testing.

For every endpoint the spec marks as requiring auth, sends the same request
with: no credential, a garbage credential, a tampered JWT signature, an
`alg: none` JWT, and (if the provided token is a JWT) an expired copy of it.
A 2xx/3xx response to any of these is a finding — the endpoint is not
actually enforcing what the spec claims it enforces.
"""
import base64
import json
import time

import httpx
import jwt as pyjwt

from .request_builder import build_url, build_header_params, build_sample_body, endpoint_key
from .vuln_analysis import build_finding

TIMEOUT = 10.0
ACCEPTED_STATUS = range(200, 400)


def _is_jwt(token: str) -> bool:
    return isinstance(token, str) and token.count(".") == 2 and all(
        len(seg) > 0 for seg in token.split(".")[:2]
    )


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _alg_none_token(token: str) -> str | None:
    try:
        header, payload, _sig = token.split(".")
        header_json = json.loads(base64.urlsafe_b64decode(header + "=="))
        header_json["alg"] = "none"
        new_header = _b64url_encode(json.dumps(header_json).encode())
        return f"{new_header}.{payload}."
    except Exception:
        return None


def _expired_token(token: str) -> str | None:
    try:
        payload = pyjwt.decode(token, options={"verify_signature": False})
        payload["exp"] = int(time.time()) - 3600
        header = pyjwt.get_unverified_header(token)
        # re-sign with a throwaway key; this intentionally invalidates the
        # original signature too, so a server that checks signatures will
        # reject it regardless. A server that *only* checks shape/expiry
        # claims without properly verifying the signature will accept it,
        # which is itself the vulnerability this test is looking for.
        return pyjwt.encode(payload, "throwaway-test-key", algorithm=header.get("alg") if header.get("alg", "").startswith("HS") else "HS256")
    except Exception:
        return None


def _tamper_signature(token: str) -> str | None:
    try:
        header, payload, sig = token.split(".")
        if not sig:
            return None
        tampered = sig[:-1] + ("A" if sig[-1] != "A" else "B")
        return f"{header}.{payload}.{tampered}"
    except Exception:
        return None


async def _send(client: httpx.AsyncClient, method: str, url: str, headers: dict, body):
    try:
        resp = await client.request(method, url, headers=headers, json=body if body else None)
        return resp, None
    except httpx.HTTPError as e:
        return None, str(e)


def _evidence(method, url, headers, body, resp, error):
    req = {"method": method, "url": url, "headers": headers, "body": body}
    if error:
        return {"request": req, "response": {"error": error}}
    return {
        "request": req,
        "response": {
            "status": resp.status_code,
            "headers": dict(resp.headers),
            "body": _truncate_body(resp),
        },
    }


def _truncate_body(resp) -> str:
    try:
        text = resp.text
    except Exception:
        return ""
    return text[:2000]


async def run_auth_tests(scan_id: int, base_url: str, endpoints: list[dict],
                          valid_token: str | None = None,
                          auth_header_name: str = "Authorization",
                          auth_scheme: str = "Bearer") -> dict:
    """Returns {"findings": [...], "tested": int}."""
    findings = []
    tested = 0
    target_endpoints = [e for e in endpoints if e.get("auth_required")]

    async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=False) as client:
        for ep in target_endpoints:
            tested += 1
            key = endpoint_key(ep)
            url = build_url(base_url, ep)
            base_headers = build_header_params(ep)
            body = build_sample_body(ep)
            method = ep["method"]

            # 1. No credential at all
            resp, err = await _send(client, method, url, dict(base_headers), body)
            no_auth_status = resp.status_code if resp else None
            if resp is not None and resp.status_code in ACCEPTED_STATUS:
                findings.append(build_finding(
                    scan_id, "auth", "auth_missing_accepted", ep.get("db_id"), key,
                    title=f"{key} accepts requests with no authentication credential",
                    description=(
                        "The OpenAPI spec declares this endpoint requires authentication "
                        f"({', '.join(ep.get('security_schemes', [])) or 'unspecified scheme'}), "
                        f"but a request with no credential received HTTP {resp.status_code} "
                        "instead of 401/403."
                    ),
                    evidence=_evidence(method, url, base_headers, body, resp, err),
                ))

            # 2. Garbage / malformed token
            malformed_headers = dict(base_headers)
            malformed_headers[auth_header_name] = f"{auth_scheme} not-a-real-token-xyz123"
            resp2, err2 = await _send(client, method, url, malformed_headers, body)
            if resp2 is not None and resp2.status_code in ACCEPTED_STATUS:
                findings.append(build_finding(
                    scan_id, "auth", "auth_malformed_accepted", ep.get("db_id"), key,
                    title=f"{key} accepts a malformed/garbage token",
                    description=(
                        f"Sending a clearly invalid token value returned HTTP "
                        f"{resp2.status_code} instead of being rejected with 401."
                    ),
                    evidence=_evidence(method, url, malformed_headers, body, resp2, err2),
                ))

            if valid_token and no_auth_status is not None:
                if resp2 is not None and no_auth_status not in ACCEPTED_STATUS \
                        and resp2.status_code != no_auth_status and resp2.status_code not in ACCEPTED_STATUS:
                    findings.append(build_finding(
                        scan_id, "auth", "auth_inconsistent_response", ep.get("db_id"), key,
                        title=f"{key} returns different status codes for different auth failures",
                        description=(
                            f"No credential -> HTTP {no_auth_status}; malformed credential -> "
                            f"HTTP {resp2.status_code}. Inconsistent failure responses can let an "
                            "attacker distinguish valid-looking tokens from invalid ones."
                        ),
                        evidence={"no_auth_status": no_auth_status, "malformed_status": resp2.status_code},
                        severity_override="Low",
                    ))

            if valid_token and _is_jwt(valid_token):
                # 3. alg:none
                none_tok = _alg_none_token(valid_token)
                if none_tok:
                    h = dict(base_headers)
                    h[auth_header_name] = f"{auth_scheme} {none_tok}"
                    r3, e3 = await _send(client, method, url, h, body)
                    if r3 is not None and r3.status_code in ACCEPTED_STATUS:
                        findings.append(build_finding(
                            scan_id, "auth", "auth_alg_none_accepted", ep.get("db_id"), key,
                            title=f"{key} accepts an 'alg: none' JWT",
                            description=(
                                "A JWT with its header algorithm changed to 'none' and no "
                                f"signature was accepted (HTTP {r3.status_code}). This means "
                                "the server is not enforcing a fixed signing algorithm, which "
                                "lets an attacker forge arbitrary tokens."
                            ),
                            evidence=_evidence(method, url, h, body, r3, e3),
                        ))

                # 4. Tampered signature
                tampered = _tamper_signature(valid_token)
                if tampered:
                    h = dict(base_headers)
                    h[auth_header_name] = f"{auth_scheme} {tampered}"
                    r4, e4 = await _send(client, method, url, h, body)
                    if r4 is not None and r4.status_code in ACCEPTED_STATUS:
                        findings.append(build_finding(
                            scan_id, "auth", "auth_weak_signature_accepted", ep.get("db_id"), key,
                            title=f"{key} accepts a JWT with a tampered signature",
                            description=(
                                f"Flipping the last character of the token's signature still "
                                f"returned HTTP {r4.status_code}, meaning the server is not "
                                "verifying the JWT signature."
                            ),
                            evidence=_evidence(method, url, h, body, r4, e4),
                        ))

                # 5. Expired token (heuristic, see _expired_token docstring)
                expired = _expired_token(valid_token)
                if expired:
                    h = dict(base_headers)
                    h[auth_header_name] = f"{auth_scheme} {expired}"
                    r5, e5 = await _send(client, method, url, h, body)
                    if r5 is not None and r5.status_code in ACCEPTED_STATUS:
                        findings.append(build_finding(
                            scan_id, "auth", "auth_expired_accepted", ep.get("db_id"), key,
                            title=f"{key} accepts a token with an expired 'exp' claim",
                            description=(
                                "A copy of the provided token with `exp` set one hour in the "
                                f"past (re-signed with a test key, since we don't have your "
                                f"signing secret) was still accepted (HTTP {r5.status_code}). "
                                "Note: because this test re-signs the token, this also confirms "
                                "the signature is not being validated — verify expiry handling "
                                "separately if your server does check signatures."
                            ),
                            evidence=_evidence(method, url, h, body, r5, e5),
                        ))

    return {"findings": findings, "tested": tested}
