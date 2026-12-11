"""Redacts sensitive data from anything captured as evidence (headers, bodies,
URLs) before it is written to the database or a report. Applied at the point
evidence is captured, not just at render time, so secrets never sit in the DB."""
import re

SENSITIVE_HEADER_NAMES = {
    "authorization", "cookie", "set-cookie", "x-api-key", "api-key",
    "x-auth-token", "x-access-token", "proxy-authorization",
}

SENSITIVE_BODY_KEYS = {
    "password", "passwd", "pwd", "token", "access_token", "refresh_token",
    "id_token", "secret", "client_secret", "api_key", "apikey", "ssn",
    "social_security_number", "credit_card", "card_number", "cvv", "pin",
    "private_key", "authorization",
}

REDACTED = "[REDACTED]"

_jwt_re = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\b")
_bearer_re = re.compile(r"(Bearer\s+)([^\s\"']+)", re.IGNORECASE)


def redact_headers(headers: dict) -> dict:
    out = {}
    for k, v in (headers or {}).items():
        if k.lower() in SENSITIVE_HEADER_NAMES:
            out[k] = REDACTED
        else:
            out[k] = redact_text(str(v))
    return out


def redact_text(text: str) -> str:
    if not isinstance(text, str):
        return text
    text = _bearer_re.sub(lambda m: m.group(1) + REDACTED, text)
    text = _jwt_re.sub(REDACTED, text)
    return text


def redact_body(body):
    if isinstance(body, dict):
        out = {}
        for k, v in body.items():
            if k.lower() in SENSITIVE_BODY_KEYS:
                out[k] = REDACTED
            else:
                out[k] = redact_body(v)
        return out
    if isinstance(body, list):
        return [redact_body(v) for v in body]
    if isinstance(body, str):
        return redact_text(body)
    return body


def redact_url(url: str) -> str:
    if not url:
        return url
    # strip common query-string secrets
    url = re.sub(
        r"([?&](?:token|api_key|apikey|access_token|key|secret)=)[^&#]+",
        r"\1" + REDACTED,
        url,
        flags=re.IGNORECASE,
    )
    return redact_text(url)


def redact_evidence(evidence: dict) -> dict:
    """Redact a full evidence dict shaped like
    {request: {method, url, headers, body}, response: {status, headers, body}}"""
    out = dict(evidence or {})
    for side in ("request", "response"):
        if side in out and isinstance(out[side], dict):
            s = dict(out[side])
            if "headers" in s:
                s["headers"] = redact_headers(s["headers"])
            if "body" in s:
                s["body"] = redact_body(s["body"])
            if "url" in s:
                s["url"] = redact_url(s["url"])
            out[side] = s
    return out
