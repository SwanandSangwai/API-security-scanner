"""Turns an endpoint's OpenAPI definition into an actual request (URL, query,
headers, body) using placeholder values, so every test module builds requests
the same way instead of duplicating this logic."""
import re

DEFAULT_PATH_VALUE = "1"
DEFAULT_QUERY_VALUE = "test"

TYPE_DEFAULTS = {
    "integer": "1",
    "number": "1",
    "boolean": "true",
    "string": "test",
}


def _value_for(param: dict, override=None):
    if override is not None:
        return str(override)
    return TYPE_DEFAULTS.get(param.get("type"), DEFAULT_PATH_VALUE)


def build_url(base_url: str, endpoint: dict, path_overrides: dict | None = None,
              query_overrides: dict | None = None) -> str:
    path = endpoint["path"]
    path_overrides = path_overrides or {}
    query_overrides = query_overrides or {}

    def repl(m):
        name = m.group(1)
        for p in endpoint.get("parameters", []):
            if p["name"] == name and p["in"] == "path":
                return _value_for(p, path_overrides.get(name))
        return path_overrides.get(name, DEFAULT_PATH_VALUE)

    resolved_path = re.sub(r"\{([^}]+)\}", repl, path)

    query_parts = []
    for p in endpoint.get("parameters", []):
        if p["in"] == "query" and (p.get("required") or p["name"] in query_overrides):
            val = query_overrides.get(p["name"], _value_for(p))
            query_parts.append(f"{p['name']}={val}")
    qs = ("?" + "&".join(query_parts)) if query_parts else ""

    base = base_url.rstrip("/")
    if not resolved_path.startswith("/"):
        resolved_path = "/" + resolved_path
    return f"{base}{resolved_path}{qs}"


def build_header_params(endpoint: dict, overrides: dict | None = None) -> dict:
    overrides = overrides or {}
    headers = {}
    for p in endpoint.get("parameters", []):
        if p["in"] == "header":
            headers[p["name"]] = overrides.get(p["name"], _value_for(p))
    return headers


def build_sample_body(endpoint: dict, overrides: dict | None = None):
    """Builds a minimal JSON body from the request body schema, if any."""
    rb = endpoint.get("request_body")
    if not rb:
        return None
    schema = rb.get("schema") or {}
    return _sample_from_schema(schema, overrides or {})


def _sample_from_schema(schema: dict, overrides: dict, depth: int = 0):
    if depth > 4 or not isinstance(schema, dict):
        return overrides if overrides else "test"
    stype = schema.get("type", "object" if "properties" in schema else "string")
    if stype == "object" or "properties" in schema:
        props = schema.get("properties", {}) or {}
        out = {}
        for name, sub in props.items():
            out[name] = overrides.get(name, _sample_from_schema(sub, {}, depth + 1))
        for k, v in overrides.items():
            if k not in out:
                out[k] = v
        return out
    if stype == "array":
        return [_sample_from_schema(schema.get("items", {}), {}, depth + 1)]
    if stype in ("integer", "number"):
        return 1
    if stype == "boolean":
        return True
    enum = schema.get("enum")
    if enum:
        return enum[0]
    return "test"


def endpoint_key(endpoint: dict) -> str:
    return f"{endpoint['method']} {endpoint['path']}"
