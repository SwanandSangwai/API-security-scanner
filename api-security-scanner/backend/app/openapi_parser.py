"""Module 1 — API Discovery.

Parses an OpenAPI 3.x or Swagger 2.0 document and produces a flat inventory of
endpoints with their methods, parameters, headers and the security schemes
that apply to each, which the other modules then drive their tests from.
"""
from typing import Any


def _resolve_ref(spec: dict, ref: str) -> dict:
    """Resolve a local `#/a/b/c` JSON reference."""
    if not ref.startswith("#/"):
        return {}
    node: Any = spec
    for part in ref.lstrip("#/").split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        node = node.get(part, {}) if isinstance(node, dict) else {}
    return node if isinstance(node, dict) else {}


def _deref(spec: dict, obj: dict) -> dict:
    if isinstance(obj, dict) and "$ref" in obj:
        return _deref(spec, _resolve_ref(spec, obj["$ref"]))
    return obj


def _is_swagger2(spec: dict) -> bool:
    return "swagger" in spec and str(spec.get("swagger", "")).startswith("2")


def _security_schemes(spec: dict) -> dict:
    """Normalize OAS3 `components.securitySchemes` and Swagger2
    `securityDefinitions` into one shape: {name: {type, scheme, bearer_format, in, details}}"""
    schemes = {}
    if _is_swagger2(spec):
        raw = spec.get("securityDefinitions", {}) or {}
        for name, s in raw.items():
            stype = s.get("type")
            schemes[name] = {
                "type": stype,
                "scheme": "basic" if stype == "basic" else None,
                "bearer_format": None,
                "in": s.get("in"),
                "details": s,
            }
    else:
        raw = (spec.get("components", {}) or {}).get("securitySchemes", {}) or {}
        for name, s in raw.items():
            s = _deref(spec, s)
            schemes[name] = {
                "type": s.get("type"),
                "scheme": s.get("scheme"),
                "bearer_format": s.get("bearerFormat"),
                "in": s.get("in"),
                "details": s,
            }
    return schemes


def _global_security(spec: dict) -> list:
    return spec.get("security", []) or []


def _params_for_operation(spec: dict, path_item: dict, operation: dict) -> list:
    params = []
    seen = set()
    for src in (path_item.get("parameters", []) or []) + (operation.get("parameters", []) or []):
        p = _deref(spec, src)
        key = (p.get("name"), p.get("in"))
        if key in seen or not p.get("name"):
            continue
        seen.add(key)
        params.append({
            "name": p.get("name"),
            "in": p.get("in"),
            "required": bool(p.get("required", False)),
            "type": (p.get("schema") or {}).get("type") or p.get("type"),
            "description": p.get("description", ""),
        })
    return params


def _request_body(spec: dict, operation: dict) -> dict | None:
    rb = operation.get("requestBody")
    if rb:
        rb = _deref(spec, rb)
        content = rb.get("content", {}) or {}
        media = next(iter(content.values()), {})
        return {"required": bool(rb.get("required", False)), "schema": media.get("schema", {})}
    # swagger2 body parameter
    for p in operation.get("parameters", []) or []:
        p = _deref(spec, p)
        if p.get("in") == "body":
            return {"required": bool(p.get("required", False)), "schema": p.get("schema", {})}
    return None


def _responses(operation: dict) -> dict:
    out = {}
    for code, r in (operation.get("responses", {}) or {}).items():
        out[str(code)] = {"description": r.get("description", "")}
    return out


def _operation_security_schemes(spec: dict, operation: dict, schemes: dict) -> list:
    sec = operation.get("security", None)
    if sec is None:
        sec = _global_security(spec)
    names = []
    for req in sec or []:
        names.extend(list(req.keys()))
    # dedupe, preserve order
    seen = set()
    result = []
    for n in names:
        if n not in seen:
            seen.add(n)
            result.append(n)
    return result


HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head", "trace"}


def parse_spec(spec: dict) -> dict:
    """Returns {schemes: {...}, endpoints: [...], base_url: str|None, title: str}"""
    schemes = _security_schemes(spec)
    endpoints = []

    base_url = None
    servers = spec.get("servers")
    if servers and isinstance(servers, list) and servers:
        base_url = servers[0].get("url")
    elif _is_swagger2(spec):
        host = spec.get("host")
        basepath = spec.get("basePath", "") or ""
        schemes_list = spec.get("schemes", ["https"])
        if host:
            base_url = f"{schemes_list[0]}://{host}{basepath}"

    paths = spec.get("paths", {}) or {}
    for path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        path_item_resolved = _deref(spec, path_item)
        for method, operation in path_item_resolved.items():
            if method.lower() not in HTTP_METHODS or not isinstance(operation, dict):
                continue
            sec_names = _operation_security_schemes(spec, operation, schemes)
            endpoints.append({
                "path": path,
                "method": method.upper(),
                "summary": operation.get("summary") or operation.get("description", "") or "",
                "operation_id": operation.get("operationId", ""),
                "tags": operation.get("tags", []) or [],
                "parameters": _params_for_operation(spec, path_item_resolved, operation),
                "request_body": _request_body(spec, operation),
                "responses": _responses(operation),
                "security_schemes": sec_names,
                "auth_required": len(sec_names) > 0,
            })

    title = (spec.get("info", {}) or {}).get("title", "Untitled API")
    return {"schemes": schemes, "endpoints": endpoints, "base_url": base_url, "title": title}
