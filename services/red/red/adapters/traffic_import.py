"""Import captured mobile/API traffic as Endpoints (Y-15, SRS M02-05).

Reads a HAR (HTTP Archive) file -- the standard JSON export from a browser's or mitmproxy's
"save as HAR" feature -- into the same `Endpoint` shape `adapters/openapi.py` already uses, so
a target discovered only by capturing its traffic (no OpenAPI spec published) can be scanned
the same way.

**Honest limitation:** mitmproxy's own native `.flow` file format is NOT read here. That
format is mitmproxy's internal pickle-based serialization; deserializing an arbitrary pickle
file is a real security risk (arbitrary code execution on load) and doing it correctly needs
the `mitmproxy` package itself, which is not a dependency of this service. HAR is a safe,
plain-JSON, widely-supported export every capture tool (including mitmproxy's own `mitmproxy
--set hardump=...` and the browser devtools "Save all as HAR") can produce, so it is the
format this module reads. A caller with a `.flow` file should convert it to HAR first (e.g.
`mitmdump -nr capture.flow --set hardump=capture.har`) with mitmproxy itself installed.

A concrete captured path like `/identity/api/v2/user/123` carries no `{user_id}` placeholder
the way an OpenAPI spec does, so `_templatize_path` guesses: a purely numeric segment or one
that looks like a UUID becomes a named placeholder. This is a heuristic, not a certainty --
documented here, not hidden -- so a caller that needs the literal captured path for a specific
request can still use `entries_only=True` to get untemplated endpoints instead.
"""

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from red.adapters.openapi import Endpoint

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
_NUMERIC = re.compile(r"^\d+$")


def _templatize_path(path: str) -> tuple[str, tuple[str, ...]]:
    """Guess which path segments are IDs (purely numeric or UUID-shaped) and name them."""
    segments = path.split("/")
    params: list[str] = []
    out: list[str] = []
    for segment in segments:
        if _NUMERIC.match(segment) or _UUID.match(segment):
            name = f"id{len(params) + 1}"
            params.append(name)
            out.append(f"{{{name}}}")
        else:
            out.append(segment)
    return "/".join(out), tuple(params)


def _entry_endpoint(entry: dict, *, templatize: bool) -> Endpoint | None:
    request = entry.get("request", {})
    method = request.get("method")
    url = request.get("url")
    if not method or not url:
        return None
    parsed = urlsplit(url)
    path = parsed.path or "/"
    query_params = tuple(q["name"] for q in request.get("queryString", []) if q.get("name"))
    needs_auth = any(h.get("name", "").lower() == "authorization" for h in request.get("headers", []))
    if templatize:
        path, path_params = _templatize_path(path)
    else:
        path_params = ()
    return Endpoint(
        method=method.upper(), path=path, path_params=path_params, query_params=query_params,
        body_schema=None, needs_auth=needs_auth,
    )


def load_har(path: str | Path, *, templatize: bool = True) -> list[Endpoint]:
    """One Endpoint per HAR entry (duplicates kept: the caller may care about call volume)."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    entries = data.get("log", {}).get("entries", [])
    endpoints = []
    for entry in entries:
        endpoint = _entry_endpoint(entry, templatize=templatize)
        if endpoint is not None:
            endpoints.append(endpoint)
    return endpoints


def distinct_endpoints(endpoints: list[Endpoint]) -> list[Endpoint]:
    """Collapse repeated (method, path, path_params) triples from a traffic capture."""
    seen: set[tuple[str, str, tuple[str, ...]]] = set()
    out = []
    for endpoint in endpoints:
        key = (endpoint.method, endpoint.path, endpoint.path_params)
        if key not in seen:
            seen.add(key)
            out.append(endpoint)
    return out
