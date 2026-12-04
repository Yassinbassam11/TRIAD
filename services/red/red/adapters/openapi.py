"""OpenAPI loader and API client (Y-05). Reads OpenAPI 3 JSON, local $ref only."""

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Final
from urllib.parse import quote

from red.adapters.http import HttpResult, HttpTool

CRAPI_SPEC: Final = Path(__file__).resolve().parents[2] / "specs" / "crapi-openapi.json"
_METHODS: Final = ("get", "put", "post", "delete", "options", "head", "patch")
_PLACEHOLDER: Final = re.compile(r"\{([^{}]+)\}")


@dataclass(frozen=True)
class Endpoint:
    method: str
    path: str
    path_params: tuple[str, ...]
    query_params: tuple[str, ...]
    body_schema: dict | None
    needs_auth: bool


def _resolve(node, spec: dict, seen: tuple[str, ...] = ()):
    """Replace local $ref entries. A self-referencing schema keeps its $ref."""
    if isinstance(node, list):
        return [_resolve(item, spec, seen) for item in node]
    if not isinstance(node, dict):
        return node
    ref = node.get("$ref")
    if not isinstance(ref, str):
        return {key: _resolve(value, spec, seen) for key, value in node.items()}
    if not ref.startswith("#/"):
        raise ValueError(f"only local $ref is supported: {ref}")
    if ref in seen:
        return node
    target = spec
    for part in ref[2:].split("/"):
        target = target[part.replace("~1", "/").replace("~0", "~")]
    return _resolve(target, spec, (*seen, ref))


def load_spec(path: str | Path = CRAPI_SPEC) -> list[Endpoint]:
    # The spec's "servers" list is ignored: the caller chooses the base URL.
    spec = json.loads(Path(path).read_text(encoding="utf-8"))
    endpoints = []
    for url_path, item in spec["paths"].items():
        for method, operation in item.items():
            if method not in _METHODS:
                continue
            parameters = _resolve(item.get("parameters", []) + operation.get("parameters", []), spec)
            body = _resolve(operation.get("requestBody", {}), spec)
            security = operation.get("security", spec.get("security", []))
            endpoints.append(Endpoint(
                method=method.upper(),
                path=url_path,
                # From the template: crAPI does not declare all of its path parameters.
                path_params=tuple(_PLACEHOLDER.findall(url_path)),
                query_params=tuple(p["name"] for p in parameters if p["in"] == "query"),
                body_schema=body.get("content", {}).get("application/json", {}).get("schema"),
                needs_auth=bool(security) and all(security),  # an empty {} entry means auth is optional
            ))
    return endpoints


def fill_path(endpoint: Endpoint, values: dict) -> str:
    if set(values) != set(endpoint.path_params):
        raise ValueError(f"{endpoint.path} needs path params {endpoint.path_params}, got {tuple(values)}")
    if not endpoint.path.startswith("/"):
        raise ValueError(f"path must start with '/': {endpoint.path}")

    def encode(match: re.Match) -> str:
        value = str(values[match.group(1)])
        if "://" in value or value.startswith("//") or value in (".", ".."):
            raise ValueError(f"refused path param {match.group(1)}={value!r}")
        return quote(value, safe="")

    return _PLACEHOLDER.sub(encode, endpoint.path)


class ApiClient:
    def __init__(self, base_url: str, run_id: str, *, token: str | None = None, **http_options) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self._http = HttpTool(run_id, **http_options)

    def call(self, endpoint: Endpoint, *, path_params: dict | None = None, query=None, json=None) -> HttpResult:
        url = self.base_url + fill_path(endpoint, path_params or {})
        headers = {"Authorization": f"Bearer {self.token}"} if self.token else None
        return self._http.request(endpoint.method, url, params=query, headers=headers, json=json)

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> "ApiClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()
