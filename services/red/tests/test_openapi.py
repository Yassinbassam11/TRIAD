import json

import pytest
from conftest import RUN_ID
from red.adapters.openapi import ApiClient, Endpoint, fill_path, load_spec
from red.scope import ScopeViolation
from test_http_transport import Wire

pytestmark = pytest.mark.unit

SPEC = {
    "openapi": "3.0.1",
    "servers": [{"url": "http://8.8.8.8"}],
    "security": [{"bearer": []}],
    "components": {
        "schemas": {"Login": {"type": "object", "properties": {"next": {"$ref": "#/components/schemas/Login"}}}},
        "parameters": {"Limit": {"name": "limit", "in": "query"}},
    },
    "paths": {
        "/login": {"post": {
            "security": [],
            "requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Login"}}}},
        }},
        "/cars/{carId}": {"get": {"parameters": [{"$ref": "#/components/parameters/Limit"}]}},
        "/open": {"get": {"security": [{}]}},
    },
}


@pytest.fixture
def endpoints(tmp_path):
    path = tmp_path / "spec.json"
    path.write_text(json.dumps(SPEC), encoding="utf-8")
    return {e.path: e for e in load_spec(path)}


def test_load_spec(endpoints):
    login, car = endpoints["/login"], endpoints["/cars/{carId}"]
    assert (login.method, login.needs_auth, login.body_schema["type"]) == ("POST", False, "object")
    assert (car.path_params, car.query_params, car.needs_auth) == (("carId",), ("limit",), True)
    assert not endpoints["/open"].needs_auth


def test_remote_ref_is_refused(tmp_path):
    path = tmp_path / "spec.json"
    spec = {"paths": {"/a": {"get": {"parameters": [{"$ref": "http://8.8.8.8/p.json"}]}}}}
    path.write_text(json.dumps(spec), encoding="utf-8")
    with pytest.raises(ValueError, match="local"):
        load_spec(path)


def test_crapi_spec_loads():
    endpoints = load_spec()
    paths = {(e.method, e.path) for e in endpoints}
    assert ("POST", "/identity/api/auth/login") in paths
    assert ("GET", "/identity/api/v2/vehicle/{vehicleId}/location") in paths
    assert all(e.path.startswith("/") for e in endpoints)


def test_call_fills_and_escapes_the_path_and_adds_the_token(guard, endpoints):
    wire = Wire()
    with ApiClient("http://juice-shop/", RUN_ID, token="t0k", guard=guard, inner=wire.transport) as api:  # noqa: S106
        api.call(endpoints["/cars/{carId}"], path_params={"carId": "a/../b?x=1"}, query={"limit": 5})
    [sent] = wire.requests
    assert sent.url.raw_path == b"/cars/a%2F..%2Fb%3Fx%3D1?limit=5"
    assert sent.headers["authorization"] == "Bearer t0k"
    assert sent.headers["x-exercise-run-id"] == RUN_ID


@pytest.mark.parametrize("value", ["http://8.8.8.8/", "//8.8.8.8", "..", "."])
def test_refused_path_params(endpoints, value):
    with pytest.raises(ValueError, match="refused"):
        fill_path(endpoints["/cars/{carId}"], {"carId": value})


def test_missing_path_param_and_host_changing_path(endpoints):
    with pytest.raises(ValueError):
        fill_path(endpoints["/cars/{carId}"], {})
    with pytest.raises(ValueError):
        fill_path(Endpoint("GET", "@8.8.8.8/", (), (), None, False), {})


def test_base_url_outside_scope_sends_nothing(guard, endpoints):
    wire = Wire()
    api = ApiClient("http://example.com", RUN_ID, guard=guard, inner=wire.transport)
    with api, pytest.raises(ScopeViolation):
        api.call(endpoints["/open"])
    assert wire.requests == []
