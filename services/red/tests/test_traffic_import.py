"""Y-15: HAR import into the same Endpoint shape adapters/openapi.py uses (SRS M02-05)."""

import json

import pytest
from red.adapters.openapi import Endpoint
from red.adapters.traffic_import import distinct_endpoints, load_har

pytestmark = pytest.mark.unit


def _har(entries: list[dict]) -> dict:
    return {"log": {"version": "1.2", "entries": entries}}


def _entry(method: str, url: str, *, query=(), headers=()) -> dict:
    return {
        "request": {
            "method": method, "url": url,
            "queryString": [{"name": n, "value": v} for n, v in query],
            "headers": [{"name": n, "value": v} for n, v in headers],
        },
    }


def test_load_har_reads_method_and_path(tmp_path):
    har_path = tmp_path / "capture.har"
    har_path.write_text(json.dumps(_har([_entry("GET", "http://127.0.0.1:8081/identity/api/v2/user/dashboard")])))
    endpoints = load_har(har_path)
    assert endpoints == [Endpoint("GET", "/identity/api/v2/user/dashboard", (), (), None, False)]


def test_a_numeric_path_segment_is_templatized(tmp_path):
    har_path = tmp_path / "capture.har"
    har_path.write_text(json.dumps(_har([_entry("GET", "http://127.0.0.1:8081/workshop/api/vehicle/123")])))
    endpoints = load_har(har_path)
    assert endpoints[0].path == "/workshop/api/vehicle/{id1}"
    assert endpoints[0].path_params == ("id1",)


def test_a_uuid_path_segment_is_templatized(tmp_path):
    har_path = tmp_path / "capture.har"
    uuid = "550e8400-e29b-41d4-a716-446655440000"
    har_path.write_text(json.dumps(_har([_entry("GET", f"http://127.0.0.1:8081/api/items/{uuid}")])))
    endpoints = load_har(har_path)
    assert endpoints[0].path == "/api/items/{id1}"


def test_templatize_false_keeps_the_literal_captured_path(tmp_path):
    har_path = tmp_path / "capture.har"
    har_path.write_text(json.dumps(_har([_entry("GET", "http://127.0.0.1:8081/workshop/api/vehicle/123")])))
    endpoints = load_har(har_path, templatize=False)
    assert endpoints[0].path == "/workshop/api/vehicle/123"
    assert endpoints[0].path_params == ()


def test_query_params_are_captured(tmp_path):
    har_path = tmp_path / "capture.har"
    har_path.write_text(json.dumps(_har([
        _entry("GET", "http://127.0.0.1:8081/search?q=x", query=[("q", "x")]),
    ])))
    assert load_har(har_path)[0].query_params == ("q",)


def test_an_authorization_header_sets_needs_auth(tmp_path):
    har_path = tmp_path / "capture.har"
    har_path.write_text(json.dumps(_har([
        _entry("GET", "http://127.0.0.1:8081/me", headers=[("Authorization", "Bearer x")]),
    ])))
    assert load_har(har_path)[0].needs_auth is True


def test_no_authorization_header_means_needs_auth_is_false(tmp_path):
    har_path = tmp_path / "capture.har"
    har_path.write_text(json.dumps(_har([_entry("GET", "http://127.0.0.1:8081/health")])))
    assert load_har(har_path)[0].needs_auth is False


def test_distinct_endpoints_collapses_repeated_calls():
    endpoints = [
        Endpoint("GET", "/a", (), (), None, False),
        Endpoint("GET", "/a", (), (), None, False),
        Endpoint("GET", "/b", (), (), None, False),
    ]
    assert distinct_endpoints(endpoints) == [
        Endpoint("GET", "/a", (), (), None, False), Endpoint("GET", "/b", (), (), None, False),
    ]


def test_an_entry_missing_url_or_method_is_skipped(tmp_path):
    har_path = tmp_path / "capture.har"
    har_path.write_text(json.dumps(_har([{"request": {"method": "GET"}}])))
    assert load_har(har_path) == []
