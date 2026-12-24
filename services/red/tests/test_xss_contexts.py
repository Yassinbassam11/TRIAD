"""Y-15: XSS payload builders for the attribute and inline-JS-string contexts (SRS M02-02)."""

import pytest
from red.domains.web.xss_callback import build_search_attribute, build_search_js_string

pytestmark = pytest.mark.unit

BASE = "http://127.0.0.1:8080"
LISTENER = "http://127.0.0.1:8088"


def test_attribute_payload_closes_the_quote_before_adding_an_event_handler():
    url, payload = build_search_attribute(BASE, LISTENER, "tabc123")
    assert payload.startswith('"')  # closes the attribute it lands in
    assert "onfocus=" in payload
    assert "/xss/tabc123" in payload


def test_attribute_payload_reopens_a_quote_so_the_markup_still_parses():
    _, payload = build_search_attribute(BASE, LISTENER, "tabc123")
    assert payload.endswith('x="')


def test_js_string_payload_closes_the_string_and_statement_then_reopens_a_string():
    _, payload = build_search_js_string(BASE, LISTENER, "tabc123")
    assert payload.startswith("';")
    assert payload.endswith(";'")
    assert "/xss/tabc123" in payload


def test_each_context_builder_produces_a_different_payload_for_the_same_token():
    from red.domains.web.xss_callback import build_search_body
    body = build_search_body(BASE, LISTENER, "tabc123")[1]
    attribute = build_search_attribute(BASE, LISTENER, "tabc123")[1]
    js_string = build_search_js_string(BASE, LISTENER, "tabc123")[1]
    assert len({body, attribute, js_string}) == 3


def test_run_rejects_an_unknown_context():
    from red.domains.web.xss_callback import CONTEXT_BUILDERS
    assert set(CONTEXT_BUILDERS) == {"html_body", "html_attribute", "js_string"}


# --- `path`/`param` parameters (2026-12-24, unseen-target follow-up): same idea as
# ssrf_oob.py's `path`/`field_name`. No browser, no real network -- builders are pure.

def test_build_search_body_uses_a_custom_path_and_param():
    from red.domains.web.xss_callback import build_search_body
    url, _ = build_search_body(BASE, LISTENER, "tabc123", path="/vulnerabilities/xss_r/", param="name")
    assert url.startswith(BASE + "/vulnerabilities/xss_r/?name=")


def test_build_search_body_without_path_param_arguments_still_uses_juice_shops_own_search():
    from red.domains.web.xss_callback import SEARCH_PATH, build_search_body
    url, _ = build_search_body(BASE, LISTENER, "tabc123")
    assert url.startswith(BASE + SEARCH_PATH + "?q=")
