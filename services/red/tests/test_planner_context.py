import pytest
from red.planner.context import ReflectionContext, inspect, inspect_sql_response, inspect_url

pytestmark = pytest.mark.unit

MARKER = "zz9x_probe"


def test_html_body_context():
    body = f"<div>hello {MARKER} world</div>"
    result = inspect(body, MARKER)
    assert result.context is ReflectionContext.HTML_BODY
    assert result.payload_family == "html_tag_injection"


def test_html_attribute_context():
    body = f'<img src="{MARKER}">'
    result = inspect(body, MARKER)
    assert result.context is ReflectionContext.HTML_ATTRIBUTE
    assert result.payload_family == "attribute_breakout"


def test_js_string_context():
    body = f"<script>var name = '{MARKER}';</script>"
    result = inspect(body, MARKER)
    assert result.context is ReflectionContext.JS_STRING
    assert result.payload_family == "js_string_breakout"


def test_marker_not_found_gives_none_context():
    result = inspect("<div>nothing here</div>", MARKER)
    assert result.context is ReflectionContext.NONE
    assert result.payload_family == "none"


def test_sql_error_present():
    result = inspect_sql_response(error_text_present=True)
    assert result.context is ReflectionContext.SQL_CLAUSE
    assert result.payload_family == "sql_boolean_or_time"


def test_sql_no_error():
    result = inspect_sql_response(error_text_present=False)
    assert result.context is ReflectionContext.NONE


def test_url_context():
    result = inspect_url(f"http://target/search?q={MARKER}", MARKER)
    assert result.context is ReflectionContext.URL
    assert result.payload_family == "url_encoded_injection"


def test_url_context_missing_marker():
    result = inspect_url("http://target/search?q=plain", MARKER)
    assert result.context is ReflectionContext.NONE
