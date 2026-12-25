"""The generic SQLi probe (2026-12-25 follow-up to Y-09): discovery rules, then the oracle
decisions, each driven by a mock HTTP transport -- same style as test_sqli_blind.py."""

from urllib.parse import parse_qs

import httpx
import pytest
from conftest import RUN_ID
from red.adapters.http import HttpTool
from red.domains.web import sqli_generic
from red.verify.oracle import Verdict

pytestmark = pytest.mark.unit

FORM_PAGE = """
<html><body>
<form method="POST" action="/search">
  <input type="hidden" name="csrf_token" value="abc123">
  <input type="text" name="q" value="">
  <input type="password" name="pw" value="">
  <input type="submit" value="Go">
</form>
</body></html>
"""

CLEAN_PAGE = "<html><body><h1>Nothing to see here</h1></body></html>"


def test_discover_forms_finds_only_the_text_field():
    specs = sqli_generic.discover_forms(FORM_PAGE, "http://127.0.0.1:8080/page")
    assert len(specs) == 1
    spec = specs[0]
    assert spec.method == "POST" and spec.action == "http://127.0.0.1:8080/search"
    assert spec.candidates == ("q",)  # hidden csrf, password and submit are all excluded
    assert spec.fields["csrf_token"] == "abc123"  # noqa: S105 -- kept unmodified, so the POST stays well-formed


def test_discover_query_params_skips_submit():
    spec = sqli_generic.discover_query_params("http://127.0.0.1:8080/vulnerabilities/sqli/?id=1&Submit=Submit")
    assert spec.method == "GET" and spec.action == "http://127.0.0.1:8080/vulnerabilities/sqli/"
    assert spec.candidates == ("id",)
    assert spec.fields == {"id": "1", "Submit": "Submit"}


def test_discover_query_params_returns_none_without_a_query_string():
    assert sqli_generic.discover_query_params("http://127.0.0.1:8080/page") is None


def test_run_finds_nothing_on_a_page_with_no_forms_or_query_string(guard):
    def handle(request):
        return httpx.Response(200, text=CLEAN_PAGE)

    with HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(handle)) as http:
        finding = sqli_generic.run(http, base_url="http://127.0.0.1:8080")
    assert finding is None


def test_run_rejects_a_field_whose_responses_never_differ(guard):
    """A real field exists, but every payload gets exactly the same response: no false
    positive just because there was something to test."""
    def handle(request):
        return httpx.Response(200, text=FORM_PAGE)

    with HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(handle)) as http:
        finding = sqli_generic.run(http, base_url="http://127.0.0.1:8080")
    assert finding is None


def _posted_q(request) -> str:
    return parse_qs(request.content.decode()).get("q", [""])[0]


def test_run_verifies_an_error_based_injection(guard):
    def handle(request):
        if request.method == "GET":
            return httpx.Response(200, text=FORM_PAGE)
        if _posted_q(request) == sqli_generic.ERROR_PAYLOAD:
            return httpx.Response(500, text="Error: SQLITE_ERROR: near \"'\": syntax error")
        return httpx.Response(200, text="<html>no results</html>")

    with HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(handle)) as http:
        finding = sqli_generic.run(http, base_url="http://127.0.0.1:8080")
    assert finding is not None
    assert finding.candidate.cwe_id == "CWE-89"
    assert "error-based" in finding.candidate.title


def test_run_verifies_a_boolean_based_injection_when_no_error_surfaces(guard):
    def handle(request):
        if request.method == "GET":
            return httpx.Response(200, text=FORM_PAGE)
        if _posted_q(request) == sqli_generic.TRUE_PAYLOAD:
            return httpx.Response(200, text="<html>" + "result " * 200 + "</html>")  # long: many rows
        return httpx.Response(200, text="<html>no results</html>")  # false condition and the error probe alike

    with HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(handle)) as http:
        finding = sqli_generic.run(http, base_url="http://127.0.0.1:8080")
    assert finding is not None
    assert finding.candidate.cwe_id == "CWE-89"
    assert "error-based" not in finding.candidate.title


def test_run_stops_at_max_candidates(guard):
    """Every request carries all 5 fields (the other 4 stay at their empty default, so the
    request stays well-formed) -- what must be capped is which field ever carries a *payload*
    value, not which field names appear in the query string at all."""
    many_fields = "".join(f'<input type="text" name="f{i}" value="">' for i in range(5))
    page = f'<html><body><form method="GET" action="/x">{many_fields}</form></body></html>'
    payloads = {sqli_generic.ERROR_PAYLOAD, sqli_generic.VALID_LOOKING,
                sqli_generic.TRUE_PAYLOAD, sqli_generic.FALSE_PAYLOAD}
    probed_fields = set()

    def handle(request):
        if request.method == "GET" and request.url.path != "/x":
            return httpx.Response(200, text=page)
        for name, value in request.url.params.items():
            if name.startswith("f") and value in payloads:
                probed_fields.add(name)
        return httpx.Response(200, text="same")

    with HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(handle)) as http:
        finding = sqli_generic.run(http, base_url="http://127.0.0.1:8080", max_candidates=2)
    assert finding is None
    assert probed_fields == {"f0", "f1"}  # never tried f2/f3/f4


def test_judge_login_style_oracle_reuse_matches_boolean_diff_contract():
    """Sanity: the probe's boolean check is the same `BooleanDiffOracle` every other engine
    uses, not a reimplementation -- a direct check that identical signals reject."""
    from red.adapters.http import HttpResult
    from red.verify.oracles.boolean_diff import BooleanDiffOracle

    same = HttpResult(status=200, headers={}, text="x", url="http://x/", elapsed_ms=1.0)
    verdict, _ = BooleanDiffOracle(same, same).judge()
    assert verdict is Verdict.REJECTED
