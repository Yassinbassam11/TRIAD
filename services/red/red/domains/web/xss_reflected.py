"""Reflected XSS, detected by marker reflection rather than execution (standalone addition;
not wired into the planner's registry).

A different technique from `xss_callback.py`'s, not a replacement for it: `xss_callback.py`
proves a reflected XSS by actually running the injected script in a real browser and watching
an OOB listener fire -- the strongest possible proof, but it needs a browser and a listener.
This module instead asks a narrower, HTTP-only question: does a unique marker come back in the
response **unescaped**, inside an executable HTML context? That is still real evidence (an
escaped reflection, e.g. `&lt;script&gt;`, is provably safe; this never claims execution, only
that the application failed to encode the marker before echoing it) -- it is just cheaper and
does not require a browser, which is the whole reason to keep it alongside the browser-based
check rather than in place of it.

Confirmed by hand before writing this module (DVWA, logged in, security=low):

    ?name=<script>alert(1)</script>   on /vulnerabilities/xss_r/
    -> response body contains "Hello <script>alert(1)</script>" verbatim -- no HTML-encoding
       at all, the exact unescaped marker back in the page.

Oracle: `BooleanDiffOracle` again, this time diffing a response that carries the raw marker
against one that carries an HTML-encoded version of the same string (`&lt;...&gt;`) on a
signal that only looks for the unescaped form. If the target encodes everything, both requests
come back identical on that signal (the marker is never unescaped either way) and the oracle
correctly rejects -- the same "no difference, no finding" discipline every other engine here
uses, not a guess.
"""

from html import escape

from red.adapters.http import HttpResult, HttpTool
from red.verify.export_gate import keep
from red.verify.oracle import Candidate, VerifiedFinding
from red.verify.oracles.boolean_diff import BooleanDiffOracle

DVWA_INTERNAL = "http://172.30.0.60"
XSS_R_PATH = "/vulnerabilities/xss_r/"
MARKER = "<script>alert(1)</script>"


def _reflected_unescaped(marker: str):
    def signal(result: HttpResult) -> object:
        return marker in result.text
    return signal


def _request(http: HttpTool, base_url: str, name_value: str) -> HttpResult:
    return http.request("GET", base_url.rstrip("/") + XSS_R_PATH, params={"name": name_value})


def judge(raw_result: HttpResult, encoded_result: HttpResult, *, marker: str = MARKER) -> tuple:
    """Pure decision: a test can drive it with fixed responses, no network."""
    return BooleanDiffOracle(
        raw_result, encoded_result, signal=_reflected_unescaped(marker),
        requests=[
            {"method": "GET", "path": XSS_R_PATH, "note": f"name={marker}"},
            {"method": "GET", "path": XSS_R_PATH, "note": f"name={escape(marker)} (pre-encoded control)"},
        ],
    ).judge()


def _candidate(url: str) -> Candidate:
    return Candidate(
        domain="web_session",
        title="Reflected XSS: input echoed back unescaped in the page",
        cwe_id="CWE-79",
        stride_category="Tampering",
        mitre_technique_id="T1059",
        target=url,
        severity="high",
    )


def run(http: HttpTool, *, base_url: str = DVWA_INTERNAL, marker: str = MARKER) -> VerifiedFinding | None:
    """Live attempt against an already-authenticated session (see `dvwa_auth.py`)."""
    url = base_url.rstrip("/") + XSS_R_PATH
    raw_result = _request(http, base_url, marker)
    encoded_result = _request(http, base_url, escape(marker))
    verdict, proof = judge(raw_result, encoded_result, marker=marker)
    return keep(_candidate(url), verdict, proof)
