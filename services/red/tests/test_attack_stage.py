"""SRS M01-03: Red may tag its own traffic to a lab target with an X-Attack-Stage header.

The value is only ever one of a fixed allowed set (never a target response or LLM text), the
header is absent by default, it is never sent to GRC/Blue (the Reporter) or to a host outside
the scope guard, and the planner/chain set the stage per step.
"""

import asyncio

import httpx
import pytest
from conftest import RUN_ID
from red.adapters.http import HttpTool
from red.adapters.openapi import ApiClient
from red.attack_stage import ATTACK_STAGE_HEADER, tag_tool, validate_attack_stage
from red.domains.web import chain_leaked_token_bola_admin as chain
from red.net.http import AsyncScopedTransport
from red.scope import ScopeViolation
from red.verify.oracle import Candidate, Proof, Verdict, VerifiedFinding

pytestmark = pytest.mark.unit

BASE = "http://127.0.0.1:8081"


def capturing():
    """A MockTransport that records each request's headers and replies 200."""
    seen: list[httpx.Headers] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers)
        return httpx.Response(200, json={})

    return seen, httpx.MockTransport(handle)


# --- the allowlist / validation --------------------------------------------------------------

@pytest.mark.parametrize(("given", "canonical"), [
    ("recon", "recon"), ("exploit", "exploit"), ("verify", "verify"), ("cleanup", "cleanup"),
    ("chain-1", "chain-1"), ("chain-12", "chain-12"), ("RECON", "recon"), ("  Verify ", "verify"),
    ("exploit\n", "exploit"), (None, None),  # surrounding whitespace is trimmed to a clean value
])
def test_valid_stages_are_accepted_and_canonicalised(given, canonical):
    assert validate_attack_stage(given) == canonical


@pytest.mark.parametrize("bad", [
    "", "scan", "chain", "chain-", "chain-x", "recon ; drop", "recon\r\nX-Evil: 1", "rec\non", "../../etc", 7,
])
def test_hostile_or_unknown_stages_are_refused(bad):
    # An interior newline (a header-injection attempt) survives .strip() and is refused by fullmatch.
    with pytest.raises(ValueError, match="attack stage"):
        validate_attack_stage(bad)


# --- the HTTP adapter path --------------------------------------------------------------------

def test_http_adapter_sends_the_stage_header(guard):
    seen, inner = capturing()
    with HttpTool(RUN_ID, guard=guard, inner=inner, attack_stage="exploit") as http:
        http.request("GET", BASE + "/x")
    assert seen[0][ATTACK_STAGE_HEADER] == "exploit"


def test_http_adapter_sends_no_stage_header_by_default(guard):
    seen, inner = capturing()
    with HttpTool(RUN_ID, guard=guard, inner=inner) as http:
        http.request("GET", BASE + "/x")
    assert ATTACK_STAGE_HEADER not in seen[0]


def test_set_attack_stage_changes_later_requests(guard):
    seen, inner = capturing()
    with HttpTool(RUN_ID, guard=guard, inner=inner) as http:
        http.request("GET", BASE + "/a")
        http.set_attack_stage("CHAIN-2")  # also proves canonicalisation
        http.request("GET", BASE + "/b")
    assert ATTACK_STAGE_HEADER not in seen[0]
    assert seen[1][ATTACK_STAGE_HEADER] == "chain-2"


def test_a_hostile_stage_is_refused_at_construction_and_at_set(guard):
    seen, inner = capturing()
    with pytest.raises(ValueError, match="attack stage"):
        HttpTool(RUN_ID, guard=guard, inner=inner, attack_stage="recon\r\nX-Evil: 1")
    with HttpTool(RUN_ID, guard=guard, inner=inner) as http:
        with pytest.raises(ValueError, match="attack stage"):
            http.set_attack_stage("not-a-stage")


def test_stage_is_never_sent_to_a_host_outside_the_scope_guard(guard):
    # example.com resolves out of scope (conftest resolver); the request must be refused, so the
    # header never leaves. A refused request never reaches the inner transport.
    seen, inner = capturing()
    with HttpTool(RUN_ID, guard=guard, inner=inner, attack_stage="exploit") as http:
        with pytest.raises(ScopeViolation):
            http.request("GET", "http://example.com/x")
    assert seen == []


# --- the API adapter path (ApiClient passes **http_options to HttpTool) -----------------------

def test_api_adapter_sends_the_stage_header(guard):
    """ApiClient forwards **http_options to HttpTool, so attack_stage reaches the transport."""
    seen, inner = capturing()
    client = ApiClient(BASE, RUN_ID, guard=guard, inner=inner, attack_stage="verify")
    client._http.request("GET", BASE + "/identity/api/v2/x")
    assert seen[0][ATTACK_STAGE_HEADER] == "verify"


# --- the browser path (AsyncScopedTransport is what the browser re-sends through) -------------

def test_browser_transport_sends_the_stage_header(guard):
    seen: list[httpx.Headers] = []

    async def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers)
        return httpx.Response(200)

    async def run():
        transport = AsyncScopedTransport(RUN_ID, guard, httpx.MockTransport(handle), attack_stage="recon")
        await transport.handle_async_request(httpx.Request("GET", BASE + "/x"))

    asyncio.run(run())
    assert seen[0][ATTACK_STAGE_HEADER] == "recon"


# --- the sender must never carry a stage ------------------------------------------------------

def test_the_reporter_never_sends_the_stage_header():
    from red.report.sender import Reporter

    seen, inner = capturing()
    finding = {"finding_id": "FND-1", "exercise_run_id": RUN_ID}
    reporter = Reporter(grc_url=BASE.replace("8081", "8003"), triad_key="k", inner=inner)
    reporter.send_finding(finding, send_to_blue=False)
    assert ATTACK_STAGE_HEADER not in seen[0]


# --- the chain labels each step chain-<n> -----------------------------------------------------

class StageRecordingHttp:
    """Records the stage set on it; stands in for HttpTool in the chain, which shares one tool."""

    def __init__(self):
        self.stage = None

    def set_attack_stage(self, stage):
        self.stage = stage


def test_the_chain_sets_chain_n_on_each_step(monkeypatch):
    def _finding():
        candidate = Candidate(domain="business_logic", title="t", cwe_id="CWE-1", stride_category="Tampering",
                              mitre_technique_id="T1190", target=BASE)
        return VerifiedFinding(candidate, Verdict.VERIFIED, Proof(oracle="o", expected="e", observed="o"))

    seen_stages: list[str | None] = []

    def recording_step(http, *, base_url):
        seen_stages.append(http.stage)
        return _finding()

    monkeypatch.setattr(chain, "check_weak_jwt", recording_step)
    monkeypatch.setattr(chain.vehicle_bola, "run", recording_step)
    monkeypatch.setattr(chain, "check_exposed_management_endpoint", recording_step)

    chain.run_chain(StageRecordingHttp(), base_url=BASE)
    assert seen_stages == ["chain-1", "chain-2", "chain-3"]


# --- tag_tool is a safe no-op on a tool that cannot carry a stage -----------------------------

def test_tag_tool_is_a_noop_on_a_tool_without_the_setter():
    tag_tool(object(), "recon")  # must not raise
