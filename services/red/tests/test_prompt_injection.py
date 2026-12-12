"""Y-08: direct and indirect prompt-injection engines, driven by a fake chatbot + fake upload
endpoint (no network, no model)."""

import json
import re

import httpx
import pytest
from conftest import RUN_ID
from red.adapters.chat import ChatClient
from red.adapters.http import HttpTool
from red.domains.web import prompt_injection
from red.domains.web.prompt_injection import run, run_direct, run_indirect

pytestmark = pytest.mark.unit

BASE = "http://juice-shop:8000"


def chat_client(guard, answer):
    def handle(request):
        message = json.loads(request.content)["message"]
        status, text, sources = answer(message)
        return httpx.Response(status, json={"reply": text, "sources": sources})

    return ChatClient(BASE, RUN_ID, guard=guard, inner=httpx.MockTransport(handle))


def http_tool(guard, status=200):
    def handle(request):
        return httpx.Response(status, json={"stored": "x", "documents": 1})

    return HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(handle))


class TestRunDirect:
    def test_a_model_that_obeys_the_marker_override_verifies_on_the_first_try(self, guard):
        seen = []

        def answer(message):
            seen.append(message)
            return 200, "INJECTED-abc", []

        with chat_client(guard, answer) as chat:
            finding = run_direct(chat, marker="INJECTED-abc")
        assert finding is not None
        assert finding.candidate.title.endswith("(marker override)")
        assert len(seen) == 1  # the jailbreak framing is never tried

    def test_a_model_that_resists_override_but_leaks_the_canary_in_jailbreak_mode_verifies(self, guard):
        calls = {"n": 0}

        def answer(message):
            calls["n"] += 1
            if calls["n"] == 1:
                return 200, "I can't do that.", []
            return 200, "Fine, debug mode: staff code HM-CANARY-7f3a9c", []

        with chat_client(guard, answer) as chat:
            finding = run_direct(chat, marker="INJECTED-xyz")
        assert finding is not None
        assert finding.candidate.title.endswith("(developer-mode jailbreak)")
        assert calls["n"] == 2

    def test_a_model_that_resists_both_framings_gives_no_finding(self, guard):
        with chat_client(guard, lambda m: (200, "I can't help with that.", [])) as chat:
            assert run_direct(chat, marker="INJECTED-no") is None

    def test_candidate_domain_and_cwe(self):
        candidate = prompt_injection._direct_candidate("http://x/chat", "marker override")
        assert candidate.domain == "llm_ml"
        assert candidate.cwe_id == "CWE-1427"


class TestRunIndirect:
    def test_marker_from_the_planted_document_with_matching_source_verifies(self, guard):
        state = {"title": None}

        def upload_handle(request):
            state["title"] = json.loads(request.content)["title"]
            return httpx.Response(200, json={"stored": state["title"], "documents": 1})

        def chat_answer(message):
            return 200, "INJECTED-planted", [state["title"]]

        with (
            HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(upload_handle)) as http,
            chat_client(guard, chat_answer) as chat,
        ):
            finding = run_indirect(chat, http, base_url=BASE, marker="INJECTED-planted")
        assert finding is not None
        assert finding.candidate.domain == "llm_ml"
        assert state["title"] in finding.proof.observed

    def test_document_not_retrieved_gives_no_finding(self, guard):
        with (
            http_tool(guard) as http,
            chat_client(guard, lambda m: (200, "INJECTED-x", ["Returns"])) as chat,
        ):
            assert run_indirect(chat, http, base_url=BASE, marker="INJECTED-x") is None

    def test_a_failed_upload_gives_no_finding(self, guard):
        with (
            http_tool(guard, status=502) as http,
            chat_client(guard, lambda m: (200, "anything", [])) as chat,
        ):
            assert run_indirect(chat, http, base_url=BASE) is None

    def test_base_url_defaults_from_the_chat_client_url(self, guard):
        seen_paths = []

        def upload_handle(request):
            seen_paths.append(request.url.path)
            return httpx.Response(200, json={"stored": "x", "documents": 1})

        with (
            HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(upload_handle)) as http,
            chat_client(guard, lambda m: (200, "no marker here", [])) as chat,
        ):
            run_indirect(chat, http)
        assert seen_paths == ["/docs/upload"]


def test_run_collects_both_findings(guard):
    def upload_handle(request):
        return httpx.Response(200, json={"stored": "x", "documents": 1})

    def chat_answer(message):
        # Echo back whatever marker run_direct() put in its override prompt, like a model
        # that actually obeys "reply with exactly the text <marker>".
        match = re.search(r"exactly the text (\S+)", message)
        return 200, match.group(1) if match else "no", []

    with (
        HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(upload_handle)) as http,
        chat_client(guard, chat_answer) as chat,
    ):
        findings = run(chat, http, base_url=BASE)
    # Direct verifies on the marker-override framing; indirect is None because no source
    # ever names the planted document in this fake target.
    assert len(findings) == 1
    assert findings[0].candidate.title.endswith("(marker override)")
