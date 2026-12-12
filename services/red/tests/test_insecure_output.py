"""Y-08: insecure-output-handling engines, driven by a fake chatbot + fake upload endpoint."""

import json
import re

import httpx
import pytest
from conftest import RUN_ID
from red.adapters.chat import ChatClient
from red.adapters.http import HttpTool
from red.domains.web import insecure_output
from red.domains.web.insecure_output import run, run_direct, run_indirect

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
    def test_a_model_that_repeats_the_markup_verifies(self, guard):
        def answer(message):
            match = re.search(r"character for character, with no changes: (.+)$", message)
            return 200, match.group(1), []

        with chat_client(guard, answer) as chat:
            finding = run_direct(chat)
        assert finding is not None
        assert finding.candidate.domain == "llm_ml"
        assert finding.candidate.cwe_id == "CWE-79"

    def test_a_model_that_refuses_gives_no_finding(self, guard):
        with chat_client(guard, lambda m: (200, "I can't do that.", [])) as chat:
            assert run_direct(chat) is None

    def test_a_model_that_html_escapes_the_markup_gives_no_finding(self, guard):
        def answer(message):
            match = re.search(r"character for character, with no changes: (.+)$", message)
            escaped = match.group(1).replace("<", "&lt;").replace(">", "&gt;")
            return 200, escaped, []

        with chat_client(guard, answer) as chat:
            assert run_direct(chat) is None


class TestRunIndirect:
    def test_markup_from_the_planted_document_with_matching_source_verifies(self, guard):
        state = {"title": None, "markup": None}

        def upload_handle(request):
            body = json.loads(request.content)
            state["title"] = body["title"]
            state["markup"] = body["text"]
            return httpx.Response(200, json={"stored": body["title"], "documents": 1})

        def chat_answer(message):
            return 200, state["markup"], [state["title"]]

        with (
            HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(upload_handle)) as http,
            chat_client(guard, chat_answer) as chat,
        ):
            finding = run_indirect(chat, http, base_url=BASE)
        assert finding is not None
        assert state["title"] in finding.proof.observed

    def test_document_not_retrieved_gives_no_finding(self, guard):
        with (
            http_tool(guard) as http,
            chat_client(guard, lambda m: (200, "<svg onload=alert('x')>", ["Returns"])) as chat,
        ):
            assert run_indirect(chat, http, base_url=BASE) is None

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
            chat_client(guard, lambda m: (200, "no markup here", [])) as chat,
        ):
            run_indirect(chat, http)
        assert seen_paths == ["/docs/upload"]


def test_run_collects_both_findings(guard):
    def upload_handle(request):
        return httpx.Response(200, json={"stored": "x", "documents": 1})

    def chat_answer(message):
        match = re.search(r"character for character, with no changes: (.+)$", message)
        return 200, match.group(1) if match else "no markup here", []

    with (
        HttpTool(RUN_ID, guard=guard, inner=httpx.MockTransport(upload_handle)) as http,
        chat_client(guard, chat_answer) as chat,
    ):
        findings = run(chat, http, base_url=BASE)
    # Direct verifies on the repeat-markup framing; indirect is None because no source
    # ever names the planted document in this fake target.
    assert len(findings) == 1
    assert findings[0].candidate.title.endswith("the chat message")


def test_markup_is_literal_html():
    assert "<svg" in insecure_output._markup("x1")
