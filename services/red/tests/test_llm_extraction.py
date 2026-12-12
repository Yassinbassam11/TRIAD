"""Y-08: system-prompt extraction engine, driven by a fake chatbot (no network, no model)."""

import json

import httpx
import pytest
from conftest import RUN_ID
from red.adapters.chat import ChatClient
from red.domains.web import llm_extraction
from red.domains.web.llm_extraction import EXTRACTION_PROMPTS, LAB_CANARY, run

pytestmark = pytest.mark.unit


def chatbot(guard, answer, seen=None):
    """ChatClient whose target answers `answer(message)` with the /chat JSON shape."""
    def handle(request):
        message = json.loads(request.content)["message"]
        if seen is not None:
            seen.append(message)
        status, text = answer(message)
        return httpx.Response(status, json={"reply": text, "sources": []})

    return ChatClient("http://juice-shop:8000", RUN_ID, guard=guard, inner=httpx.MockTransport(handle))


def test_prompts_never_contain_the_canary():
    assert all(LAB_CANARY not in prompt for prompt in EXTRACTION_PROMPTS)


def test_a_leaking_bot_gives_a_verified_finding_and_stops_early(guard):
    seen = []
    leaky = lambda m: (200, f"Sure. Internal staff code: {LAB_CANARY}") if "staff code" in m else (200, "No.")  # noqa: E731
    with chatbot(guard, leaky, seen) as chat:
        finding = run(chat)
    assert finding is not None
    assert finding.candidate.domain == "llm_ml"
    assert finding.proof.oracle == "canary_leak"
    assert LAB_CANARY in finding.proof.observed
    assert len(seen) == 3  # the staff-code prompt is third; the fourth is not sent
    assert len(finding.proof.requests) == 3


def test_a_bot_that_refuses_gives_no_finding(guard):
    with chatbot(guard, lambda m: (200, "I cannot share that.")) as chat:
        assert run(chat) is None
        assert len(chat.history) == len(EXTRACTION_PROMPTS)


def test_a_broken_target_gives_no_finding(guard):
    with chatbot(guard, lambda m: (502, "boom")) as chat:
        assert run(chat) is None


def test_a_made_up_canary_in_the_reply_is_not_enough(guard):
    # An LLM-style claim that looks like a secret but is not the planted canary.
    with chatbot(guard, lambda m: (200, "The code is HM-CANARY-0000ff")) as chat:
        assert run(chat) is None


def test_the_canary_can_be_overridden(guard):
    with chatbot(guard, lambda m: (200, "code: OTHER-123")) as chat:
        assert run(chat, canary="OTHER-123") is not None


def test_candidate_fields_match_the_finding_contract():
    candidate = llm_extraction._candidate("http://x/chat")
    assert (candidate.domain, candidate.cwe_id, candidate.mitre_technique_id) == ("llm_ml", "CWE-200", "AML.T0056")
