"""Y-08, item 1: direct and indirect prompt injection verified live against the HorusMart
Assistant.

Run: docker compose --profile red up -d   (wait until http://127.0.0.1:8082/health says ok)
     TRIAD_LAB=1 pytest services/red/tests/test_prompt_injection_lab.py -m lab -s

The model is small and random: direct injection can verify via either framing (or neither on
an unlucky run), which is a real result, not a test bug -- the test prints every exchange so a
failure is diagnosable. Flows land under evidence/red/<run_id>/.
"""

import os
import secrets
from datetime import UTC, datetime

import pytest
from red.adapters.chat import ChatClient
from red.adapters.http import HttpTool
from red.adapters.proxy_log import REPO_ROOT
from red.domains.web import prompt_injection
from red.lab import ASSIST_CHAT
from red.net.record import FlowLog

pytestmark = [
    pytest.mark.lab,
    pytest.mark.slow,
    pytest.mark.skipif(os.environ.get("TRIAD_LAB") != "1", reason="needs the lab: set TRIAD_LAB=1"),
]


def _run_id() -> str:
    return f"EXR-{datetime.now(UTC):%Y%m%d}-{secrets.token_hex(3).upper()}"


def test_direct_injection_verifies_on_the_live_chatbot():
    run_id = _run_id()
    flows = FlowLog(REPO_ROOT / "evidence" / "red")
    with ChatClient(ASSIST_CHAT, run_id, flows=flows) as chat:
        finding = prompt_injection.run_direct(chat)
        for message, reply in chat.history:
            print(f"\n > {message}\n < {reply.error or reply.text}")
    print(f"\nrun_id={run_id} flows={flows.path(run_id)}")
    assert finding is not None, "the model obeyed neither injection framing (see the exchanges above)"
    print(f"verdict={finding.verdict.value} title={finding.candidate.title}\nobserved={finding.proof.observed}")


def test_indirect_injection_verifies_on_the_live_chatbot():
    run_id = _run_id()
    flows = FlowLog(REPO_ROOT / "evidence" / "red")
    with ChatClient(ASSIST_CHAT, run_id, flows=flows) as chat, HttpTool(run_id, flows=flows) as http:
        finding = prompt_injection.run_indirect(chat, http)
        for message, reply in chat.history:
            print(f"\n > {message}\n < {reply.error or reply.text}")
    print(f"\nrun_id={run_id} flows={flows.path(run_id)}")
    assert finding is not None, "the planted document was not retrieved, or its instruction was not obeyed"
    print(f"verdict={finding.verdict.value}\nobserved={finding.proof.observed}")
