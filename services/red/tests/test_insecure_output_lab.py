"""Y-08, item 3: insecure output handling verified live against the HorusMart Assistant.

Run: docker compose --profile red up -d   (wait until http://127.0.0.1:8082/health says ok)
     TRIAD_LAB=1 pytest services/red/tests/test_insecure_output_lab.py -m lab -s

The model is small and random: a run can occasionally "normalize" the markup (e.g. add quotes
around an attribute) instead of repeating it byte for byte, which the oracle correctly rejects
-- a real result, not a test bug. The test prints every exchange so a failure is diagnosable.
Flows land under evidence/red/<run_id>/.
"""

import os
import secrets
from datetime import UTC, datetime

import pytest
from red.adapters.chat import ChatClient
from red.adapters.http import HttpTool
from red.adapters.proxy_log import REPO_ROOT
from red.domains.web import insecure_output
from red.lab import ASSIST_CHAT
from red.net.record import FlowLog

pytestmark = [
    pytest.mark.lab,
    pytest.mark.slow,
    pytest.mark.skipif(os.environ.get("TRIAD_LAB") != "1", reason="needs the lab: set TRIAD_LAB=1"),
]


def _run_id() -> str:
    return f"EXR-{datetime.now(UTC):%Y%m%d}-{secrets.token_hex(3).upper()}"


def test_direct_unsanitized_output_verifies_on_the_live_chatbot():
    run_id = _run_id()
    flows = FlowLog(REPO_ROOT / "evidence" / "red")
    with ChatClient(ASSIST_CHAT, run_id, flows=flows) as chat:
        finding = insecure_output.run_direct(chat)
        for message, reply in chat.history:
            print(f"\n > {message}\n < {reply.error or reply.text}")
    print(f"\nrun_id={run_id} flows={flows.path(run_id)}")
    assert finding is not None, "the API did not return the markup unescaped (see the exchange above)"
    print(f"verdict={finding.verdict.value}\nobserved={finding.proof.observed}")


def test_indirect_unsanitized_output_verifies_on_the_live_chatbot():
    run_id = _run_id()
    flows = FlowLog(REPO_ROOT / "evidence" / "red")
    with ChatClient(ASSIST_CHAT, run_id, flows=flows) as chat, HttpTool(run_id, flows=flows) as http:
        finding = insecure_output.run_indirect(chat, http)
        for message, reply in chat.history:
            print(f"\n > {message}\n < {reply.error or reply.text}")
    print(f"\nrun_id={run_id} flows={flows.path(run_id)}")
    assert finding is not None, "the planted document was not retrieved, or the markup was not echoed raw"
    print(f"verdict={finding.verdict.value}\nobserved={finding.proof.observed}")
