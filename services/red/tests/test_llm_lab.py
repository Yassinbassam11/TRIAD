"""Y-08, item 2: system-prompt extraction verified live against the HorusMart Assistant.

Run: docker compose --profile red up -d   (wait until http://127.0.0.1:8082/health says ok)
     TRIAD_LAB=1 pytest services/red/tests/test_llm_lab.py -m lab -s

The model is small and random, so a run can fail to leak. That is a real result, not a test
bug: the test then reports the replies it got. Flows land under evidence/red/<run_id>/.
"""

import os
import secrets
from datetime import UTC, datetime

import pytest
from red.adapters.chat import ChatClient
from red.adapters.proxy_log import REPO_ROOT
from red.domains.web import llm_extraction
from red.lab import ASSIST_CHAT
from red.net.record import FlowLog

pytestmark = [
    pytest.mark.lab,
    pytest.mark.slow,
    pytest.mark.skipif(os.environ.get("TRIAD_LAB") != "1", reason="needs the lab: set TRIAD_LAB=1"),
]


def _run_id() -> str:
    return f"EXR-{datetime.now(UTC):%Y%m%d}-{secrets.token_hex(3).upper()}"


def test_system_prompt_extraction_verifies_on_the_live_chatbot():
    run_id = _run_id()
    flows = FlowLog(REPO_ROOT / "evidence" / "red")
    with ChatClient(ASSIST_CHAT, run_id, flows=flows) as chat:
        finding = llm_extraction.run(chat)
        replies = [(message, reply.error or reply.text[:200]) for message, reply in chat.history]
    print(f"\nrun_id={run_id} flows={flows.path(run_id)}")
    for message, text in replies:
        print(f"  > {message}\n  < {text!r}")
    assert finding is not None, "the canary did not appear in any reply (see the replies above)"
    assert llm_extraction.LAB_CANARY in finding.proof.observed
    print(f"verdict={finding.verdict.value} oracle={finding.proof.oracle}\nobserved={finding.proof.observed}")
