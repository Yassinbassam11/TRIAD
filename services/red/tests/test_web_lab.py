"""Y-06 deliverable: each web attack has a working verifier on the live Juice Shop.

Run: docker compose --profile red up -d   (wait for oob-listener healthy)
     TRIAD_LAB=1 pytest services/red -m lab

Evidence: request/response flows land under evidence/red/<run_id>/flows.jsonl, and the
listener hits show in `docker compose logs oob-listener`.
"""

import asyncio
import os
import secrets
from datetime import UTC, datetime

import pytest
from red.adapters.http import HttpTool
from red.adapters.proxy_log import REPO_ROOT
from red.domains.web import clickjacking, cors, session, sqli_blind, ssrf_oob, xss_callback
from red.lab import CRAPI
from red.net.record import FlowLog

pytestmark = [
    pytest.mark.lab,
    pytest.mark.slow,
    pytest.mark.skipif(os.environ.get("TRIAD_LAB") != "1", reason="needs the lab: set TRIAD_LAB=1"),
]


def _run_id() -> str:
    return f"EXR-{datetime.now(UTC):%Y%m%d}-{secrets.token_hex(3).upper()}"


def test_web_attacks_verify_on_juice_shop():
    run_id = _run_id()
    flows = FlowLog(REPO_ROOT / "evidence" / "red")

    with HttpTool(run_id, flows=flows) as http:
        sqli = sqli_blind.run(http)
        ssrf = ssrf_oob.run(http)   # registers + logs in before setting the profile image URL
    xss = asyncio.run(xss_callback.run(run_id, flows=flows))

    assert sqli is not None, "login SQLi did not verify"
    assert ssrf is not None, "SSRF callback did not fire (confirm the image-URL endpoint/auth)"
    assert xss is not None, "reflected XSS did not call back"
    print(
        f"\nrun_id={run_id} sqli={sqli.verdict.value} ssrf={ssrf.verdict.value} "
        f"xss={xss.verdict.value} flows={flows.path(run_id)}"
    )


def test_header_and_session_checks_on_the_lab():
    """Juice Shop is the negative control for CORS/framing/fixation; crAPI's front page is the
    live clickjacking positive; Juice Shop's own JWT is the live session-hijacking positive --
    its login token is fully reusable from a second client that never logs in."""
    run_id = _run_id()
    flows = FlowLog(REPO_ROOT / "evidence" / "red")

    def new_http():
        return HttpTool(run_id, flows=flows)

    with new_http() as http:
        juice_cors = cors.run(http)
        juice_framing = clickjacking.run(http)
        crapi_framing = clickjacking.run(http, base_url=CRAPI)
    juice_fixation = session.run(new_http)
    juice_hijack = session.run_hijack(new_http)

    assert juice_cors is None, "Juice Shop sends '*' without credentials: must not verify"
    assert juice_framing is None, "Juice Shop sends X-Frame-Options SAMEORIGIN: must not verify"
    assert juice_fixation is None, "Juice Shop sets no pre-login session cookie: must not verify"
    assert crapi_framing is not None, "crAPI front page has no framing headers: should verify"
    assert juice_hijack is not None, "Juice Shop's own JWT should be fully reusable from another client"
    print(f"\nrun_id={run_id} crapi_clickjacking={crapi_framing.verdict.value} flows={flows.path(run_id)}")
    print(f"observed: {crapi_framing.proof.observed}")
    print(f"juice_hijack={juice_hijack.verdict.value} observed: {juice_hijack.proof.observed}")
