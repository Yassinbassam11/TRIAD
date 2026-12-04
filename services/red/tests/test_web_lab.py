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
from red.domains.web import sqli_blind, ssrf_oob, xss_callback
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
