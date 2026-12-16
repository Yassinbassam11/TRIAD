"""Unit test for the Y-13 export script's `run()`: no network, no lab, no real key.

The chain and the reporter are both faked here (each already has its own tests:
test_chain_leaked_token_bola_admin.py, test_sender.py). This test is only about the script's own wiring:
does it compute a stable finding_id, call the reporter with the chain's finding, and print what the task
asks for without printing the key.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))
import export_chain_to_grc as export_script  # noqa: E402
from red.domains.web import chain_leaked_token_bola_admin as chain  # noqa: E402
from red.report.sender import SendResult  # noqa: E402
from red.verify.oracle import Candidate, Proof, Verdict, VerifiedFinding  # noqa: E402

pytestmark = pytest.mark.unit

RUN_ID = "EXR-20261215-001"
FINDING_SCHEMA = Path(__file__).resolve().parents[3] / "contracts" / "schemas" / "finding.schema.json"


def _verified_chain_result():
    candidate = Candidate(domain="business_logic", title="t", cwe_id="CWE-285",
                          stride_category="Tampering", mitre_technique_id="T1190", target="x")
    proof = Proof(oracle="chain_all_steps_verified", expected="each step verifies", observed="3 steps verified",
                  requests=[{"method": "GET", "url": "/workshop/api/management/users/all"}])  # GRC needs at least one
    finding = VerifiedFinding(candidate, Verdict.VERIFIED, proof)
    steps = [
        chain.ChainStep(1, "mobile_api", "forge a token", "jwt_alg_none_accepted", "verified"),
        chain.ChainStep(2, "business_logic", "read another vehicle", "bola_owner_marker", "verified"),
        chain.ChainStep(3, "business_logic", "call the admin endpoint", "exposed_management_endpoint", "verified"),
    ]
    return chain.ChainResult(finding, steps)


class FakeReporter:
    """Stands in for red.report.sender.Reporter: records its call, answers one canned SendResult."""

    def __init__(self, status="accepted", send_to_blue_seen=None):
        self.sent = None
        self.status = status
        self._send_to_blue_seen = send_to_blue_seen if send_to_blue_seen is not None else []

    def send_finding(self, finding, *, send_to_blue=True):
        self.sent = finding
        self._send_to_blue_seen.append(send_to_blue)
        return [SendResult("grc", 202, True, body={"status": self.status})]


def test_run_sends_the_chain_finding_and_reports_accepted(monkeypatch, capsys):
    monkeypatch.setattr(chain, "run_chain", lambda http, *, base_url: _verified_chain_result())
    monkeypatch.setenv("RED_API_KEY", "")  # a fake reporter is injected, so no key is needed and none is read
    fake = FakeReporter(status="accepted")

    code = export_script.run(["--run-id", RUN_ID], http=object(), reporter=fake)

    assert code == 0
    assert fake.sent["finding_id"] == f"FND-{RUN_ID}-001"
    assert fake.sent["chain"]["chain_id"] == chain.CHAIN_ID
    assert len(fake.sent["chain_steps"]) == 3
    Draft202012Validator(json.loads(FINDING_SCHEMA.read_text(encoding="utf-8"))).validate(fake.sent)
    assert fake._send_to_blue_seen == [False]  # --send-to-blue was not given

    out = capsys.readouterr().out
    assert f"run_id={RUN_ID}" in out
    assert f"finding_id=FND-{RUN_ID}-001" in out
    assert "chain_steps=3" in out
    assert "grc_status=202 grc_outcome=accepted" in out


def test_run_reports_duplicate_on_a_re_run_with_the_same_run_id(monkeypatch, capsys):
    monkeypatch.setattr(chain, "run_chain", lambda http, *, base_url: _verified_chain_result())
    fake = FakeReporter(status="duplicate")

    code = export_script.run(["--run-id", RUN_ID], http=object(), reporter=fake)

    assert code == 0
    assert "grc_outcome=duplicate" in capsys.readouterr().out


def test_send_to_blue_flag_is_passed_through(monkeypatch):
    monkeypatch.setattr(chain, "run_chain", lambda http, *, base_url: _verified_chain_result())
    fake = FakeReporter()

    export_script.run(["--run-id", RUN_ID, "--send-to-blue"], http=object(), reporter=fake)

    assert fake._send_to_blue_seen == [True]


def test_an_unverified_chain_sends_nothing(monkeypatch):
    monkeypatch.setattr(chain, "run_chain", lambda http, *, base_url: chain.ChainResult(None, []))
    fake = FakeReporter()

    code = export_script.run(["--run-id", RUN_ID], http=object(), reporter=fake)

    assert code == 1
    assert fake.sent is None


def test_no_red_api_key_and_no_injected_reporter_stops_before_any_network_call(monkeypatch, capsys):
    monkeypatch.delenv("RED_API_KEY", raising=False)
    monkeypatch.setattr(export_script, "load_dotenv", lambda path: None)  # the repo's real .env may set one
    monkeypatch.setattr(chain, "run_chain",
                        lambda http, *, base_url: pytest.fail("the chain must not run before the key is checked"))

    code = export_script.run(["--run-id", RUN_ID], http=object())

    assert code == 1
    assert "RED_API_KEY" in capsys.readouterr().err


def test_output_never_contains_the_key(monkeypatch, capsys):
    monkeypatch.setattr(chain, "run_chain", lambda http, *, base_url: _verified_chain_result())
    monkeypatch.setenv("RED_API_KEY", "a-real-looking-secret-key")
    fake = FakeReporter()

    export_script.run(["--run-id", RUN_ID], http=object(), reporter=fake)

    captured = capsys.readouterr()
    assert "a-real-looking-secret-key" not in captured.out and "a-real-looking-secret-key" not in captured.err
