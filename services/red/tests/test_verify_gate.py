"""Y-06 acceptance: the export gate keeps a verified finding and rejects a fake one."""

import logging

import pytest
from red.verify.export_gate import keep
from red.verify.oracle import Candidate, Proof, Verdict, VerifiedFinding

pytestmark = pytest.mark.unit

CANDIDATE = Candidate(
    domain="web_session", title="Reflected XSS in search", cwe_id="CWE-79",
    stride_category="Tampering", mitre_technique_id="T1059", target="http://127.0.0.1:8080/#/search",
)


def _proof(observed: str) -> Proof:
    return Proof(oracle="fake", expected="a callback hit", observed=observed)


def test_verified_candidate_becomes_a_finding():
    finding = keep(CANDIDATE, Verdict.VERIFIED, _proof("listener hit for token t123"))
    assert isinstance(finding, VerifiedFinding)
    assert finding.candidate is CANDIDATE
    assert finding.verdict is Verdict.VERIFIED


@pytest.mark.parametrize("verdict", [Verdict.REJECTED, Verdict.INCONCLUSIVE])
def test_unverified_candidate_is_dropped(verdict):
    # A finding the oracle did not prove -- e.g. an LLM only claimed it -- never exports.
    assert keep(CANDIDATE, verdict, _proof("no listener hit")) is None


def test_a_drop_is_logged_with_its_reason(caplog):
    with caplog.at_level(logging.INFO):
        keep(CANDIDATE, Verdict.REJECTED, _proof("no listener hit"))
    assert any("finding_dropped" in record.message for record in caplog.records)
