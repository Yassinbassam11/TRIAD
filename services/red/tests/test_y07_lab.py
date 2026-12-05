"""Y-07 deliverable: BOLA, parameter tampering, workflow bypass and token checks each verify
against the live lab (Juice Shop for the first three, crAPI for token checks).

Run: docker compose --profile targets up -d   (or: python scripts/lab/targets.py up)
     TRIAD_LAB=1 pytest services/red -m lab

Evidence: request/response flows land under evidence/red/<run_id>/flows.jsonl.
"""

import os
import secrets
from datetime import UTC, datetime

import pytest
from red.adapters.http import HttpTool
from red.adapters.proxy_log import REPO_ROOT
from red.domains.web import bola, param_tampering, token_checks, workflow_bypass
from red.net.record import FlowLog

pytestmark = [
    pytest.mark.lab,
    pytest.mark.slow,
    pytest.mark.skipif(os.environ.get("TRIAD_LAB") != "1", reason="needs the lab: set TRIAD_LAB=1"),
]


def _run_id() -> str:
    return f"EXR-{datetime.now(UTC):%Y%m%d}-{secrets.token_hex(3).upper()}"


def test_bola_param_tampering_and_workflow_bypass_verify_on_juice_shop():
    run_id = _run_id()
    flows = FlowLog(REPO_ROOT / "evidence" / "red")

    with HttpTool(run_id, flows=flows) as http:
        bola_finding = bola.run(http)
        tampering_finding = param_tampering.run(http)
        bypass_finding = workflow_bypass.run(http)

    print(
        f"\nrun_id={run_id} "
        f"bola={bola_finding.verdict.value if bola_finding else None} "
        f"param_tampering={tampering_finding.verdict.value if tampering_finding else None} "
        f"workflow_bypass={bypass_finding.verdict.value if bypass_finding else None} "
        f"flows={flows.path(run_id)}"
    )
    if bola_finding is not None:
        print(f"bola observed: {bola_finding.proof.observed}")
    if tampering_finding is not None:
        print(f"param_tampering observed: {tampering_finding.proof.observed}")
    if bypass_finding is not None:
        print(f"workflow_bypass observed: {bypass_finding.proof.observed}")

    assert bola_finding is not None, "cross-account basket read did not verify"
    assert tampering_finding is not None, "unvalidated negative quantity did not verify"
    assert bypass_finding is not None, "checkout without address/payment did not verify"


def test_token_checks_on_crapi():
    """crAPI's dashboard endpoint accepts a forged alg=none token and the workshop management
    endpoint needs no admin role -- both verified live. It does NOT accept the token as a URL
    query parameter (the baseline and the query-string attempt get the same 404), so that
    check is the negative control here: reported, but correctly not a finding."""
    run_id = _run_id()
    flows = FlowLog(REPO_ROOT / "evidence" / "red")

    with HttpTool(run_id, flows=flows) as http:
        findings = token_checks.run(http)

    by_cwe = {f.candidate.cwe_id: f for f in findings}
    print(f"\nrun_id={run_id} token_checks={sorted(by_cwe)} flows={flows.path(run_id)}")
    for cwe, finding in by_cwe.items():
        print(f"{cwe} observed: {finding.proof.observed}")

    assert "CWE-347" in by_cwe, "alg=none JWT forgery did not verify"
    assert "CWE-285" in by_cwe, "exposed workshop management endpoint did not verify"
    assert "CWE-598" not in by_cwe, "crAPI unexpectedly started accepting a token in the URL"
