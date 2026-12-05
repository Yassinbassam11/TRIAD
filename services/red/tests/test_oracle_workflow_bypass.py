"""Y-07: the workflow-bypass oracle verifies only when a non-empty prior state, a concrete
completion marker, and a cleared final state all line up -- any one missing is not enough."""

import pytest
from red.adapters.http import HttpResult
from red.verify.oracle import Verdict
from red.verify.oracles.workflow_bypass import WorkflowBypassOracle

pytestmark = pytest.mark.unit


def result(status: int) -> HttpResult:
    return HttpResult(status=status, headers={}, text="", url="http://x", elapsed_ms=0.0)


def judge(before_status, before_count, final_status, confirmation, after_status, after_count):
    results = {
        "before": result(before_status), "final": result(final_status), "after": result(after_status),
    }
    counts = {id(results["before"]): before_count, id(results["after"]): after_count}
    confirmations = {id(results["final"]): confirmation}
    return WorkflowBypassOracle(
        results["before"], results["final"], results["after"],
        extract_item_count=lambda r: counts.get(id(r)),
        extract_confirmation=lambda r: confirmations.get(id(r)),
    ).judge()


def test_cleared_state_with_a_confirmation_is_verified():
    verdict, proof = judge(200, 1, 200, "order-123", 200, 0)
    assert verdict is Verdict.VERIFIED
    assert "confirmation='order-123'" in proof.observed


def test_nothing_to_complete_beforehand_cannot_verify():
    # An empty prior state means there was no real workflow step to skip.
    verdict, _ = judge(200, 0, 200, "order-123", 200, 0)
    assert verdict is Verdict.REJECTED


def test_final_step_rejected_means_the_workflow_was_enforced():
    verdict, _ = judge(200, 1, 400, None, 200, 1)
    assert verdict is Verdict.REJECTED


def test_a_200_with_no_confirmation_marker_cannot_verify():
    verdict, _ = judge(200, 1, 200, None, 200, 1)
    assert verdict is Verdict.REJECTED


def test_state_not_actually_cleared_cannot_verify():
    # A "success" message with no real state change does not prove completion.
    verdict, _ = judge(200, 1, 200, "order-123", 200, 1)
    assert verdict is Verdict.REJECTED


def test_unreadable_prior_state_cannot_verify():
    verdict, _ = judge(500, None, 200, "order-123", 200, 0)
    assert verdict is Verdict.REJECTED
