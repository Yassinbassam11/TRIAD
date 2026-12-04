"""Y-06: boolean-difference and timing oracles (the SQLi proofs)."""

import pytest
from red.adapters.http import HttpResult
from red.verify.oracle import Verdict
from red.verify.oracles.boolean_diff import BooleanDiffOracle
from red.verify.oracles.timing import TimingOracle

pytestmark = pytest.mark.unit


def result(status: int, text: str = "") -> HttpResult:
    return HttpResult(status=status, headers={}, text=text, url="http://127.0.0.1:8080/x", elapsed_ms=1.0)


def test_boolean_diff_verifies_when_the_two_responses_differ():
    verdict, _ = BooleanDiffOracle(result(200, "a" * 200), result(401, "nope")).judge()
    assert verdict is Verdict.VERIFIED


def test_boolean_diff_rejects_when_the_responses_match():
    same = result(200, "same body")
    verdict, _ = BooleanDiffOracle(same, same).judge()
    assert verdict is Verdict.REJECTED


def test_timing_verifies_on_a_clear_gap():
    verdict, _ = TimingOracle([10, 12, 11], [2010, 2015, 2008], delay_ms=2000).judge()
    assert verdict is Verdict.VERIFIED


def test_timing_rejects_mere_jitter():
    verdict, _ = TimingOracle([10, 12, 11], [20, 25, 18], delay_ms=2000).judge()
    assert verdict is Verdict.REJECTED


def test_timing_is_inconclusive_without_enough_samples():
    verdict, _ = TimingOracle([10], [2000], delay_ms=2000).judge()
    assert verdict is Verdict.INCONCLUSIVE
