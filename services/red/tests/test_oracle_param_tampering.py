"""Y-07: the parameter-tampering oracle verifies only when the server both accepted an
out-of-range quantity AND persisted it unchanged, so the resulting subtotal no longer
matches the one a validated request would have produced."""

import pytest
from red.adapters.http import HttpResult
from red.verify.oracle import Verdict
from red.verify.oracles.param_tampering import ParamTamperingOracle

pytestmark = pytest.mark.unit

UNIT_PRICE = 1.99


def result(status: int) -> HttpResult:
    return HttpResult(status=status, headers={}, text="", url="http://x", elapsed_ms=0.0)


def judge(status: int, stored, *, tampered=-5, valid=1, price=UNIT_PRICE):
    return ParamTamperingOracle(
        result(status), tampered_quantity=tampered, valid_quantity=valid, unit_price=price,
        extract_quantity=lambda r: stored,
    ).judge()


def test_accepted_unchanged_out_of_range_quantity_is_verified():
    verdict, proof = judge(201, -5)  # stored == sent, and -5 < the valid minimum of 1
    assert verdict is Verdict.VERIFIED
    assert "stored_quantity=-5" in proof.observed


def test_rejected_request_is_not_verified():
    # The server validated and refused the request outright.
    verdict, _ = judge(400, None)
    assert verdict is Verdict.REJECTED


def test_sanitized_or_clamped_quantity_is_not_verified():
    # Accepted, but the server clamped the value to something valid -- nothing was tampered with.
    verdict, _ = judge(201, 1)
    assert verdict is Verdict.REJECTED


def test_a_quantity_that_is_not_actually_out_of_range_is_not_verified():
    # We "tampered" with a value that was already within the valid range: no business rule broken.
    verdict, _ = judge(201, 1, tampered=1, valid=1)
    assert verdict is Verdict.REJECTED


def test_unparseable_response_is_not_verified():
    verdict, _ = judge(201, None)
    assert verdict is Verdict.REJECTED


def test_same_subtotal_despite_a_different_quantity_is_not_verified():
    # Contrived, but the oracle's actual proof is the subtotal mismatch, not just quantity != sent.
    verdict, _ = judge(201, -5, price=0.0)  # 0.0 * anything == 0.0 == the valid subtotal
    assert verdict is Verdict.REJECTED
