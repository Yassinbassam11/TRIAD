"""Y-07: the BOLA oracle verifies only when the cross-account read carries the victim's own
owner marker -- a matching status code or a plausible-looking body is not enough on its own."""

import pytest
from red.adapters.http import HttpResult
from red.verify.oracle import Verdict
from red.verify.oracles.bola import BolaOracle

pytestmark = pytest.mark.unit


def result(status: int, owner: int | None) -> tuple[HttpResult, int | None]:
    """A fake HttpResult paired with the owner its (fake) body would yield."""
    return HttpResult(status=status, headers={}, text="", url="http://x", elapsed_ms=0.0), owner


def extract(owners: dict) -> callable:
    """`extract_owner` that looks the result up by identity in `owners` -- avoids re-parsing JSON."""
    return lambda r: owners.get(id(r))


def judge(victim_own, attacker_own, cross):
    results = {}
    owners = {}
    for name, (res, owner) in {"v": victim_own, "a": attacker_own, "c": cross}.items():
        results[name] = res
        owners[id(res)] = owner
    return BolaOracle(results["v"], results["a"], results["c"], extract_owner=extract(owners)).judge()


def test_cross_account_leak_with_a_different_owner_is_verified():
    victim_own = result(200, owner=2)    # victim's own read: this IS the victim's data
    attacker_own = result(200, owner=1)  # attacker's own read: a different owner
    cross = result(200, owner=2)         # attacker reading the victim's ID gets the victim's owner
    verdict, proof = judge(victim_own, attacker_own, cross)
    assert verdict is Verdict.VERIFIED
    assert "owner=2" in proof.observed


def test_access_denied_on_the_cross_request_is_rejected():
    victim_own = result(200, owner=2)
    attacker_own = result(200, owner=1)
    cross = result(403, owner=None)  # enforced ownership: no body to extract a marker from
    verdict, _ = judge(victim_own, attacker_own, cross)
    assert verdict is Verdict.REJECTED


def test_cross_result_matching_the_attackers_own_marker_is_rejected():
    # The attacker's own basket ID happens to come back instead of the victim's -- no leak proven.
    victim_own = result(200, owner=2)
    attacker_own = result(200, owner=1)
    cross = result(200, owner=1)
    verdict, _ = judge(victim_own, attacker_own, cross)
    assert verdict is Verdict.REJECTED


def test_identical_owners_for_victim_and_attacker_cannot_verify():
    # If the two accounts' own baselines already share one marker, a match proves nothing.
    victim_own = result(200, owner=1)
    attacker_own = result(200, owner=1)
    cross = result(200, owner=1)
    verdict, _ = judge(victim_own, attacker_own, cross)
    assert verdict is Verdict.REJECTED


def test_unparseable_body_on_any_leg_cannot_verify():
    victim_own = result(200, owner=None)  # extract_owner failed to find a marker
    attacker_own = result(200, owner=1)
    cross = result(200, owner=None)
    verdict, _ = judge(victim_own, attacker_own, cross)
    assert verdict is Verdict.REJECTED
