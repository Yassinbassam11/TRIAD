import pytest
from red.planner.budget import PayloadDedup, RateLimiter, StepBudget, StepBudgetExceeded, payload_hash

pytestmark = pytest.mark.unit


def test_step_budget_allows_up_to_its_max():
    budget = StepBudget(max_steps=2)
    assert budget.remaining() == 2
    assert budget.take() == 1
    assert budget.remaining() == 1
    assert budget.take() == 2
    assert budget.remaining() == 0


def test_step_budget_raises_once_spent():
    budget = StepBudget(max_steps=1)
    budget.take()
    with pytest.raises(StepBudgetExceeded):
        budget.take()


def test_payload_hash_is_stable_and_order_sensitive():
    assert payload_hash("a", "t1", "p") == payload_hash("a", "t1", "p")
    assert payload_hash("a", "t1", "p") != payload_hash("b", "t1", "p")
    assert payload_hash("a", "t1", "p") != payload_hash("a", "t2", "p")


def test_payload_dedup_remembers_exact_attempts():
    dedup = PayloadDedup()
    assert not dedup.seen("xss", "AST-1", "<script>1</script>")
    dedup.remember("xss", "AST-1", "<script>1</script>")
    assert dedup.seen("xss", "AST-1", "<script>1</script>")
    assert not dedup.seen("xss", "AST-1", "<script>2</script>")  # a different payload is not a duplicate


def test_rate_limiter_does_not_wait_before_the_first_request():
    calls = []
    limiter = RateLimiter(max_per_second=1, clock=lambda: 0.0, sleep=calls.append)
    limiter.wait()
    assert calls == []


def test_rate_limiter_waits_the_remaining_interval():
    clock = iter([0.0, 0.2])  # first call at t=0, second call 0.2s later
    calls = []
    limiter = RateLimiter(max_per_second=1, clock=lambda: next(clock), sleep=calls.append)
    limiter.wait()
    limiter.wait()
    assert calls == [pytest.approx(0.8)]  # needed 1.0s between requests, only 0.2s passed


def test_rate_limiter_zero_means_unlimited():
    calls = []
    limiter = RateLimiter(max_per_second=0, clock=lambda: 0.0, sleep=calls.append)
    limiter.wait()
    limiter.wait()
    assert calls == []
