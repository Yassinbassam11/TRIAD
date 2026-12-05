"""Workflow bypass oracle (Y-07): did skipping a required step still reach the final,
"completed" state?

A 200 from the final step alone is not proof -- it could be a no-op that changes nothing. The
proof is a real state transition: the resource held something beforehand (so there was
something to complete), the final step reports a concrete completion marker (not just a
status code), and the resource is cleared afterward -- exactly the final state a correctly
completed workflow would reach, even though a required prior step was never performed.
Any one of those missing means the bypass was not actually proven.
"""

from collections.abc import Callable

from red.adapters.http import HttpResult
from red.verify.oracle import Oracle, Proof, Verdict

ExtractCount = Callable[[HttpResult], object]
ExtractConfirmation = Callable[[HttpResult], object]


class WorkflowBypassOracle(Oracle):
    name = "workflow_bypass_final_state"

    def __init__(
        self, before: HttpResult, final_step: HttpResult, after: HttpResult, *,
        extract_item_count: ExtractCount, extract_confirmation: ExtractConfirmation,
        requests: list[dict] | None = None,
    ) -> None:
        self._before = before
        self._final = final_step
        self._after = after
        self._count = extract_item_count
        self._confirm = extract_confirmation
        self._requests = requests or []

    def judge(self) -> tuple[Verdict, Proof]:
        before_count = self._count(self._before) if self._before.status == 200 else None
        confirmation = self._confirm(self._final) if self._final.status == 200 else None
        after_count = self._count(self._after) if self._after.status == 200 else None
        expected = (
            "a non-empty prior state, a concrete completion marker on the skipped-step "
            "attempt, and the prior state cleared afterward -- the same final state a "
            "correctly completed workflow would reach"
        )
        observed = (
            f"before: status={self._before.status} items={before_count!r}; "
            f"final_step: status={self._final.status} confirmation={confirmation!r}; "
            f"after: status={self._after.status} items={after_count!r}"
        )
        proven = (
            isinstance(before_count, int) and before_count > 0
            and confirmation is not None
            and after_count == 0
        )
        verdict = Verdict.VERIFIED if proven else Verdict.REJECTED
        return verdict, Proof(self.name, expected, observed, self._requests)
