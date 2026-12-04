"""Boolean-difference oracle (Y-06): the primary proof for blind SQL injection.

The engine sends two requests that are identical except for a condition it controls: one
always true, one always false. If the only thing that changed flips a stable signal of the
response, the input reaches the query logic -- that is the textbook definition of a confirmed
blind boolean injection. If the two responses look the same, nothing is proven.

The default signal is (status, body length bucketed to 50 bytes); bucketing absorbs small
noise such as a CSRF token. An engine can pass its own signal (e.g. "an auth token appeared").
"""

from collections.abc import Callable

from red.adapters.http import HttpResult
from red.verify.oracle import Oracle, Proof, Verdict

Signal = Callable[[HttpResult], object]


def default_signal(result: HttpResult) -> object:
    return result.status, len(result.text) // 50


class BooleanDiffOracle(Oracle):
    name = "boolean_diff"

    def __init__(
        self, true_result: HttpResult, false_result: HttpResult, *,
        signal: Signal = default_signal, requests: list[dict] | None = None,
    ) -> None:
        self._true = true_result
        self._false = false_result
        self._signal = signal
        self._requests = requests or []

    def judge(self) -> tuple[Verdict, Proof]:
        true_signal = self._signal(self._true)
        false_signal = self._signal(self._false)
        expected = "the true-condition and false-condition responses differ on a stable signal"
        observed = f"true={true_signal!r} false={false_signal!r}"
        verdict = Verdict.VERIFIED if true_signal != false_signal else Verdict.REJECTED
        return verdict, Proof(self.name, expected, observed, self._requests)
