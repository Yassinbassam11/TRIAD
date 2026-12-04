"""Timing oracle (Y-06): a *corroborating* signal for blind SQL injection, never the only one.

A sleep payload (e.g. `SLEEP(2)`) should make the response measurably slower than a baseline.
We compare medians of several samples each and require the gap to clear a fraction of the
injected delay, so ordinary jitter does not pass. Timing is easy to fool with network noise,
so the SQLi engine only ever uses this to strengthen a verdict the boolean oracle already
reached -- see `domains/web/sqli_blind.py`.
"""

from statistics import median

from red.verify.oracle import Oracle, Proof, Verdict


class TimingOracle(Oracle):
    name = "timing"

    def __init__(
        self, baseline_ms: list[float], injected_ms: list[float], *,
        delay_ms: float, margin: float = 0.6, requests: list[dict] | None = None,
    ) -> None:
        self._baseline = list(baseline_ms)
        self._injected = list(injected_ms)
        self._delay_ms = delay_ms
        self._margin = margin
        self._requests = requests or []

    def judge(self) -> tuple[Verdict, Proof]:
        threshold = self._delay_ms * self._margin
        expected = f"sleep payload adds at least {threshold:.0f} ms to the median response time"
        if len(self._baseline) < 2 or len(self._injected) < 2:
            return Verdict.INCONCLUSIVE, Proof(self.name, expected, "not enough samples", self._requests)
        base, inj = median(self._baseline), median(self._injected)
        observed = f"baseline_median={base:.0f}ms injected_median={inj:.0f}ms"
        verdict = Verdict.VERIFIED if inj - base >= threshold else Verdict.REJECTED
        return verdict, Proof(self.name, expected, observed, self._requests)
