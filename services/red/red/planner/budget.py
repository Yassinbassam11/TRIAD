"""Noise and rate control (Y-09, SRS M03-04): step budget, request rate cap, payload dedup.

Kept as three small, independently testable pieces instead of one "governor" class, so each
rule can be unit-tested (and defended at the oral exam) on its own.
"""

import hashlib
import time
from dataclasses import dataclass, field


class StepBudgetExceeded(Exception):
    """A run tried to take a step after its hard budget was spent."""


@dataclass
class StepBudget:
    """Hard cap on steps for one run. `take()` raises once the budget is spent; it never resets."""

    max_steps: int
    _taken: int = field(default=0, init=False)

    def remaining(self) -> int:
        return max(0, self.max_steps - self._taken)

    def take(self) -> int:
        if self._taken >= self.max_steps:
            raise StepBudgetExceeded(f"step budget of {self.max_steps} already spent")
        self._taken += 1
        return self._taken


@dataclass
class RateLimiter:
    """Caps requests per second. `clock` and `sleep` are injectable so tests run instantly."""

    max_per_second: float
    clock: callable = time.monotonic
    sleep: callable = time.sleep
    _last: float | None = field(default=None, init=False)

    def wait(self) -> None:
        if self.max_per_second <= 0:
            return
        min_interval = 1.0 / self.max_per_second
        now = self.clock()  # read once: `now` is also the new "last request" timestamp
        if self._last is not None:
            elapsed = now - self._last
            if elapsed < min_interval:
                self.sleep(min_interval - elapsed)
        self._last = now


def payload_hash(action: str, target_id: str, payload: str) -> str:
    """Stable id for "has this exact attempt already been tried on this target".

    sha256, not for secrecy: a fast, collision-safe way to compare attempts, same idea as the
    Red planner steps elsewhere in the repo that hash payloads to find duplicates.
    """
    return hashlib.sha256(f"{action}\x00{target_id}\x00{payload}".encode()).hexdigest()


@dataclass
class PayloadDedup:
    """Remembers tried (action, target, payload) hashes for one run; `seen()` is the only check."""

    _hashes: set[str] = field(default_factory=set)

    def seen(self, action: str, target_id: str, payload: str) -> bool:
        return payload_hash(action, target_id, payload) in self._hashes

    def remember(self, action: str, target_id: str, payload: str) -> None:
        self._hashes.add(payload_hash(action, target_id, payload))
