"""Token/latency bookkeeping (Y-10's last step) for the AI FinOps numbers (G-14, task Ganna's).

Records only what `triad_common.llm.LLMResult` already carries (model, latency, attempt
count); the raw text and token counts stay in the LLM client's own logging, this module never
re-reads a response body. G-14 computes the actual cost/token numbers; this module just gives
it per-run totals to read, so Red does not have to re-derive G-14's logic here.
"""

from dataclasses import dataclass, field


@dataclass(frozen=True)
class UsageRecord:
    role: str  # "planner", "triage" or "grc" (triad_common.llm.Role)
    model: str
    latency_s: float
    attempts: int


@dataclass
class UsageLog:
    run_id: str
    _records: list[UsageRecord] = field(default_factory=list)

    def record(self, result, *, role: str) -> None:
        """`result` is an `LLMResult` (or anything with `.model`, `.latency_s`, `.attempts`)."""
        self._records.append(UsageRecord(role, result.model, result.latency_s, result.attempts))

    def records(self) -> list[UsageRecord]:
        return list(self._records)

    def totals(self) -> dict[str, float | int]:
        return {
            "calls": len(self._records),
            "total_latency_s": sum(r.latency_s for r in self._records),
            "total_attempts": sum(r.attempts for r in self._records),
        }
