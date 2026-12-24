"""AI planner orchestrator (Y-09).

"The AI proposes; deterministic code decides" (CLAUDE.md), applied literally here:

- The allowed actions and the known target ids are built from `actions.py` and the ordered
  asset profiles (`targeting.py`), **in code**. They are passed to the LLM only as a JSON
  schema `enum` (never read back from the LLM, config or `.env`).
- `Planner._decide()` checks the LLM's choice against those same code-built lists again,
  itself, before anything runs. A choice outside either list is logged and refused: the
  matching attack is never called. This holds even if the LLM client's own schema check is
  ever bypassed or weakened, and it is what the Y-09 unit test exercises directly.
- Everything the LLM actually sees is a short summary (OQ-02): the ordered target list with
  only id/hostname/tier/regulated, the action names and one-line descriptions, and the
  session's short summary (`session.py`) — never a raw HTTP response body.

Usage metering (2026-12-24, AI FinOps for the CNC 418 report): `_ask_llm()` wraps its one
`complete_json()` call in `triad_common.llm_usage.llm_context(run_id=self.run_id,
module="red")`. `LLMClient` already meters every attempt (tokens, latency, model) to
`LLM_USAGE_LOG` regardless -- that part needed no change -- but without an active
`llm_context`, the record carries no `run_id`, so a planner run's own calls could not be
picked out of the shared per-service file. This is the only change: it labels calls that were
already being metered, using the exact format/machinery `libs/triad_common/llm_usage.py`
(G-14) already defines for Blue and GRC. See docs/evidence/red/2026-12-24_finops.md.
"""

import logging
from dataclasses import dataclass
from typing import Any, Protocol

from red import attack_stage
from red.adapters.http import HttpTool
from red.planner.actions import ActionSpec
from red.planner.budget import PayloadDedup, RateLimiter, StepBudget, StepBudgetExceeded
from red.planner.session import Session, SessionStore
from red.planner.targeting import RankedTarget, order_targets
from triad_common.llm_usage import llm_context

logger = logging.getLogger(__name__)


class LLMLike(Protocol):
    def complete_json(
        self, *, system: str, user: str, schema: dict[str, Any], data_class: str, role: str,
    ) -> Any: ...  # returns an object with a `.data` dict; see triad_common.llm.LLMResult


class HttpToolFactory(Protocol):
    def __call__(self, run_id: str) -> HttpTool: ...


@dataclass(frozen=True)
class StepResult:
    executed: bool
    action: str | None
    target_id: str | None
    reasoning: str | None
    finding: Any | None  # VerifiedFinding | None when executed
    reason: str | None = None  # why it was not executed, when executed is False


def _planner_schema(action_names: list[str], target_ids: list[str]) -> dict[str, Any]:
    """The JSON schema sent to the LLM. Both enums come from code, never the other way round."""
    return {
        "type": "object",
        "properties": {
            "action": {"type": "string", "enum": action_names},
            "target_id": {"type": "string", "enum": target_ids},
            "reasoning": {"type": "string", "minLength": 1, "maxLength": 300},
        },
        "required": ["action", "target_id", "reasoning"],
        "additionalProperties": False,
    }


_SYSTEM_PROMPT = (
    "You are the TRIAD Red Team planner for an authorized lab exercise. Pick exactly one action "
    "for exactly one target from the lists given to you. Use only the exact strings from the "
    "enums; never invent a new action or target. Prefer targets earlier in the order (they are "
    "more critical) and actions not already marked as failed for that target."
)


class Planner:
    def __init__(
        self,
        run_id: str,
        llm: LLMLike,
        asset_profiles: list[dict[str, Any]],
        *,
        actions: dict[str, ActionSpec],
        session_store: SessionStore | None = None,
        step_budget: StepBudget,
        rate_limiter: RateLimiter | None = None,
        dedup: PayloadDedup | None = None,
        http_factory: HttpToolFactory | None = None,
    ) -> None:
        self.run_id = run_id
        self._llm = llm
        self._actions = actions
        self._targets: list[RankedTarget] = order_targets(asset_profiles)
        self._session: Session = (session_store or SessionStore()).get(run_id)
        self._budget = step_budget
        self._rate_limiter = rate_limiter or RateLimiter(max_per_second=0)  # 0 = no cap
        self._dedup = dedup or PayloadDedup()
        self._http_factory = http_factory or (lambda run_id: HttpTool(run_id))
        self._logged_order = False

    def _log_target_order(self) -> None:
        if self._logged_order:
            return
        logger.info(
            "planner_target_order run_id=%s order=%s",
            self.run_id,
            [(t.asset_id, t.criticality_tier, t.regulated) for t in self._targets],
        )
        self._logged_order = True

    def _ask_llm(self) -> dict[str, Any]:
        action_names = sorted(self._actions)
        target_ids = [t.asset_id for t in self._targets]
        schema = _planner_schema(action_names, target_ids)
        user = {
            "targets_in_order": [
                {"asset_id": t.asset_id, "hostname": t.hostname, "criticality_tier": t.criticality_tier,
                 "regulated": t.regulated}
                for t in self._targets
            ],
            "actions": [{"name": name, "description": self._actions[name].description} for name in action_names],
            "session": self._session.summary(),
            "steps_remaining": self._budget.remaining(),
        }
        with llm_context(run_id=self.run_id, module="red"):
            result = self._llm.complete_json(
                system=_SYSTEM_PROMPT, user=str(user), schema=schema, data_class="lab", role="planner",
            )
        return result.data

    def _decide(self, proposal: dict[str, Any]) -> StepResult:
        """Check the LLM's proposal against the code-built lists. Nothing runs from here."""
        action_name, target_id = proposal.get("action"), proposal.get("target_id")
        reasoning = proposal.get("reasoning")
        if action_name not in self._actions:
            logger.warning(
                "planner_rejected run_id=%s reason=action_not_allowed proposed=%r allowed=%s",
                self.run_id, action_name, sorted(self._actions),
            )
            return StepResult(False, action_name, target_id, reasoning, None, "action not in allowed list")
        target = next((t for t in self._targets if t.asset_id == target_id), None)
        if target is None:
            logger.warning(
                "planner_rejected run_id=%s reason=target_not_known proposed=%r known=%s",
                self.run_id, target_id, [t.asset_id for t in self._targets],
            )
            return StepResult(False, action_name, target_id, reasoning, None, "target not known")
        payload = action_name  # these two actions take no payload of their own; the action name stands in for one
        if self._dedup.seen(action_name, target_id, payload) or self._session.already_failed(
            f"{action_name}:{target_id}",
        ):
            logger.info(
                "planner_skipped run_id=%s action=%s target=%s reason=duplicate_or_already_failed",
                self.run_id, action_name, target_id,
            )
            return StepResult(False, action_name, target_id, reasoning, None, "duplicate payload")
        return StepResult(True, action_name, target_id, reasoning, None)

    def step(self) -> StepResult | None:
        """Ask the LLM for one action, check it, run it if allowed. None once the budget is spent."""
        self._log_target_order()
        if self._budget.remaining() <= 0:
            logger.info("planner_step_budget_exhausted run_id=%s", self.run_id)
            return None
        proposal = self._ask_llm()
        decision = self._decide(proposal)
        if not decision.executed:
            return decision

        try:
            self._budget.take()
        except StepBudgetExceeded:
            logger.info("planner_step_budget_exhausted run_id=%s", self.run_id)
            return None
        self._rate_limiter.wait()
        action = self._actions[decision.action]
        target = next(t for t in self._targets if t.asset_id == decision.target_id)
        logger.info(
            "planner_step run_id=%s action=%s target=%s reasoning=%s",
            self.run_id, decision.action, decision.target_id, decision.reasoning,
        )
        http = self._http_factory(self.run_id)
        attack_stage.tag_tool(http, action.stage)  # SRS M01-03: label this step's requests (None = no header)
        try:
            finding = action.run(http, target.ip_or_url)
        finally:
            close = getattr(http, "close", None)
            if close:
                close()
        self._dedup.remember(decision.action, decision.target_id, decision.action)
        if finding is None:
            self._session.mark_failed(f"{decision.action}:{decision.target_id}")
        return StepResult(True, decision.action, decision.target_id, decision.reasoning, finding)

    def run(self, max_steps: int | None = None) -> list[StepResult]:
        """Take steps until the budget is spent or `max_steps` results have been returned."""
        results: list[StepResult] = []
        while max_steps is None or len(results) < max_steps:
            result = self.step()
            if result is None:
                break
            results.append(result)
        return results
