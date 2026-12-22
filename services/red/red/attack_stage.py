"""The `X-Attack-Stage` header Red may put on its own traffic to a lab target (SRS M01-03).

Safety rules this module exists to keep:

- The value is only ever one of a fixed set of stage names, built here in code. It never comes
  from a target response or from LLM output (no header injection): `validate_attack_stage`
  refuses anything outside the set, whoever supplied it.
- Default is no header. A stage of `None` sends nothing.
- It is never sent to GRC or Blue: the sender (`red.report.sender.Reporter`) builds its client
  without a stage, so its requests carry none.
- It is never sent to a host outside the scope guard: the scoped transport places the header
  only after `ScopeGuard.check_url` has passed (see `red.net.http`).

The allowed set is kept a subset of what the Blue normalizer accepts
(`services/blue/blue/normalize/event.py`, `STAGES`): `recon | exploit | verify | cleanup |
chain-<n>`. The canonical form is lower-case.
"""

import re
from typing import Final

ATTACK_STAGE_HEADER: Final = "X-Attack-Stage"
_ALLOWED: Final = re.compile(r"recon|exploit|verify|cleanup|chain-[0-9]+")


def validate_attack_stage(stage: str | None) -> str | None:
    """Return the canonical (lower-case) stage, or `None` for no stage. Raise `ValueError` on anything else."""
    if stage is None:
        return None
    if not isinstance(stage, str):
        raise ValueError(f"attack stage must be a string or None, not {type(stage).__name__}")
    canonical = stage.strip().lower()
    if not _ALLOWED.fullmatch(canonical):
        raise ValueError(f"attack stage not in the allowed set (recon|exploit|verify|cleanup|chain-N): {stage!r}")
    return canonical


def tag_tool(http: object, stage: str | None) -> None:
    """Set the attack stage on a tool that supports it (the real `HttpTool` does); a no-op otherwise.

    Used by the planner and the chain, which run through injectable tool abstractions that a test
    may replace with a fake that has no stage. The real tool validates the value in its setter.
    """
    setter = getattr(http, "set_attack_stage", None)
    if setter is not None:
        setter(stage)
