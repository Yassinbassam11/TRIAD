"""Multi-step attack chain across 2+ domains (Y-11, SRS M03-03): a bearer token obtained
without real credentials (mobile_api) -> read another account's private data with it (BOLA,
business_logic) -> an admin-only action (business_logic).

Each step reuses an existing, already-verified engine as-is (Y-07's `check_weak_jwt` and
`check_exposed_management_endpoint`, Y-11's own `vehicle_bola.run`), with no change to any of
them. The chain's own contribution is the gating and the record of what happened: the next
step runs only when the previous step's own oracle returned VERIFIED, exactly as SRS M03-03
asks ("the next step starts only when the previous oracle verified").

**Honest design note:** the three steps do not literally pass one captured secret from one
HTTP call into the next (`check_weak_jwt` does not expose the forged token it builds
internally). What chains them is the attack narrative and the gating: step 1 proves
authentication itself does not require a real, legitimately-issued credential; step 2 and 3
then show what an attacker who only has that much footing can still reach (another account's
private data, then an admin-only endpoint), each run with its own fresh pair of lab accounts.
This is stated here rather than implied, since a stricter reading of "chain" could expect a
literal object handoff between steps -- flagged for Yassin to confirm this reading is enough,
or to ask for a literal handoff (which would need `check_weak_jwt`'s own signature to change
to expose its forged token, a decision on existing Y-07 code this task alone should not make).

`run()` has the same `run(http, *, base_url) -> VerifiedFinding | None` shape as every other
chain-eligible engine, so it slots into `planner.actions.default_actions()` unchanged -- a
teammate pointing `base_url` at a different crAPI port/route needs no code change here or in
the planner.
"""

import logging

from red import attack_stage
from red.adapters.http import HttpTool
from red.domains.web import vehicle_bola
from red.domains.web.token_checks import check_exposed_management_endpoint, check_weak_jwt
from red.report.finding_json import ChainStep
from red.verify.export_gate import keep
from red.verify.oracle import Candidate, Proof, Verdict, VerifiedFinding

CHAIN_ID = "leaked-token-bola-admin"
CHAIN_GOAL = (
    "obtain a working bearer token without real credentials, use it to read another "
    "account's private data (BOLA), then perform an admin-only action"
)
logger = logging.getLogger(__name__)


class ChainResult:
    """Both pieces a caller needs: the overall finding (only when every step verified) and
    the per-step record (collected as far as the chain got, even on an early stop)."""

    def __init__(self, finding: VerifiedFinding | None, steps: list[ChainStep]) -> None:
        self.finding = finding
        self.steps = steps


def _step(index: int, domain: str, action: str, result: VerifiedFinding | None, *, target: str) -> ChainStep:
    verdict = result.verdict.value if result is not None else Verdict.REJECTED.value
    oracle = result.proof.oracle if result is not None else "none"
    logger.info("chain_step index=%d domain=%s action=%r verdict=%s", index, domain, action, verdict)
    return ChainStep(
        step_index=index, domain=domain, action=action, oracle=oracle, verdict=verdict, target_asset=target,
    )


def _overall_candidate(base_url: str) -> Candidate:
    return Candidate(
        domain="business_logic",
        title="Chain: forged token -> cross-account BOLA -> admin-only action",
        cwe_id="CWE-639",
        stride_category="Elevation of Privilege",
        mitre_technique_id="T1190",
        target=base_url.rstrip("/"),
        severity="critical",
    )


def run(http: HttpTool, *, base_url: str) -> VerifiedFinding | None:
    """Run the three steps in order; stop and return None at the first that does not verify."""
    result = run_chain(http, base_url=base_url)
    return result.finding


def run_chain(http: HttpTool, *, base_url: str) -> ChainResult:
    base = base_url.rstrip("/")
    steps: list[ChainStep] = []

    attack_stage.tag_tool(http, "chain-1")  # SRS M01-03: label each chain step's requests
    step1 = check_weak_jwt(http, base_url=base)
    steps.append(_step(1, "mobile_api", "forge an alg=none bearer token", step1, target=base))
    if step1 is None or step1.verdict is not Verdict.VERIFIED:
        return ChainResult(None, steps)

    attack_stage.tag_tool(http, "chain-2")
    step2 = vehicle_bola.run(http, base_url=base)
    steps.append(_step(2, "business_logic", "read another account's vehicle location (BOLA)", step2, target=base))
    if step2 is None or step2.verdict is not Verdict.VERIFIED:
        return ChainResult(None, steps)

    attack_stage.tag_tool(http, "chain-3")
    step3 = check_exposed_management_endpoint(http, base_url=base)
    steps.append(_step(3, "business_logic", "read the workshop management user list (admin-only)", step3, target=base))
    if step3 is None or step3.verdict is not Verdict.VERIFIED:
        return ChainResult(None, steps)

    candidate = _overall_candidate(base)
    proof = Proof(
        oracle="chain_all_steps_verified",
        expected="each of 3 steps verifies in order before the next runs",
        observed=f"step1={step1.verdict.value} step2={step2.verdict.value} step3={step3.verdict.value}",
        requests=step1.proof.requests + step2.proof.requests + step3.proof.requests,
    )
    finding = keep(candidate, Verdict.VERIFIED, proof)
    return ChainResult(finding, steps)
