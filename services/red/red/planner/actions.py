"""The allowed-action list (Y-09): built in code, never from config or LLM output.

`ActionSpec.run` is called by the planner with one `HttpTool` bound to the chosen target's run.
The planner passes the LLM only the names in this registry (as a JSON-schema enum); an action
name the LLM invents that is not a key here is refused before anything runs (see
`planner.Planner._decide`).

Scope note (Y-09, logged in docs/evidence/red/2026-12-10_y09-ai-planner.md): only engines
with a uniform `run(http, *, base_url)` signature are wired into the default registry below
(`cors`, `clickjacking`, and, since Y-11, the `chain_leaked_token_bola_admin` chain). The
other Red engines (bola, sqli_blind, param_tampering, workflow_bypass, token_checks,
xss_callback, ssrf_oob, session, prompt_injection, llm_extraction, insecure_output) each need
their own two-account setup or chat client and do not share one calling convention, so wiring
all of them into the planner is left as follow-up work rather than guessed at here. The
planner itself does not depend on how many actions are registered: a caller can pass any
mapping, including a larger one, in `actions=`.
"""

from collections.abc import Callable
from dataclasses import dataclass

from red.adapters.http import HttpTool
from red.domains.web import chain_leaked_token_bola_admin, clickjacking, cors
from red.verify.oracle import VerifiedFinding

ActionRunner = Callable[[HttpTool, str], "VerifiedFinding | None"]


@dataclass(frozen=True)
class ActionSpec:
    name: str
    domain: str  # finding.schema domain this action's candidates use
    description: str  # shown to the LLM so it knows what the action does
    run: ActionRunner  # run(http, base_url) -> VerifiedFinding | None
    # SRS M01-03 X-Attack-Stage for this action's requests (fixed, from the allowed set in
    # red.attack_stage; never from the LLM). None = no header. A chain action leaves this None
    # and sets its own per-step `chain-<n>` stage inside the chain.
    stage: str | None = None


def _cors_runner(http: HttpTool, base_url: str) -> VerifiedFinding | None:
    return cors.run(http, base_url=base_url)


def _clickjacking_runner(http: HttpTool, base_url: str) -> VerifiedFinding | None:
    return clickjacking.run(http, base_url=base_url)


def _leaked_token_bola_admin_chain_runner(http: HttpTool, base_url: str) -> VerifiedFinding | None:
    return chain_leaked_token_bola_admin.run(http, base_url=base_url)


def default_actions() -> dict[str, ActionSpec]:
    """The registry used when a caller does not pass its own `actions=` mapping."""
    specs = (
        ActionSpec(
            "check_cors", "web_session",
            "Send a GET with a foreign Origin header and see if it is reflected with credentials allowed.",
            _cors_runner, stage="recon",  # only observes response headers, no exploitation
        ),
        ActionSpec(
            "check_clickjacking", "web_session",
            "Load the target's front page and check for a missing X-Frame-Options / CSP frame-ancestors.",
            _clickjacking_runner, stage="recon",  # only observes response headers, no exploitation
        ),
        ActionSpec(
            "run_leaked_token_bola_admin_chain", "business_logic",
            "Run the 3-step chain: forge a bearer token with no real credentials, use it to read another "
            "account's private vehicle location (BOLA), then an admin-only endpoint. Verified only end to end.",
            _leaked_token_bola_admin_chain_runner,  # stage stays None: the chain sets chain-1/2/3 per step
        ),
    )
    return {spec.name: spec for spec in specs}
