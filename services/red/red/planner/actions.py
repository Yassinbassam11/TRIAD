"""The allowed-action list (Y-09): built in code, never from config or LLM output.

`ActionSpec.run` is called by the planner with one `HttpTool` bound to the chosen target's run.
The planner passes the LLM only the names in this registry (as a JSON-schema enum); an action
name the LLM invents that is not a key here is refused before anything runs (see
`planner.Planner._decide`).

Scope note (Y-09, logged in docs/evidence/red/2026-12-10_y09-ai-planner.md): only engines
with a uniform `run(http, *, base_url)` signature are wired into the default registry below
(`cors`, `clickjacking`, and, since Y-11, the `chain_leaked_token_bola_admin` chain). The
other Red engines (bola, param_tampering, workflow_bypass, token_checks, xss_callback,
ssrf_oob, session, prompt_injection, llm_extraction, insecure_output) each need their own
two-account setup or chat client and do not share one calling convention, so wiring all of
them into the planner is left as follow-up work rather than guessed at here. The planner
itself does not depend on how many actions are registered: a caller can pass any mapping,
including a larger one, in `actions=`.

`sqli_blind` is the one exception added below (2026-12-25): its `run(http, *, base_url, ...)`
already defaults every parameter past `base_url`, so it fits the uniform signature too -- but,
like the chain action, it is target-specific, not target-agnostic the way `cors`/`clickjacking`
are: its default `login` attempts Juice Shop's own `/rest/user/login` JSON API
(docs/evidence/red/2026-12-24_unseen-target-dvwa.md found it 404s on a target shaped
differently, e.g. DVWA's HTML login form). Pointed at a target that is not Juice Shop, it
returns `None` the same safe way `cors`/`clickjacking` do when there is nothing to find --
never a wrong finding -- just no signal on that target. It is wired in because it is real,
already live-verified 5/5 against the Juice Shop lab target
(docs/evidence/red/2026-12-24_repeat-runs.md), not because it became target-agnostic.

`sqli_generic` (2026-12-25, follow-up to the above) is the other exception: unlike every
other action here, it does not know any target's shape in advance -- it discovers a candidate
field on whatever page it is pointed at (an HTML form, or a URL that already has its own query
string) and tests that, with the same oracle classes (`BooleanDiffOracle`) every other engine
uses. It is genuinely target-agnostic the way `cors`/`clickjacking` are, not target-specific
the way `sqli_blind`/the chain are -- but, being generic, it carries a different, honestly
documented risk: a page whose content changes for a reason unrelated to the injected value
(see the module's own docstring) could in principle fool the default boolean signal. It is
wired in anyway because it was proven, live, on a real second SQLi surface in the lab (Juice
Shop's own product search, not its login) that `sqli_blind` does not cover at all.
"""

from collections.abc import Callable
from dataclasses import dataclass

from red.adapters.http import HttpTool
from red.domains.web import chain_leaked_token_bola_admin, clickjacking, cors, sqli_blind, sqli_generic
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


def _sqli_login_bypass_runner(http: HttpTool, base_url: str) -> VerifiedFinding | None:
    return sqli_blind.run(http, base_url=base_url)


def _sqli_generic_probe_runner(http: HttpTool, base_url: str) -> VerifiedFinding | None:
    return sqli_generic.run(http, base_url=base_url)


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
        ActionSpec(
            "run_sqli_login_bypass", "web_session",
            "Try a classic boolean SQL injection (' OR 1=1--) against the target's own login API, shaped "
            "like Juice Shop's /rest/user/login. Verified only if it logs in without a real password; "
            "returns nothing on a target whose login does not match that shape.",
            _sqli_login_bypass_runner, stage="exploit",  # sends an actual injection payload, not just a probe
        ),
        ActionSpec(
            "run_sqli_generic_probe", "web_session",
            "Fetch the target's page, find a text field in a form or a query-string parameter on it, and try "
            "an error-based then a boolean-based SQL injection on it. Works on any in-scope page with such a "
            "field, not only a specific login shape; returns nothing if no field or no difference is found.",
            _sqli_generic_probe_runner, stage="exploit",  # sends actual injection payloads, not just a probe
        ),
    )
    return {spec.name: spec for spec in specs}
