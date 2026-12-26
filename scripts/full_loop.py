"""Red, Blue and GRC in one live run (G-12, integrated). A person approves the block by typing yes.

    python scripts/full_loop.py                      # one run with a new run ID
    python scripts/full_loop.py --warm               # load the AI model first, so the first choice is fast
    python scripts/full_loop.py --undo EXR-...       # remove the patch of a run and tell Blue

1. Red reads the assets from GRC (GET /api/v1/assets/profile). Code drops protected, stopped and out-of-scope assets.
2. Red's AI planner (Y-09) chooses the attack. Code checks the choice and runs it, the oracle must prove it.
3. The finding goes to GRC and to Blue. Blue's own rules raise the alert from the proxy log and open the incident.
4. Blue's AI writes a brief (O-04), then a person decides. Only the word yes applies the virtual patch (O-07).
5. The patch replays the attack, Blue closes the containment in GRC, and the GRC trace shows the whole run.
6. PASS only if finding, alert, incident, containment and risk update all belong to this run ID.

Needs the running stack (profiles blue, grc and llm) and the targets shop and proxy. AI down: code chooses the SQL
injection and Blue uses its rule-based brief; the screen says so. GRC down: nothing is attacked. Stops at the first
step that fails. Keys come from .env and are never printed. An empty database shows the risk going 4 -> 5 -> 4.
"""

import argparse
import json
import logging
import math
import os
import re
import secrets
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for folder in (ROOT / "libs", ROOT / "services" / "red", ROOT / "services" / "grc"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

import httpx  # noqa: E402
from grc.contracts import validate  # noqa: E402
from red.adapters.http import HttpTool  # noqa: E402
from red.planner.actions import default_actions  # noqa: E402
from red.planner.budget import StepBudget  # noqa: E402
from red.planner.planner import Planner  # noqa: E402
from red.planner.targeting import order_targets  # noqa: E402
from red.report.finding_json import build_finding  # noqa: E402
from red.report.run_control import RunController  # noqa: E402
from red.report.sender import Reporter  # noqa: E402
from red.scope import ScopeGuard, ScopeViolation  # noqa: E402

from triad_common.llm import LLMClient, LLMError  # noqa: E402

HOST = os.getenv("PLATFORM_BIND_IP") or "127.0.0.1"
GRC, BLUE, LLM = f"http://{HOST}:8003", f"http://{HOST}:8002", f"http://{HOST}:11435/v1"
OUT = ROOT / "data" / "red-reports" / "full-loop"   # git-ignored
RUN_ID = re.compile(r"EXR-[0-9]{8}-[A-Z0-9]{3,8}")  # contracts/schemas/envelope.schema.json
SQLI = "run_sqli_login_bypass"
COOLDOWN = 60       # seconds a rule of Blue stays quiet after an alert (services/blue/blue/detect/engine.py)


def say(step: str, text: str) -> None:
    print(f"{datetime.now(UTC):%H:%M:%S.%f}"[:-3] + f"Z  {step:<10} {text}", flush=True)


def fail(step: str, text: str) -> None:
    say(step, f"FAILED: {text}")
    sys.exit(1)


def read_env(path: Path) -> dict[str, str]:
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    return dict(line.split("=", 1) for line in lines if "=" in line and not line.startswith("#"))


def wait_for(step: str, what: str, check, seconds: int = 60):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if found := check():
            return found
        time.sleep(0.5)
    fail(step, f"no {what} after {seconds} s")


def sql(query: str, run_id: str = ""):
    """One JSON value from the platform database (read only). psql puts the quoted run ID in the place of :'run'."""
    done = subprocess.run(["docker", "compose", "exec", "-T", "postgres", "sh", "-c",
                           'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 -v run="$0" -At', run_id],
                          input=query, cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    if done.returncode:
        fail("database", done.stderr.strip()[-500:])
    return json.loads(done.stdout) if done.stdout.strip() else None


def patch_tool(*args: str) -> bool:
    done = subprocess.run([sys.executable, "scripts/lab/virtual_patch.py", *args], cwd=ROOT, capture_output=True,
                          text=True, encoding="utf-8", errors="replace")
    print("\n".join("              | " + x for x in (done.stdout + done.stderr).strip().splitlines()), flush=True)
    return done.returncode == 0


# ---------------------------------------------------------------- Red

def is_up(url: str) -> bool:
    try:
        return httpx.get(url, timeout=4, trust_env=False).status_code < 500
    except httpx.HTTPError:
        return False


def allowed_targets(profiles: list[dict], up=is_up) -> list:
    """What the AI may choose from: Red's own order (planner/targeting.py), then code drops the rest."""
    allowed = []
    for t in order_targets(profiles):
        if t.profile.get("protected", True):
            why = "skip: protected in GRC"
        elif not t.ip_or_url.startswith("http"):
            why = "skip: not a web address"
        else:
            try:
                ScopeGuard().check_url(t.ip_or_url)
                why = "ALLOWED" if up(t.ip_or_url) else "skip: not running now"
            except ScopeViolation as error:
                why = f"skip: outside Red's allowlist ({error.reason})"
        if why == "ALLOWED":
            allowed.append(t)
        data = "regulated data" if t.regulated else "-"
        say("assets", f"tier {t.criticality_tier}  {t.asset_id:<17} {data:<15} {why}")
    return allowed


def asset_problem(answer: object, now: datetime) -> str | None:
    """Why Red may not use this asset list: it breaks the contract, or its valid_until has passed. None = usable."""
    if errors := validate(answer, "asset_profile_response.schema.json"):
        return f"it breaks the contract: {errors[0]}"
    until = answer.get("valid_until")
    if until is None:
        return "it has no valid_until, so its age is unknown"
    return f"it is stale, valid until {until}" if datetime.fromisoformat(until) <= now else None


def read_assets(key: str) -> dict:
    """API-01 with Red's own key. No answer, a broken one or a stale one: no attack. There is no built-in target."""
    try:
        r = httpx.get(f"{GRC}/api/v1/assets/profile", headers={"X-TRIAD-Key": key}, timeout=5, trust_env=False)
        r.raise_for_status()
        answer = r.json()
    except (httpx.HTTPError, ValueError) as error:
        fail("assets", f"GRC did not give the assets, nothing was attacked: {type(error).__name__} {error}")
    if problem := asset_problem(answer, datetime.now(UTC)):
        fail("assets", f"the asset list of GRC was refused, nothing was attacked: {problem}")
    return answer


def can_patch(finding: dict) -> bool:
    """Blue's virtual patch blocks SQL injection proven by the boolean oracle, nothing else (O-07)."""
    return finding.get("cwe_id") == "CWE-89" and finding["verified_poc"]["oracle"] == "boolean_diff"


def attacks(run_id: str, targets: list, llm, actions: dict | None = None, http_factory=HttpTool):
    """The AI chooses, Red's code checks the choice and runs it. Yields (target, action, proven finding or None).
    One target after the other, in Red's order; a used action is not offered again for the same target.
    AI down: code runs the SQL injection on the first target, and the screen says so."""
    every = actions or default_actions()
    for target in targets:
        left = dict(every)
        while left:
            say("red-ai", f"AI chooses one of {len(left)} attacks on {target.asset_id}: {', '.join(left)}")
            try:
                step = Planner(run_id, llm, [target.profile], actions=left, step_budget=StepBudget(1),
                               http_factory=http_factory).step()
            except (LLMError, OSError) as error:
                say("red-ai", f"NO AI ({type(error).__name__}): code chooses {SQLI} on {targets[0].asset_id}")
                with http_factory(run_id) as http:
                    yield targets[0], SQLI, every[SQLI].run(http, targets[0].ip_or_url)
                return
            if not step.executed:
                fail("red-ai", f"the code refused the AI's choice: {step.reason}")
            say("red-ai", f"AI chose {step.action}")
            say("red-ai", f"reason: {step.reasoning}")
            del left[step.action]
            yield target, step.action, step.finding


# ---------------------------------------------------------------- Blue

def quiet_seconds(age: float | None) -> int:
    """How long to wait so that Blue's web rule can fire again. `age`: seconds since its last alert, None = never."""
    return 0 if age is None else max(0, math.ceil(COOLDOWN + 5 - age))


def wait_until_blue_is_ready() -> None:
    age = sql("SELECT extract(epoch FROM now() - max(last_event_at)) FROM blue.detections WHERE rule_id = 'WEB-WAF-001'")
    if seconds := quiet_seconds(age):
        say("blue", f"last web alert {age:.0f} s ago: the rule stays quiet for {COOLDOWN} s, waiting {seconds} s")
        time.sleep(seconds)


def show_brief(run_id: str, seconds: int = 40) -> None:
    """Blue's brief for the alert. Nothing depends on it: without it the person still decides."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if brief := sql("SELECT row_to_json(t) FROM blue.triage t JOIN blue.detections d USING (detection_id) "
                        "WHERE d.exercise_run_id = :'run' ORDER BY t.created_at LIMIT 1", run_id):
            by = f"{brief['model']}, {brief['latency_s']:.1f} s" if brief["model"] else "rule-based, no AI"
            say("blue-ai", f"brief ({by}), provenance {brief['provenance']}, verdict: {brief['verdict']}")
            for line in brief["lines"]:
                print(f"              - {line['text']}")
            return
        time.sleep(1)
    say("blue-ai", f"no brief after {seconds} s, going on without it")


def approved(asset: str, tier: int, approver: str) -> bool:
    """Only the typed word yes counts. No keyboard is a no."""
    say("approval", f"Blue asks: block this attack with a virtual patch on {asset} (Tier {tier})?")
    try:
        answer = input(f"              {approver}, type yes to approve: ")
    except EOFError:
        answer = ""
    return answer.strip().lower() == "yes"


# ---------------------------------------------------------------- the run

def same_run(run_id: str, finding: dict, alert: dict, incident: dict, graph: dict) -> list[tuple[str, str, bool]]:
    """(record, ID and link, belongs to this run) for the five records of G-12. A containment is part of its incident.
    A risk update has no run ID of its own: it belongs to the run when this finding or this incident caused it."""
    finding_id, incident_id = finding["finding_id"], incident["incident_id"]
    kinds = {n["id"]: n["kind"] for n in graph["nodes"]}
    caused = {(x["from"], x["to"]) for x in graph["links"] if x["relation"] == "caused_by"}
    updates = [(update, cause) for update, cause in sorted(caused) if kinds.get(update) == "risk_update"]
    contains = [x["from"] for x in graph["links"] if x["relation"] == "contains" and x["to"] == incident_id]
    linked = finding_id in (incident.get("related_finding_ids") or [])
    return [
        ("finding", finding_id, finding["exercise_run_id"] == run_id),
        ("alert", alert["detection_id"], alert["exercise_run_id"] == run_id),
        ("incident", f"{incident_id}, linked to the finding", incident["exercise_run_id"] == run_id and linked),
        ("containment", f"{', '.join(contains) or 'none'} ({incident.get('containment_action')})",
         bool(contains) and incident["status"] == "contained"),
        ("risk update", ", ".join(f"{update} by {cause}" for update, cause in updates) or "none",
         graph["exercise_run_id"] == run_id and incident_id in {c for _, c in updates}
         and {c for _, c in updates} <= {finding_id, incident_id}),
    ]


def run(run_id: str, approver: str, ask: bool) -> None:
    keys = read_env(ROOT / ".env")
    folder = OUT / run_id
    folder.mkdir(parents=True)                      # a run ID is used once
    say("run", run_id)
    assets = read_assets(keys["RED_API_KEY"])
    say("assets", f"Red read {len(assets['profiles'])} assets from GRC, profile version {assets['profile_version']}")
    targets = allowed_targets(assets["profiles"])
    if not targets:
        fail("assets", "GRC has no asset that Red may attack now, nothing was attacked")
    wait_until_blue_is_ready()
    controller = RunController(run_id)
    controller.start_run()
    finding = None
    for target, action, verified in attacks(run_id, targets, LLMClient.from_env()):
        if verified is None:
            say("red", f"{action}: nothing proven, no finding")
            continue
        sent = build_finding(verified, finding_id=controller.finding_id_for(action), exercise_run_id=run_id,
                             target_asset=target.asset_id)
        path = folder / f"{sent['finding_id']}.json"
        path.write_text(json.dumps(sent, indent=2) + "\n", encoding="utf-8")
        say("red", f"{sent['finding_id']} {sent['title']}: {sent['exploit_status']} by {sent['verified_poc']['oracle']}")
        for r in Reporter(grc_url=GRC, blue_url=BLUE, triad_key=keys["RED_API_KEY"]).send_finding(sent):
            say("finding", f"-> {r.target}: {r.status_code} {json.dumps(r.body) if r.body else r.error}")
            if not r.ok:
                fail("finding", f"{r.target} did not take it")
        if can_patch(sent):
            finding = sent
            break
        say("red", "a virtual patch cannot block this one, so Red goes on")
    if finding is None:
        fail("red", "no attack gave a finding that Blue can block. Is the patch of an earlier run still in place? "
                    "Remove it with --undo RUN-ID")

    alert = wait_for("blue", "alert", lambda: sql(
        "SELECT json_build_object('detection_id', detection_id, 'exercise_run_id', exercise_run_id, 'rule', rule_id, "
        "'asset', asset_id, 'tier', asset_tier, 'confidence', confidence, 'detected_at', detected_at) FROM blue.detections WHERE exercise_run_id = :'run' LIMIT 1", run_id))
    say("blue", f"alert {json.dumps(alert)}")
    read = "SELECT incident FROM blue.incidents WHERE exercise_run_id = :'run' AND known_to_grc"
    incident = wait_for("blue", "incident known to GRC", lambda: sql(read, run_id))
    say("blue", f"{incident['incident_id']} open, GRC took it, linked to {incident.get('related_finding_ids')}")
    show_brief(run_id)
    if not ask:
        say("approval", f"NO PERSON: the script fills in the name {approver} (--no-ask)")
    elif approved(target.asset_id, target.criticality_tier, approver):
        say("approval", f"approved by a person, as {approver}")
    else:
        say("approval", "NOT approved: nothing was changed, the incident stays open")
        sys.exit(3)
    if not patch_tool("apply", str(path), "--approved-by", approver, "--out", str(folder)):
        fail("patch", "see the lines above")
    evidence = folder / f"VP-{finding['finding_id']}.json"
    r = httpx.post(f"{BLUE}/internal/v1/virtual-patches", content=evidence.read_bytes(), trust_env=False,
                   headers={"X-TRIAD-Key": keys["BLUE_API_KEY"], "Content-Type": "application/json"})
    say("patch", f"evidence -> blue-incidents: {r.status_code} {r.text}")
    if r.status_code != 200:
        fail("patch", "Blue did not take the evidence")

    def trace() -> dict | None:
        r = httpx.get(f"{GRC}/api/v1/trace/{run_id}", headers={"X-TRIAD-Key": keys["GRC_API_KEY"]}, trust_env=False)
        graph = r.json() if r.status_code == 200 else {"nodes": []}
        needed = {"finding", "incident", "containment", "risk_update"}
        return graph if needed <= {n["kind"] for n in graph["nodes"]} else None

    graph = wait_for("grc", "trace with finding, incident, containment and risk update", trace)
    incident = sql(read, run_id)
    for name, body in (("assets", assets), ("alert", alert), ("incident", incident), ("trace", graph)):
        (folder / f"{name}.json").write_text(json.dumps(body, indent=2) + "\n", encoding="utf-8")
    say("blue", f"{incident['incident_id']} {incident['status']} by {incident['containment_action']}, "
                f"MTTD {incident['mttd_sec']} s, MTTC {incident['mttc_sec']} s")
    for n in sorted(graph["nodes"], key=lambda n: n.get("time") or ""):
        say("trace", f"{n['kind']:<12} {n['source_system']:<5} {n['provenance']:<15} {n['label']}")
    dead = sql("SELECT count(*) FROM blue.dead_letter")
    say("dead", f"dead letters in Blue: {dead}")
    records = same_run(run_id, finding, alert, incident, graph)
    for record, detail, ok in records:
        say("same run", f"{'OK   ' if ok else 'WRONG'} {record:<12} {detail}")
    if not all(ok for *_, ok in records):
        fail("run", f"not every record belongs to {run_id}")
    say("run", f"PASS: finding, alert, incident, containment and risk update, all from {run_id}")
    print(f"\n  Console, GRC and sign-off, Trace tab:  {run_id}\n  Leave the patch in place while you show it: "
          "removing it adds a line to the trace.\n")


def undo(run_id: str, approver: str) -> None:
    keys = read_env(ROOT / ".env")
    for path in sorted((OUT / run_id).glob("VP-FND-*.json")):
        finding_id = path.stem.removeprefix("VP-")
        if not patch_tool("remove", str(path.with_name(f"{finding_id}.json")), "--approved-by", approver):
            fail("patch", "not removed")
        r = httpx.delete(f"{BLUE}/internal/v1/virtual-patches/{finding_id}", trust_env=False,
                         headers={"X-TRIAD-Key": keys["BLUE_API_KEY"]})
        say("patch", f"removed, told blue-incidents: {r.status_code} {r.text}")


def warm() -> None:
    started = time.monotonic()
    schema = {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"],
              "additionalProperties": False}
    try:
        LLMClient.from_env().complete_json(system="Answer in JSON.", user="Say ok.", schema=schema, data_class="lab",
                                           role="planner")
    except (LLMError, OSError) as error:
        fail("warm", f"{type(error).__name__}: {error}")
    say("warm", f"AI model ready after {time.monotonic() - started:.0f} s")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--run-id", default=f"EXR-{datetime.now(UTC):%Y%m%d}-{secrets.token_hex(3).upper()}")
    parser.add_argument("--approver", default="s.analyst", help="console user who types the answer")
    parser.add_argument("--no-ask", action="store_true", help="tests only: no person, the output says so")
    parser.add_argument("--warm", action="store_true", help="only load the AI model")
    parser.add_argument("--undo", metavar="RUN_ID", help="remove the patch of this run")
    args = parser.parse_args()
    for run_id in (args.run_id, args.undo or args.run_id):
        if not RUN_ID.fullmatch(run_id):
            parser.error(f"{run_id} is not a run ID like EXR-20261227-DEMO1")
    logging.disable(logging.WARNING)                # the steps below say what happens
    os.environ.update({k: v for k, v in read_env(ROOT / ".env").items()
                       if k.startswith("LLM_") and k != "LLM_USAGE_LOG" and v},
                      LLM_BASE_URL=LLM, LLM_TIMEOUT_S="45", LLM_MAX_ATTEMPTS="2")
    if args.warm:
        warm()
    elif args.undo:
        undo(args.undo, args.approver)
    else:
        run(args.run_id, args.approver, ask=not args.no_ask)


if __name__ == "__main__":
    main()
