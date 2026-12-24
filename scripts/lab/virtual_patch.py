"""Turn one Red finding into a virtual patch and prove it by replaying Red's PoC (O-07, SRS M07-04, 411-I2).

    python scripts/lab/virtual_patch.py apply data/red-reports/<finding>.json --approved-by s.analyst
    python scripts/lab/virtual_patch.py remove data/red-reports/<finding>.json --approved-by s.analyst

apply: replay (must work) -> install the rule -> reload the proxy -> replay (must be blocked) -> write the evidence.
If the PoC is not blocked, normal use changes, or a variant still works, the patch is removed again and the exit code
is 1. The rules and checks are in services/blue/blue/soar/virtual_patch.py.

Needs the targets on this machine (python scripts/lab/targets.py up). Requests go only to 127.0.0.1 and carry their
own exercise run ID, so the replay is never counted as part of Red's run.
"""

import argparse
import json
import secrets
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "services" / "blue"), str(ROOT / "libs")]

from blue.normalize.event import utc_text  # noqa: E402
from blue.normalize.web import ANOMALY_RULES, parse_modsec  # noqa: E402
from blue.soar.virtual_patch import (  # noqa: E402
    BLOCKED,
    CannotPatch,
    Patch,
    answer,
    patch_for,
    poc_works,
    problems,
    replay_plan,
)

PATCHES = ROOT / "lab" / "proxy" / "virtual-patches"      # mounted read-only in the proxy
WAF_LOG = "/var/log/modsecurity/audit/modsec.json"


class LabError(RuntimeError):
    """The proxy or the target is not usable; nothing can be concluded about the patch."""


def in_proxy(*command: str) -> str:
    done = subprocess.run(["docker", "compose", "--profile", "targets", "exec", "-T", "proxy", *command], cwd=ROOT,
                          capture_output=True, text=True, encoding="utf-8", errors="replace")
    if done.returncode:
        raise LabError(f"proxy: {' '.join(command)[:80]}: {(done.stderr or done.stdout).strip()[-600:]}")
    return done.stdout


def reload_proxy() -> None:
    in_proxy("nginx", "-t")                               # a bad rule is refused here, the running proxy keeps going
    in_proxy("nginx", "-s", "reload")
    time.sleep(2)                                         # old workers finish, new ones load the rules


def send_all(patch: Patch, run_id: str) -> dict[str, list[str]]:
    answers: dict[str, list[str]] = {}
    with httpx.Client(base_url=f"http://127.0.0.1:{patch.port}", trust_env=False, follow_redirects=False,
                      timeout=15) as client:
        for group, requests in replay_plan(patch).items():
            for r in requests:
                headers = {"X-Exercise-Run-ID": run_id}
                body = None
                if "json" in r:
                    headers["Content-Type"], body = r["content_type"], json.dumps(r["json"])
                try:
                    reply = client.request(r["method"], r["path"], content=body, headers=headers)
                except httpx.HTTPError as error:
                    raise LabError(f"{r['name']}: no answer from the target ({error})") from error
                answers.setdefault(group, []).append(answer(reply.status_code, reply.text))
    return answers


def blocks_in_log(log: str, patch: Patch, run_id: str) -> list[dict]:
    """The PoC blocks as Blue's own normalizer sees them: action deny, this patch's rule, this replay's run ID.

    The patch must have stopped the request itself. Once a rule switches blocking on, the image's own rule set can
    block too (its anomaly score rule, 949110), and then the replay would say nothing about the patch.
    """
    events = []
    for line in log.splitlines():
        if run_id not in line:
            continue
        entry = json.loads(line)
        rules = {str(m.get("details", {}).get("ruleId")) for m in entry["transaction"].get("messages") or []}
        if rules & ANOMALY_RULES:
            continue
        event = parse_modsec(line, entry)
        if isinstance(event, dict) and event["action"] == "deny" and event["event_code"] == str(patch.rule_id + 1) \
                and event.get("url") == patch.path:
            events.append({k: event.get(k) for k in ("event_id", "timestamp_utc", "action", "event_code", "rule_name",
                                                     "url")})
    return events


def new_run_id() -> str:
    return f"EXR-{datetime.now(timezone.utc):%Y%m%d}-VP{secrets.token_hex(3).upper()}"


def remove(patch: Patch) -> None:
    (PATCHES / patch.file_name).unlink(missing_ok=True)
    reload_proxy()


def apply(patch: Patch) -> dict:
    before_run, after_run = new_run_id(), new_run_id()
    remove(patch)                                         # "before" must really be without this patch
    before = send_all(patch, before_run)
    if not poc_works(before):
        raise LabError(f"the PoC does not work before the patch {before['poc']}: nothing to validate")
    kept = False
    try:
        (PATCHES / patch.file_name).write_text(patch.rule(), encoding="utf-8", newline="\n")
        reload_proxy()
        after = send_all(patch, after_run)
        blocks = blocks_in_log(in_proxy("tail", "-n", "300", WAF_LOG), patch, after_run)
        why_not = problems(before, after, len(blocks))
        kept = not why_not
    finally:
        if not kept:                                      # failed, or stopped half-way: never leave a doubtful rule
            remove(patch)
    return {"finding_id": patch.finding_id, "validated": kept, "problems": why_not, "rolled_back": not kept,
            "approved_by": patch.approved_by, "finished_at": utc_text(datetime.now(timezone.utc)),
            "rule_id": patch.rule_id + 1, "rule_file": patch.file_name, "rule": patch.rule(),
            "replay_run_ids": {"before": before_run, "after": after_run},
            "requests": {group: [{**r, "before": before[group][i], "after": after[group][i]}
                                 for i, r in enumerate(requests)] for group, requests in replay_plan(patch).items()},
            "waf_events": blocks, "poc_blocked": after["poc"] == [BLOCKED, BLOCKED] and len(blocks) >= 2}


def write_evidence(result: dict, folder: Path) -> Path:
    """The full record, with the object Blue puts in the incident (contract field virtual_patch_validation)."""
    path = folder / f"VP-{result['finding_id']}.json"
    where = path.resolve()
    reference = where.relative_to(ROOT).as_posix() if where.is_relative_to(ROOT) else path.name
    result["virtual_patch_validation"] = {"finding_id": result["finding_id"], "poc_blocked": result.pop("poc_blocked"),
                                          "evidence_refs": [reference]}
    folder.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Virtual patch from a Red finding, proven by replaying its PoC.")
    parser.add_argument("action", choices=["apply", "remove"])
    parser.add_argument("finding", type=Path, help="Red's finding as JSON (finding.schema.json)")
    parser.add_argument("--approved-by", required=True, help="who approved it, for example s.analyst")
    parser.add_argument("--out", type=Path, default=ROOT / "evidence" / "virtual-patches")
    args = parser.parse_args(argv)
    try:
        patch = patch_for(json.loads(args.finding.read_text(encoding="utf-8")), args.approved_by)
        if args.action == "remove":
            remove(patch)
            print(f"{patch.file_name} removed, proxy reloaded")
            return 0
        result = apply(patch)
    except (CannotPatch, LabError, OSError, ValueError) as error:
        print(f"virtual_patch: {error}", file=sys.stderr)
        return 2
    for group, requests in result["requests"].items():
        for r in requests:
            print(f"  {group:<9}{r['name']:<22}{r['before']:<24}-> {r['after']}")
    path = write_evidence(result, args.out)
    print(f"{'VALIDATED' if result['validated'] else 'FAILED, patch removed: ' + '; '.join(result['problems'])}\n"
          f"evidence: {path}")
    return 0 if result["validated"] else 1


if __name__ == "__main__":
    sys.exit(main())
