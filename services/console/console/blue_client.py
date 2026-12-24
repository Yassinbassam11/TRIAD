"""Blue calls and table rows for the SOC Analyst workspace (O-08), without Streamlit so it can be unit-tested.

Two Blue services, both with BLUE_CONSOLE_KEY in X-TRIAD-Key and the signed-in user in X-TRIAD-User / X-TRIAD-Role:
- BLUE_CONSOLE_URL, blue-console-api (services/blue/blue/console_api.py): alerts, evidence events, containment log.
- BLUE_BASE_URL, the policy gate (O-05): GET /api/v1/approvals and POST /api/v1/approvals/{decision_id}
  (CONTRACTS.md section 2, services/blue/blue/gate/README.md).
"""

import json

import httpx
from jsonschema import Draft202012Validator

from console.data import find_schema
from console.grc_client import WHO, GrcClient, segment

EXPLANATION = Draft202012Validator(
    json.loads(find_schema("incident.schema.json").read_text(encoding="utf-8"))["properties"]["explanation"])
DECIDE_TIMEOUT = 60  # seconds: an approval runs the action on a device and checks it before Blue answers
# What an approval led to, by the gate's containment_status (docs/blue/SOAR_API.md): "approved" is not "blocked".
CONTAINMENT = {
    "contained": ("success", "approved and confirmed on the device."),
    "dry_run": ("warning", "approved, but nothing was changed: blue-soar is in dry-run mode (SOAR_ALLOW_EXECUTE)."),
    "denied": ("error", "approved, but blue-soar refused it. Nothing was changed."),
    "failed_containment": ("error", "approved, but the device did not confirm it. The target is NOT contained."),
}
UNCONFIRMED = ("error", "approved, but the result is not known, it may have been applied: check the containment log.")
EVENT_COLUMNS = ("timestamp_utc", "host_id", "action", "raw_log", "src_ip", "dst_ip", "user", "event_code", "source")


class BlueClient(GrcClient):
    """Same HTTP rules and errors as the GRC client, for one Blue service."""

    service = "Blue"

    def alerts(self) -> dict:
        return self.call("GET", "/internal/v1/alerts")

    def briefs(self) -> dict:
        return self.call("GET", "/internal/v1/triage")

    def events(self, event_ids: list[str]) -> dict:
        return self.call("GET", "/internal/v1/events", params=httpx.QueryParams([("id", i) for i in event_ids[:100]]))

    def containment(self) -> dict:
        return self.call("GET", "/internal/v1/containment")

    def pending(self) -> list[dict]:
        return self.call("GET", "/api/v1/approvals", params={"status": "pending"})

    def decide(self, decision_id: str, approver: str, approve: bool, comment: str) -> dict:
        return self.call("POST", f"/api/v1/approvals/{segment(decision_id)}", timeout=DECIDE_TIMEOUT,
                         json={"approver": approver, "decision": "approved" if approve else "rejected",
                               "comment": comment})


def explanation_problem(explanation: object) -> str:
    """'' when the explanation meets the contract (summary, evidence events, and a rule, features or indicators).
    Otherwise why not: the page then offers no Approve button, because nobody acts on a bare score (411 section 3)."""
    if not explanation:
        return "no explanation"
    return "; ".join(sorted("it names no rule, model features or indicators" if error.validator == "anyOf"
                            else error.message for error in EXPLANATION.iter_errors(explanation)))


def decision_result(answer: dict) -> tuple[str, str]:
    """(success, warning or error; text) for the gate's answer. Green only when nothing is left to do: rejected, or
    seen on the device. A status this page does not know counts as unknown, never as contained."""
    if answer.get("decision") == "rejected":
        return "success", "rejected. Nothing was sent to a device."
    level, text = CONTAINMENT.get(answer.get("containment_status"), UNCONFIRMED)
    detail = f" {answer['containment_detail']}." if answer.get("containment_detail") else ""
    action = f" Containment action {answer['action_id']}." if answer.get("action_id") else ""
    return level, text + detail + action


def concluded_by(explanation: dict) -> str:
    provenance = explanation.get("provenance")
    return WHO.get(provenance, provenance or "not stated")


# ---- table rows (plain dicts for st.dataframe)

def brief_label(brief: dict | None) -> str:
    """The brief's verdict and who wrote it, for one table cell. '-' = no brief (yet)."""
    if not brief:
        return "-"
    writer = {"ai_generated": "AI", "deterministic": "rule text"}.get(brief.get("provenance"), "source not stated")
    return f"{str(brief.get('verdict') or 'no verdict').replace('_', ' ')} ({writer})"


def brief_lines(brief: dict) -> list[tuple[str, str]]:
    """(sentence, what it rests on). A sentence that cites no event is marked: it is background or a guess."""
    lines = []
    for line in brief.get("lines") or []:
        ids = line.get("event_ids") or []
        more = f" and {len(ids) - 3} more" if len(ids) > 3 else ""
        lines.append((line.get("text") or "", ", ".join(ids[:3]) + more if ids else "no event cited"))
    return lines


def alert_rows(alerts: list[dict], briefs: dict[str, dict]) -> list[dict]:
    return [{"detected": a.get("detected_at"), "severity": a.get("severity") or "-", "rule": a.get("rule_id"),
             "triage brief": brief_label(briefs.get(a.get("detection_id"))),
             "ATT&CK": a.get("mitre_technique_id"), "about": a.get("entity"), "asset": a.get("asset_id") or "-",
             "method": a.get("method"), "confidence": a.get("confidence"), "incident": a.get("incident_id") or "-",
             "run": a.get("exercise_run_id") or "-", "alert": a.get("detection_id")} for a in alerts]


def event_rows(events: list[dict]) -> list[dict]:
    return [{column: event.get(column) for column in EVENT_COLUMNS} for event in events]


def feature_rows(explanation: dict) -> list[dict]:
    """The model's top features, strongest effect first. str(): one table column cannot mix numbers and text."""
    return [{"feature": f["name"], "value": str(f["value"]), "contribution": f["contribution"]}
            for f in sorted(explanation.get("features", []), key=lambda f: abs(f["contribution"]), reverse=True)]


def containment_rows(steps: list[dict]) -> list[dict]:
    """One row per action, newest first. `status` is the action's last logged step, so a block that was contained
    and later undone reads rolled_back. A guard denial and a dry run are actions too: nothing changed on a device."""
    actions: dict[str, list[dict]] = {}
    for step in sorted(steps, key=lambda s: s["id"], reverse=True):
        actions.setdefault(step["action_id"], []).append(step)
    rows = []
    for action_id, newest_first in actions.items():
        last = newest_first[0]
        done = next((s for s in newest_first if s["status"] == "contained"), None)
        rows.append({"last step": last["logged_at"], "status": last["status"], "action": last["kind"],
                     "target": last["target"], "device": last["adapter"],
                     "requested by": newest_first[-1]["requested_by"], "why": newest_first[-1]["reason"],
                     "incident": last.get("incident_id") or "-", "contained at": done["logged_at"] if done else "-",
                     "expires": (done or {}).get("expires_at") or "-", "detail": last["detail"], "id": action_id})
    return rows


def action_steps(steps: list[dict], action_id: str) -> list[dict]:
    return [{"time": s["logged_at"], "step": s["step"], "status": s["status"], "by": s["requested_by"],
             "detail": s["detail"]} for s in sorted(steps, key=lambda s: s["id"]) if s["action_id"] == action_id]
