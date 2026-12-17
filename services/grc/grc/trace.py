"""Trace graph of one exercise run (BONUS-3D; contract: contracts/schemas/trace.schema.json). Deterministic.

Built only from what GRC already holds, nothing is inferred:
  - the stored Red and Blue events of the run (the newest version of each finding and incident);
  - the live risk changes those events caused (grc/risk/live.py);
  - the CISO decisions on the risks they touched (A-08).
Each node keeps the provenance its producer gave it, so a reader can tell a verified observation (Red PoC) from a
deterministic rule (Blue detection rule, GRC risk rule), an AI conclusion and a human decision.
A link is only added when both of its ends are in the graph.
"""
from __future__ import annotations

from grc.intake import utc_now
from grc.risk.live import Change


def newest(events: list[dict], run_id: str, kind: str, key: str) -> dict[str, dict]:
    """object id -> its newest envelope for this run (events are in arrival order, so the last one wins)."""
    found: dict[str, dict] = {}
    for envelope in events:
        payload = envelope["payload"]
        if envelope["event_type"].startswith(kind + ".") and payload.get("exercise_run_id") == run_id:
            found[payload[key]] = envelope
    return found


def build_trace(run_id: str, events: list[dict], register: dict, scenarios: dict, history: list[Change],
                treatments: list) -> dict | None:
    """The trace graph, or None when GRC has no finding or incident for this run (404)."""
    findings = newest(events, run_id, "finding", "finding_id")
    incidents = newest(events, run_id, "incident", "incident_id")
    if not findings and not incidents:
        return None
    nodes: dict[str, dict] = {}
    links: list[tuple[str, str, str, str | None]] = []   # (from, to, relation, source_event_id)

    def node(node_id: str, kind: str, label: str, provenance: str, source: str, **extra) -> None:
        nodes[node_id] = {"id": node_id, "kind": kind, "label": label, "provenance": provenance,
                          "source_system": source, **{k: v for k, v in extra.items() if v}}

    for fid, envelope in findings.items():
        f = envelope["payload"]
        node(fid, "finding", f.get("title") or f"{f['cwe_id']} on {f['target_asset']}",
             f.get("provenance") or envelope["provenance"], envelope["source_system"],
             time=f.get("verified_at") or envelope["event_time"], source_event_id=envelope["event_id"],
             evidence_refs=f.get("evidence_refs"),
             details={"cwe_id": f["cwe_id"], "mitre_technique_id": f["mitre_technique_id"],
                      "exploit_status": f["exploit_status"], "oracle": (f.get("verified_poc") or {}).get("oracle")})
        steps = f.get("chain_steps") or []
        for asset in [f["target_asset"]] + [s["target_asset"] for s in steps
                                            if s.get("verdict") == "verified" and s.get("target_asset")]:
            links.append((fid, asset, "targets", None))

    for iid, envelope in incidents.items():
        i = envelope["payload"]
        node(iid, "incident", f"Incident on {i['target_asset']}: residual {i['residual_status']}",
             envelope["provenance"], envelope["source_system"], time=i.get("detected_at") or envelope["event_time"],
             source_event_id=envelope["event_id"], details={"status": i.get("status"),
                                                            "residual_status": i["residual_status"]})
        links.append((iid, i["target_asset"], "targets", None))
        explanation = i.get("explanation")
        if explanation:
            det = f"DET-{iid}"
            node(det, "detection", explanation["summary"], explanation.get("provenance") or envelope["provenance"],
                 envelope["source_system"], time=i.get("detected_at"), evidence_refs=explanation["evidence_event_ids"],
                 details={"rule_id": explanation.get("rule_id")})
            links.append((det, iid, "raised", None))
            links += [(det, fid, "detected", None) for fid in i.get("related_finding_ids") or []]
        if i["containment_action"] == "none":
            continue                          # nothing was done to contain it, so there is no containment to show
        approval = i.get("approval") or {}
        decision = approval.get("decision")   # approved_by is also set on a rejection
        decided = decision in ("approved", "rejected") and approval.get("approved_by")
        action = f"{i['containment_action']}" + (f", {decision} by {approval['approved_by']}" if decided else "")
        con = f"CON-{iid}"   # GRC's own ID: a value Blue chooses could overwrite another node, e.g. a Red finding
        provenance = "human_approved" if decided and decision == "approved" else envelope["provenance"]
        node(con, "containment", action, provenance,
             envelope["source_system"], time=i.get("contained_at"),
             details={"decision_id": approval["decision_id"]} if approval.get("decision_id") else None)
        links.append((con, iid, "contains", None))

    run_event_ids = {e["event_id"] for e in events if e["payload"].get("exercise_run_id") == run_id}
    names = {a["asset_id"]: a.get("name") or a["asset_id"] for a in register["assets"]}
    threats = {s["risk_id"]: (s["asset_id"], s["threat"]) for s in scenarios["scenarios"]}
    for n, change in enumerate((c for c in history if c.event_id in run_event_ids), start=1):
        asset, threat = threats[change.risk_id]
        node(change.risk_id, "risk", threat, "deterministic", "grc")
        links.append((change.risk_id, asset, "on_asset", None))
        update = f"RU-{n}"
        node(update, "risk_update", f"{change.field} likelihood {change.before} -> {change.after}: {change.reason}",
             "deterministic", "grc", time=change.at, source_event_id=change.event_id)
        links += [(update, change.risk_id, "changes", None),
                  (update, change.source_id, "caused_by", change.event_id)]

    for t in treatments:
        if t.risk_id in nodes and t.signed_by:
            node(f"DEC-{t.risk_id}", "decision", f"{t.treatment} {t.approval.lower()} by {t.signed_by}",
                 "human_approved", "grc", time=t.signed_at, details={"rationale": t.rationale})
            links.append((f"DEC-{t.risk_id}", t.risk_id, "decides", None))

    for asset in {to for _, to, relation, _ in links if relation in ("targets", "on_asset")}:
        node(asset, "asset", names.get(asset, asset), "deterministic", "grc")
    seen, unique = set(), []
    for frm, to, relation, event_id in links:
        if frm in nodes and to in nodes and (frm, to, relation) not in seen:
            seen.add((frm, to, relation))
            unique.append({"from": frm, "to": to, "relation": relation, **({"source_event_id": event_id}
                                                                             if event_id else {})})
    return {"exercise_run_id": run_id, "generated_at": utc_now(), "nodes": list(nodes.values()), "links": unique}
