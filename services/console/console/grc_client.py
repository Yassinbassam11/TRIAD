"""GRC calls and table rows for the CISO / Risk Owner workspace (A-10), without Streamlit so it can be unit-tested.

The console talks to GRC only over HTTP (CLAUDE.md: services talk through REST). GRC-internal endpoints need the
console key GRC_API_KEY; the sign-off endpoints also need who is acting (X-TRIAD-User, X-TRIAD-Role), which GRC
uses for its CISO-only and "not your own proposal" rules (A-08).

Some endpoints are in GRC pull requests that may not be deployed yet. A 404 with FastAPI's default "Not Found"
means the route does not exist in this GRC build; the page then says which task it is waiting for.
"""

import re

import httpx

TREATMENTS = ("mitigate", "transfer", "avoid", "accept")


class GrcError(Exception):
    def __init__(self, message: str, status: int = 0, missing_route: bool = False) -> None:
        super().__init__(message)
        self.status = status
        self.missing_route = missing_route  # the endpoint is not in this GRC build yet


ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


def segment(value: str) -> str:
    """A typed ID that will become part of a URL path. Refuses "/", "..", "?" and "#", so a text box can never
    send the console's key to another GRC endpoint."""
    if not ID.fullmatch(value):
        raise GrcError(f"not a valid ID: {value[:40]!r} (letters, digits, '.', '_' and '-' only)")
    return value


def plain(text: object) -> str:
    """Text that people or other services wrote, shown as typed, as an inline code span. Markdown never formats,
    links or loads anything inside one. Escaping characters is not enough: bare web and email addresses would
    still become links. Line breaks become spaces, because a blank line would end the span."""
    line = " ".join(str(text).split())
    if not line:
        return ""
    fence = "`" * (max((len(run) for run in re.findall("`+", line)), default=0) + 1)  # longer than any inside
    pad = " " if line.startswith("`") or line.endswith("`") else ""                   # Markdown strips one space
    return f"{fence}{pad}{line}{pad}{fence}"


class GrcClient:
    service = "GRC"          # name in error messages; BlueClient (O-08) reuses this class

    def __init__(self, base_url: str, api_key: str, user: str, role: str,
                 transport: httpx.BaseTransport | None = None) -> None:
        self.base_url, self.transport = base_url, transport
        self.headers = {"X-TRIAD-Key": api_key, "X-TRIAD-User": user, "X-TRIAD-Role": role}

    def call(self, method: str, path: str, **kwargs) -> dict | list:
        try:
            with httpx.Client(base_url=self.base_url, timeout=5, transport=self.transport,
                              headers=self.headers) as client:
                response = client.request(method, path, **kwargs)
        except httpx.HTTPError as error:
            raise GrcError(f"{self.service} not reachable at {self.base_url}: {error}") from error
        if response.status_code >= 400:
            try:
                detail = response.json().get("detail", response.text)
            except ValueError:
                detail = response.text
            missing = response.status_code == 404 and detail == "Not Found"
            raise GrcError(f"{self.service} answered {response.status_code}: {detail}", response.status_code, missing)
        return response.json()

    def bia(self, budget: str, scenario: str | None = None) -> dict:
        params = {"budget": budget} | ({"scenario": scenario} if scenario else {})
        return self.call("GET", "/internal/v1/bia", params=params)

    def risks(self, method: str) -> dict:
        return self.call("GET", "/internal/v1/risks", params={"method": method})

    def risk_history(self) -> list:
        return self.call("GET", "/internal/v1/risks/history")

    def treatments(self) -> list:
        return self.call("GET", "/internal/v1/risks/treatments")

    def propose(self, risk_id: str, treatment: str, plan: str) -> dict:
        return self.call("POST", f"/internal/v1/risks/{segment(risk_id)}/treatment",
                         json={"treatment": treatment, "plan": plan})

    def signoff(self, risk_id: str, approve: bool, rationale: str) -> dict:
        return self.call("POST", f"/internal/v1/risks/{segment(risk_id)}/treatment/signoff",
                         json={"decision": "approve" if approve else "reject", "rationale": rationale})

    def aar(self, incident_id: str) -> dict:
        return self.call("GET", f"/internal/v1/incidents/{segment(incident_id)}/aar")

    def breach(self, incident_id: str) -> dict:
        return self.call("GET", f"/internal/v1/incidents/{segment(incident_id)}/breach")

    def trace(self, run_id: str) -> dict:
        return self.call("GET", f"/api/v1/trace/{segment(run_id)}")

    def regulation(self, code: str) -> dict:
        return self.call("GET", f"/internal/v1/regulations/{segment(code)}")

    def upload_regulation(self, code: str, filename: str, data: bytes) -> dict:
        """GRC reads the PDF before it answers, so this call may take longer than the others."""
        return self.call("POST", "/internal/v1/regulations", data={"code": segment(code)},
                         files={"file": (filename, data, "application/pdf")}, timeout=60)

    def start_mapping(self, code: str) -> dict:
        return self.call("POST", f"/internal/v1/regulations/{segment(code)}/mapping")

    def mapping(self, code: str) -> dict:
        return self.call("GET", f"/internal/v1/regulations/{segment(code)}/mapping")

    def stride(self, asset_id: str) -> dict:
        return self.call("GET", f"/internal/v1/assets/{segment(asset_id)}/stride")

    def propose_stride(self, asset_id: str) -> dict:
        return self.call("POST", f"/internal/v1/assets/{segment(asset_id)}/stride")

    def review_stride(self, asset_id: str, proposal_id: str, accept: bool, note: str) -> dict:
        path = f"/internal/v1/assets/{segment(asset_id)}/stride/{segment(proposal_id)}/review"
        return self.call("POST", path, json={"accept": accept, "note": note})

    def conflicts(self) -> dict:
        return self.call("GET", "/internal/v1/conflicts")

    def decide_link(self, code: str, run_finished_at: str, link: dict, decision: str, reason: str) -> dict:
        return self.call("POST", f"/internal/v1/regulations/{segment(code)}/mapping/decisions", json={
            "run_finished_at": run_finished_at, "obligation_id": link["obligation_id"],
            "control_id": link["control_id"], "decision": decision, "reason": reason})

    def decide_conflict(self, pair_id: str, decision: str, reason: str) -> dict:
        return self.call("POST", f"/internal/v1/conflicts/{segment(pair_id)}/decision",
                         json={"decision": decision, "reason": reason})

    def proof(self) -> dict:
        return self.call("GET", "/internal/v1/proof")

    def optimize(self, budget_egp: int, method: str, before: str) -> dict:
        return self.call("POST", "/internal/v1/optimizer",
                         json={"budget_egp": budget_egp, "method": method, "before": before})

    def drift(self) -> dict:
        return self.call("GET", "/internal/v1/drift")

    def propose_test(self, control_id: str, asset_id: str) -> dict:
        return self.call("POST", "/internal/v1/proof/requests", json={"control_id": control_id, "asset_id": asset_id})

    def decide_test(self, request_id: str, approve: bool, rationale: str) -> dict:
        return self.call("POST", f"/internal/v1/proof/requests/{segment(request_id)}/decision",
                         json={"decision": "approve" if approve else "reject", "rationale": rationale})


# ---- table rows (plain dicts for st.dataframe)

CHANGED_NAMES = {"mtd_minutes": "MTD", "rto_minutes": "RTO", "wrt_minutes": "WRT", "rpo_minutes": "RPO",
                 "backup_interval_minutes": "backup every"}


def bia_rows(data: dict) -> list[dict]:
    rows = []
    for a in data["assets"]:
        site = a.get("site") or {}
        rows.append({"asset": a["asset_id"], "tier": a["criticality_tier"],
                     "MTD": a["mtd_minutes"], "RTO": a["rto_minutes"], "WRT": a["wrt_minutes"],
                     "RPO": a["rpo_minutes"], "backup every": a["backup_interval_minutes"],
                     "changed": ", ".join(CHANGED_NAMES[f] for f in a.get("changed", [])),
                     "BIA rules": "ok" if not a["violations"] else "; ".join(v["message"] for v in a["violations"]),
                     "site": site.get("site", "-"), "within budget": site.get("within_budget")})
    return rows


def decisions_needed(data: dict) -> list[str]:
    """BIA lines the CISO must act on: rule violations and sites over the chosen budget."""
    lines = [f"{a['asset_id']}: {v['message']}" for a in data["assets"] for v in a["violations"]]
    lines += [f"{a['asset_id']}: {a['site']['reason']}" for a in data["assets"]
              if a.get("site") and not a["site"]["within_budget"]]
    return lines


def queue(treatments: list[dict]) -> dict[str, list[dict]]:
    """Split treatments by what the workspace can do with them."""
    return {"to_propose": [t for t in treatments if t["state"] == "assessed"],
            "to_sign": [t for t in treatments if t["state"] == "treatment_proposed"],
            "decided": [t for t in treatments if t["state"] == "treatment_approved"]}


VERDICT_WORDS = {"met": "met", "missed": "missed", "not_yet": "not yet"}
RUN_OF_INCIDENT = re.compile(r"^INC-(EXR-\d{8}-[A-Z0-9]+)-\d+$")


def minutes_text(value: float | None) -> str:
    """A time in minutes for a table. Text, so a missing time reads 'not measured' and the column stays one type."""
    return "not measured" if value is None else f"{value:g}"


def run_of(incident_id: str) -> str | None:
    """The exercise run an incident belongs to: INC-EXR-20261223-001-01 -> EXR-20261223-001. None if it does not fit."""
    match = RUN_OF_INCIDENT.match(incident_id.strip())
    return match.group(1) if match else None


def aar_rows(aar: dict) -> list[dict]:
    return [{"metric": c["metric"], "against": c["against"], "value (min)": minutes_text(c["value_minutes"]),
             "target (min)": minutes_text(c["target_minutes"]),
             "verdict": VERDICT_WORDS.get(c["verdict"], c["verdict"])} for c in aar["checks"]]


def time_left(seconds: int | None) -> str:
    """'47 h 59 min left' or 'overdue by 2 h 5 min'. None means GRC has no deadline to count down to."""
    if seconds is None:
        return "no deadline known"
    minutes = abs(seconds) // 60
    text = f"{minutes // 60} h {minutes % 60} min"
    return f"overdue by {text}" if seconds < 0 else f"{text} left"


def clock_rows(clocks: list[dict]) -> list[dict]:
    return [{"regulation": c["regulation"], "article": c["article"] or "not known yet", "state": c["state"],
             "deadline (UTC)": c["deadline"] or "", "time": time_left(c["remaining_sec"]),
             "send to": c["recipient"]} for c in clocks]


def step_rows(steps: list[dict]) -> list[dict]:
    return [{"within (min)": s["within_min"], "who": s["role"], "why": s["reason"], "what they do": s["duty"]}
            for s in steps]


def risk_rows(data: dict) -> list[dict]:
    """Worst current (residual) risk first. Inherent and residual come from A-06; before A-06 only the estimate."""
    rows = []
    for r in data["risks"]:
        row = {"risk": r["risk_id"], "asset": r["asset_id"], "threat": r["threat"],
               "estimate": f"{r['score']} {r['level']}"}
        if "residual_score" in r:
            row["inherent"] = f"{r['inherent_score']} {r['inherent_level']}"
            row["residual"] = f"{r['residual_score']} {r['residual_level']}"
            row["change"] = r["residual_score"] - r["score"]   # + raised by Red, back to 0 or - after Blue
        row.update(state=r["state"], treatment=r.get("treatment") or "-", approval=r.get("approval") or "-")
        rows.append((r.get("residual_score", r["score"]), row))
    return [row for _, row in sorted(rows, key=lambda pair: pair[0], reverse=True)]


def history_rows(history: list[dict]) -> list[dict]:
    return [{"time": h["at"], "risk": h["risk_id"], "value": h["field"], "likelihood": f"{h['before']} -> {h['after']}",
             "because": h["reason"], "event": h["event_id"]} for h in history]


def obligation_rows(regulation: dict) -> list[dict]:
    return [{"obligation": o["obligation_id"], "clause": o["clause_id"], "actor": o["actor"],
             "quote (checked word for word)": o["quote"], "restated by model (not checked)": o["obligation"],
             "by": o["extracted_by"]} for o in regulation.get("obligations", [])]


VERDICTS = {"met": "Met", "partly_met": "Partly met", "not_met": "Not met (framework-specific)",
            "not_reviewed": "Not reviewed", "not_applicable": "Not applicable (public body's duty)"}


def pages(first: int | None, last: int | None) -> str:
    if first is None:
        return ""
    return f"p. {first}" if first == last else f"pp. {first}-{last}"


def mapping_rows(obligations: list[dict], verdict: str | None = None) -> list[dict]:
    """One row per obligation, worst first is left to the reader: the order is the law's own. `verdict` filters."""
    return [{"obligation": o["obligation_id"], "clause": o["clause_id"], "pages": pages(o["page_start"], o["page_end"]),
             "verdict": VERDICTS[o["verdict"]],
             "controls": ", ".join(k["control_id"] for k in o["links"] if k["status"] != "rejected"),
             "why not met": " | ".join(o["reasons"])}
            for o in obligations if verdict in (None, o["verdict"])]


LINK_STATUS = {"proposed": "Waiting for the CISO", "human_approved": "Approved", "rejected": "Rejected"}


STRIDE_STATUS = {"proposed": "waiting for the CISO", "accepted": "accepted", "rejected": "rejected"}


def stride_rows(data: dict) -> list[dict]:
    return [{"id": p["proposal_id"], "category": p["stride_category"], "threat": p["threat"],
             "why this asset": p["why_this_asset"], "status": STRIDE_STATUS[p["status"]],
             "decided by": p["reviewed_by"] or "-", "note": p["review_note"] or "-"} for p in data["proposals"]]


def links_to_review(obligations: list[dict], status: str) -> list[dict]:
    """The links with this status, each with its obligation. A public body's duty is not ours, so its links need no
    decision and are left out."""
    return [k | {"obligation_id": o["obligation_id"], "clause_id": o["clause_id"], "law": o["quote"],
                 "pages": pages(o["page_start"], o["page_end"])}
            for o in obligations if o["verdict"] != "not_applicable" for k in o["links"] if k["status"] == status]


def link_decision(link: dict) -> str:
    if not link["decided_by"]:
        return f"{LINK_STATUS[link['status']]} (proposed by {link['provenance']})"
    why = f": {link['decision_reason']}" if link["decision_reason"] else ""
    return f"{LINK_STATUS[link['status']]} by {link['decided_by']} at {link['decided_at']}{why}"


CONFLICT_DECISIONS = {"conflict": "A real conflict", "no_conflict": "Not a conflict", "unsure": "Not sure yet"}


def conflict_rows(screen: dict) -> list[dict]:
    rows = []
    for pair in screen["pairs"]:
        decision = pair["decision"]
        rows.append({"candidate": pair["pair_id"], "question": pair["topic"],
                     "sides": " vs ".join(f"{s['regulation']} {s['article']}" for s in pair["sides"]),
                     "quotes ready": "yes" if pair["ready"] else "no",
                     "reviewer decision": "undecided" if decision is None else
                     CONFLICT_DECISIONS[decision["decision"]] + (" (old upload)" if decision["stale"] else "")})
    return rows


def mapped_link_rows(links: list[dict]) -> list[dict]:
    return [{"control": f"{k['control_id']}: {k['control_name']}", "control status": k["control_status"],
             "relation": k["relation"], "why": k["rationale"], "law words": k["obligation_quote"],
             "control words": k["control_quote"], "also meets": "; ".join(f"{fw} {', '.join(c)}" for fw, c
                                                                          in k["also_meets"].items()) or "none",
             "decision": link_decision(k)} for k in links]


def asset_gap_rows(gaps: list[dict]) -> list[dict]:
    return [{"asset": g["asset_id"], "framework": g["framework"], "why": g["reason"]} for g in gaps]


def control_gap_rows(gaps: list[dict]) -> list[dict]:
    return [{"control": g["control_id"], "cites": ", ".join(g["cites"]), "missing": ", ".join(g["missing"])}
            for g in gaps]


WHO = {"verified": "Verified observation", "deterministic": "Rule (deterministic)",
       "ai_generated": "AI conclusion (not checked)", "human_approved": "Human decision"}
ORDER = ("asset", "finding", "detection", "incident", "containment", "risk", "risk_update", "decision", "aar")


def trace_rows(graph: dict) -> list[dict]:
    """One row per node, in the order of the chain (BONUS-3D): who concluded it is spelled out, not a code."""
    nodes = sorted(graph["nodes"], key=lambda n: (ORDER.index(n["kind"]) if n["kind"] in ORDER else 99,
                                                  n.get("time") or ""))
    return [{"step": n["kind"], "what": n["label"], "concluded by": WHO.get(n["provenance"], n["provenance"]),
             "from": n["source_system"], "time": n.get("time", ""), "evidence": ", ".join(n.get("evidence_refs", [])),
             "id": n["id"]} for n in nodes]


def link_rows(graph: dict) -> list[dict]:
    return [{"from": lk["from"], "relation": lk["relation"], "to": lk["to"]} for lk in graph["links"]]


# ---- compliance drift (A-06, M09-03)
def optimizer_rows(plan: dict) -> list[dict]:
    """The chosen safeguards, most risk points for the money first."""
    return [{"safeguard": c["safeguard_id"], "risk": c["risk_id"], "cost (EGP)": c["cost_egp"],
             "score before": c["score_before"], "score after": c["score_after"], "points reduced": c["reduction"],
             "per 100,000 EGP": c["points_per_100k"], "control": c["control_id"] or "", "what": c["name"]}
            for c in sorted(plan["chosen"], key=lambda c: (-c["points_per_100k"], c["safeguard_id"]))]


def not_chosen_rows(plan: dict) -> list[dict]:
    chosen = {c["safeguard_id"] for c in plan["chosen"]}
    return [{"safeguard": r["safeguard_id"], "why not": r["text"]} for r in plan["reasons"]
            if r["safeguard_id"] not in chosen]


def drift_rows(flags: list[dict]) -> list[dict]:
    return [{"asset": f["asset_id"], "control": f"{f['control_id']}: {f['control_name']}",
             "claimed status": f["status"], "Red findings": ", ".join(f["finding_ids"]),
             "frameworks in doubt": ", ".join(sorted(f["refs"]))} for f in flags]


def doubt_rows(clauses: dict[str, list[str]]) -> list[dict]:
    return [{"framework": framework, "clauses": ", ".join(ids), "how many": len(ids)}
            for framework, ids in clauses.items()]


# ---- control proof (A-12 step 3)
PROOF_WORDS = {"not_tested": "not tested yet", "failed": "failed: the control did not hold",
               "fixed_waiting_retest": "fixed, waiting for a retest", "proven": "proven"}


def proof_queue(data: dict) -> dict[str, list[dict]]:
    """What the CISO can do on the Control proof tab."""
    return {"to_decide": [r for r in data["requests"] if r["status"] == "proposed"],
            "to_propose": [t for t in data["testable"] if t["can_propose"]],
            "blocked": [t for t in data["testable"] if not t["can_propose"]]}


def proof_rows(requests: list[dict]) -> list[dict]:
    return [{"request": r["request_id"], "control": r["control_id"], "asset": r["asset_id"], "decision": r["status"],
             "proof": PROOF_WORDS.get(r["proof"]["status"], r["proof"]["status"]) if r["proof"] else "-",
             "proposed by": r["proposed_by"], "decided by": r["decided_by"] or "-"} for r in requests]


def proof_step_rows(proof: dict) -> list[dict]:
    """The events that moved the status, oldest first, each with the evidence a person can open."""
    return [{"when": s["at"], "status": PROOF_WORDS.get(s["status"], s["status"]), "what": s["what"],
             "source": s["source_id"], "evidence": ", ".join(s["evidence_refs"]) or "-"} for s in proof["steps"]]
