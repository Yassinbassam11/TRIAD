"""CISO / Risk Owner workspace (A-10, SRS M01-06, 419-R4D). Built on the shared console (H-11).

Every tab reads GRC over HTTP (console/grc_client.py). GRC decides; this page only shows and asks.
Before a proposal or sign-off, the console writes its own audit entry and calls GRC only if that worked (H-11 rule);
GRC then writes its own entry when it applies the change, so each decision has two lines: "clicked" and "applied".
A tab whose GRC endpoint is not in this build says which task it is waiting for instead of failing.
"""

import os

import streamlit as st
from console.context import record, require
from console.grc_client import (
    CONFLICT_DECISIONS,
    LINK_STATUS,
    TREATMENTS,
    VERDICTS,
    GrcClient,
    GrcError,
    aar_rows,
    asset_gap_rows,
    bia_rows,
    clock_rows,
    conflict_rows,
    control_gap_rows,
    decisions_needed,
    doubt_rows,
    drift_rows,
    history_rows,
    link_decision,
    link_rows,
    links_to_review,
    mapped_link_rows,
    mapping_rows,
    not_chosen_rows,
    obligation_rows,
    optimizer_rows,
    pages,
    plain,
    proof_queue,
    proof_rows,
    proof_step_rows,
    queue,
    risk_rows,
    run_of,
    step_rows,
    stride_rows,
    time_left,
    trace_rows,
)

user, role = require("ciso")
st.title("GRC and sign-off")
grc = GrcClient(os.environ.get("GRC_BASE_URL", "http://grc-api:8000"), os.environ.get("GRC_API_KEY", ""), user, role)
st.caption(f"GRC at {grc.base_url} · signed in as {user} ({role})")


METHODS = ["iso27005_nist80030", "octave_allegro", "ebios_rm", "cramm_adapted", "mehari_adapted"]
BEFORE = {"estimate": "the estimate in risks.yaml", "live": "the live residual risk"}


def show_error(error: GrcError, waiting_for: str) -> None:
    if error.missing_route:
        st.info(f"Not in this GRC build yet: waiting for {waiting_for}.")
    else:
        st.warning(plain(error))


# 11 tabs do not fit on one line: let them wrap onto a second line instead of hiding behind a scroll arrow.
st.markdown("<style>[data-testid='stTabs'] [role='tablist']{flex-wrap:wrap;overflow:visible}</style>",
            unsafe_allow_html=True)

# One incident for the tabs that need one (After-action review, Breach notice), typed once.
incident_id = st.text_input("Blue incident ID (used by After-action review and Breach notice)",
                            placeholder="INC-EXR-20260101-001-01", key="incident_id").strip()

(assets_tab, risk_tab, signoff_tab, aar_tab, trace_tab, proof_tab, drift_tab, reg_tab, optimizer_tab, breach_tab,
 conflict_tab) = (
    st.tabs(["Assets and BIA", "Risk register", "Sign-off queue", "After-action review", "Trace", "Control proof",
             "Compliance drift", "Regulations", "Optimizer", "Breach notice", "Conflicts"]))

with assets_tab:
    budget = st.radio("Recovery budget", ["low", "medium", "high"], index=1, horizontal=True)
    try:
        bia = grc.bia(budget)
        names = bia.get("available_scenarios", [])
        scenario = st.selectbox("Data", ["real register", *names], key="bia_scenario",
                                format_func=lambda n: n if n == "real register" else f"what-if: {n} (synthetic)")
        if scenario != "real register":
            bia = grc.bia(budget, scenario)
            st.warning("WHAT-IF, not the register: " + plain(bia["scenario"]["description"])
                       + " The changed column names the numbers that moved. Red and Blue never see this.")
            st.dataframe([{"asset": c["asset_id"], "number": c["field"], "was": c["from"], "now": c["to"],
                           "why": c["why"]} for c in bia["scenario"]["changes"]], hide_index=True, width="stretch")
        st.dataframe(bia_rows(bia), hide_index=True, width="stretch")
        st.caption("Minutes. BIA rules: RTO + WRT <= MTD, backup interval <= RPO (A-07). Site = cheapest that "
                   "meets the RTO; over budget means the CISO must approve more budget or a longer RTO.")
        for line in decisions_needed(bia):
            st.warning(line)
        st.subheader("Third-party SLAs")
        for sla in bia["slas"]:
            if sla["findings"]:
                st.error(f"{sla['sla_id']} ({sla['provider']}): " + "; ".join(f["message"] for f in sla["findings"]))
            else:
                st.success(f"{sla['sla_id']} ({sla['provider']}): no audit findings")
    except GrcError as error:
        show_error(error, "the BIA endpoint (A-10)")

@st.fragment(run_every="10s")
def show_stride(asset_ids: list[str]) -> None:
    """The model proposes STRIDE threats for one asset; the CISO accepts or rejects each. The fragment refreshes by
    itself, because the model can take a minute."""
    st.subheader("Threats to an asset (STRIDE)")
    asset_id = st.selectbox("Asset", asset_ids, key="stride_asset")
    try:
        data = grc.stride(asset_id)
    except GrcError as error:
        show_error(error, "the STRIDE routes (A-05)")
        return
    if saved := st.session_state.pop("stride_saved", None):
        st.success(saved)
    working = data["status"] == "processing"
    if working:
        st.info("The model is working. This part refreshes every 10 seconds.")
    if data["status"] == "failed":
        st.warning("The last run failed: " + plain(data["reason"]))
    if st.button("Ask the model for threats", key=f"stride-ask-{asset_id}", disabled=working) and record(
            "stride.propose", target=asset_id, source="console/grc"):
        try:
            grc.propose_stride(asset_id)
            st.rerun(scope="fragment")
        except GrcError as error:
            st.error(plain(error))
    if not data["proposals"]:
        st.caption("No threat proposed for this asset yet.")
        return
    st.dataframe(stride_rows(data), hide_index=True, width="stretch")
    st.caption("Proposed by a model and not checked for truth. An accepted threat is a record only: it changes no "
               "risk score. Kept until GRC restarts.")
    waiting = {p["proposal_id"]: p for p in data["proposals"] if p["status"] == "proposed"}
    if not waiting:
        return
    pid = st.selectbox("Decide on", list(waiting), key=f"stride-pick-{asset_id}",
                       format_func=lambda i: f"{i} · {waiting[i]['stride_category']}")
    st.markdown(f"**{waiting[pid]['stride_category']}**: {plain(waiting[pid]['threat'])}  \n"
                f"Why this asset: {plain(waiting[pid]['why_this_asset'])}")
    # the threat is part of every key: an old reason or click cannot land on another threat
    note = st.text_input("Reason (at least 10 characters, needed to reject)", key=f"stride-note-{pid}")
    for column, accept, label in zip(st.columns(4), (True, False), ("Accept threat", "Reject threat"), strict=False):
        if column.button(label, key=f"stride-{accept}-{pid}") and record(
                f"stride.{'accept' if accept else 'reject'}", target=pid, source="console/grc",
                reason=note.strip() or "no comment"):
            try:
                grc.review_stride(asset_id, pid, accept, note)
                st.session_state["stride_saved"] = f"Saved: {pid} {'accepted' if accept else 'rejected'}."
                st.rerun(scope="fragment")
            except GrcError as error:
                st.error(plain(error))


with risk_tab:
    method = st.selectbox("Method", METHODS)
    try:
        risks = grc.risks(method)
        st.dataframe(risk_rows(risks), hide_index=True, width="stretch")
        st.caption(f"Scale: {risks['scale']}. Estimate from data/horusmart/risks.yaml. Inherent rises when Red "
                   "verifies an attack; residual drops when Blue contains or remediates it (A-06).")
    except GrcError as error:
        show_error(error, "the risk engine (#75) and the risk register endpoint (A-10)")
    st.subheader("What changed and why")
    try:
        history = grc.risk_history()
        if history:
            st.dataframe(history_rows(history), hide_index=True, width="stretch")
        else:
            st.caption("No change yet: no verified Red finding or Blue containment received.")
    except GrcError as error:
        show_error(error, "live risk updates (A-06)")
    try:
        asset_ids = [a["asset_id"] for a in grc.bia("medium")["assets"]]
    except GrcError as error:
        show_error(error, "the asset list (A-10)")
    else:
        show_stride(asset_ids)

with signoff_tab:
    try:
        groups = queue(grc.treatments())
    except GrcError as error:
        show_error(error, "risk treatment and sign-off (#86)")
        groups = None
    if groups is not None:
        st.subheader(f"Waiting for your signature ({len(groups['to_sign'])})")
        for t in groups["to_sign"]:
            with st.form(f"sign-{t['risk_id']}"):
                st.markdown(f"**{t['risk_id']}**: {t['treatment']}, proposed by {plain(t['proposed_by'])}  \n"
                            f"{plain(t['plan'])}")
                rationale = st.text_area("Rationale (written to the audit log)", key=f"why-{t['risk_id']}")
                approve, reject = st.columns(2)
                decision = ("approve" if approve.form_submit_button("Approve")
                            else "reject" if reject.form_submit_button("Reject") else None)
            if decision and record("risk.signoff", target=t["risk_id"], reason=rationale,
                                   details={"decision": decision, "treatment": t["treatment"]}, source="console/grc"):
                try:
                    grc.signoff(t["risk_id"], decision == "approve", rationale)
                    st.success(f"{t['risk_id']}: {decision}d.")
                except GrcError as error:  # GRC's rules: CISO only, not your own proposal, rationale length
                    st.error(plain(error))

        st.subheader(f"Propose a treatment ({len(groups['to_propose'])} assessed)")
        if groups["to_propose"]:
            with st.form("propose"):
                risk_id = st.selectbox("Risk", [t["risk_id"] for t in groups["to_propose"]])
                treatment = st.selectbox("Treatment", TREATMENTS)
                plan = st.text_area("Plan (for accept: why nothing will be done)")
                sent = st.form_submit_button("Propose")
            if sent and record("risk.treatment_propose", target=risk_id, reason=plan,
                               details={"treatment": treatment}, source="console/grc"):
                try:
                    grc.propose(risk_id, treatment, plan)
                    st.success(f"{risk_id}: {treatment} proposed. Another CISO / Risk Owner must sign it.")
                except GrcError as error:
                    st.error(plain(error))

        st.subheader(f"Decided ({len(groups['decided'])})")
        st.dataframe([{k: t[k] for k in ("risk_id", "treatment", "approval", "signed_by", "signed_at", "rationale")}
                      for t in groups["decided"]], hide_index=True, width="stretch")

with aar_tab:
    if not incident_id:
        st.caption("Type the Blue incident ID above.")
    else:
        try:
            aar = grc.aar(incident_id)
            st.dataframe(aar_rows(aar), hide_index=True, width="stretch")
            for note in aar.get("notes", []):
                st.info(plain(note))
            st.caption("not yet = the time cannot be measured yet (the incident is not recovered); "
                       "not measured = no value.")
            st.caption(f"{plain(aar['asset_id'])} (tier {aar['tier']}) · {plain(aar['technique'])} · {aar['status']}, "
                       f"{aar['provenance']}: rules only, no model")
            for s in aar["suggestions"]:
                st.markdown(f"- **{plain(s['text'])}**: {plain(s['reason'])}")
        except GrcError as error:
            show_error(error, "the after-action review (#87)")

with trace_tab:
    run_id = st.text_input("Exercise run ID", placeholder="EXR-20261215-001", key="trace_run").strip()
    from_incident = run_of(incident_id)
    if from_incident and from_incident != run_id:
        st.button(f"Use the run of the incident above: {from_incident}", key="use_run",
                  on_click=lambda: st.session_state.update(trace_run=from_incident))
    if run_id:
        try:
            graph = grc.trace(run_id)
            st.dataframe(trace_rows(graph), hide_index=True, width="stretch")
            st.caption("Concluded by: verified observation (Red proof), rule, AI conclusion (not checked) or human "
                       "decision, as each producer labelled it (BONUS-3D).")
            with st.expander("Links"):
                st.dataframe(link_rows(graph), hide_index=True, width="stretch")
        except GrcError as error:
            show_error(error, "the trace endpoint (BONUS-3D)")

with proof_tab:
    try:
        proof = grc.proof()
    except GrcError as error:
        show_error(error, "control proof (A-12 step 3)")
        proof = None
    if proof is not None:
        groups = proof_queue(proof)
        st.subheader(f"Tests waiting for your decision ({len(groups['to_decide'])})")
        for r in groups["to_decide"]:
            with st.form(f"proof-{r['request_id']}"):
                st.markdown(f"**{r['request_id']}**: {plain(r['control_name'])} on {plain(r['asset_id'])}, proposed by "
                            f"{plain(r['proposed_by'])}  \nRed will try: {plain(r['attempt'])}  \n"
                            f"The control holds if: {plain(r['pass_when'])}")
                rationale = st.text_area("Rationale (written to the audit log)", key=f"proof-why-{r['request_id']}")
                approve, reject = st.columns(2)
                decision = ("approve" if approve.form_submit_button("Approve test")
                            else "reject" if reject.form_submit_button("Reject test") else None)
            if decision and record("proof.test_decide", target=r["request_id"], reason=rationale,
                                   details={"decision": decision, "control_id": r["control_id"],
                                            "asset_id": r["asset_id"]}, source="console/grc"):
                try:
                    grc.decide_test(r["request_id"], decision == "approve", rationale)
                    st.success(f"{r['request_id']}: {decision}d.")
                except GrcError as error:  # GRC's rules: CISO only, not your own proposal, rationale length
                    st.error(plain(error))

        st.subheader(f"Propose a test ({len(groups['to_propose'])} possible)")
        if groups["to_propose"]:
            with st.form("proof-propose"):
                choice = st.selectbox("Control and asset", [t["request_id"] for t in groups["to_propose"]])
                sent = st.form_submit_button("Propose test")
            if sent:
                picked = next(t for t in groups["to_propose"] if t["request_id"] == choice)
                if record("proof.test_propose", target=choice, details={"control_id": picked["control_id"],
                                                                         "asset_id": picked["asset_id"]},
                          source="console/grc"):
                    try:
                        grc.propose_test(picked["control_id"], picked["asset_id"])
                        st.success(f"{choice} proposed. Another CISO must approve it before Red may run it.")
                    except GrcError as error:
                        st.error(plain(error))
        for t in groups["blocked"]:
            st.caption(f"{plain(t['request_id'])}: {plain(t['why_not'])}")

        st.subheader("Control proof")
        if proof["requests"]:
            st.dataframe(proof_rows(proof["requests"]), hide_index=True, width="stretch")
        else:
            st.caption("No test requested yet.")
        for r in proof["requests"]:
            if r["proof"]:
                with st.expander(f"{r['request_id']}: {r['proof']['reason']}"):
                    if r["proof"]["steps"]:
                        st.dataframe(proof_step_rows(r["proof"]), hide_index=True, width="stretch")
                    else:
                        st.caption("Approved. No matching Red finding or Blue result yet.")
        st.caption("Approving is a record, not a command: Red's API has no way to read it (contracts are frozen, "
                   "D-025). A Red operator runs the test in the lab; the result arrives as a normal finding, and the "
                   "status is worked out from the stored Red and Blue events by rules only (no model). "
                   "Proven by Blue's virtual patch means the attack is blocked at the WAF, not that the code is fixed.")

with drift_tab:
    try:
        drift = grc.drift()
        if drift["flags"]:
            st.warning(f"{len(drift['flags'])} control claims are in doubt: Red verified an attack on an asset the "
                       f"control says it protects ({drift['verified_findings']} verified finding(s)).")
            st.dataframe(drift_rows(drift["flags"]), hide_index=True, width="stretch")
            st.subheader("Clauses to re-check")
            st.dataframe(doubt_rows(drift["clauses_in_doubt"]), hide_index=True, width="stretch")
            with st.expander("Why each control is flagged"):
                for flag in drift["flags"]:
                    st.markdown(f"- {plain(flag['reason'])}")
        else:
            st.success("No control is in doubt: no verified Red finding has been received yet."
                       if not drift["verified_findings"] else "No control is in doubt.")
        st.caption("Rule: a verified Red finding flags every implemented or partial control that lists the attacked "
                   "asset (rule A, A-06). The catalog does not say which control an attack beat, so the CISO narrows "
                   "it down when re-checking; planned controls claim nothing and are not flagged. Nothing here is "
                   "decided by a model. Closing a flag after a re-check is not built: the flag stays while the "
                   "finding exists.")
    except GrcError as error:
        show_error(error, "the compliance drift endpoint (A-06, M09-03)")

SHOWN_AT_MOST = 50  # obligation cards on screen at once: a long law has hundreds; the table above lists all



def review_links(code: str, run: dict) -> None:
    """The CISO reads one link at a time and approves or rejects it. There is no "approve all" on purpose: the
    review is only worth something if a person reads each link."""
    totals = run["totals"]
    st.subheader("Review the links")
    st.markdown(f"**{totals['waiting']}** waiting · **{totals['approved']}** approved · "
                f"**{totals['rejected']}** rejected")
    if saved := st.session_state.pop(f"rv-saved-{code}", None):
        st.success(saved)
    status = st.selectbox("Show links", list(LINK_STATUS), format_func=LINK_STATUS.get, key=f"rv-status-{code}")
    links = links_to_review(run["obligations"], status)
    if not links:
        st.info("No link here.")
        return
    names = {f"{k['obligation_id']} -> {k['control_id']}": k for k in links}
    # the run is part of every key: after "Map again", an old choice or click cannot land on a new link
    name = st.selectbox("Link", list(names), key=f"rv-link-{code}-{run['finished_at']}-{status}")
    link = names[name]
    left, right = st.columns(2)
    with left:
        st.markdown(f"**The law** ({plain(link['clause_id'])}, {plain(link['pages'])})")
        st.markdown(f"> {plain(link['law'])}")
        st.markdown(f"Words used: {plain(link['obligation_quote'])}")
    with right:
        st.markdown(f"**The control** ({plain(link['control_id'])}, {plain(link['control_status'])})")
        st.markdown(f"> {plain(link['control_name'])}: {plain(link['control_description'])}")
        st.markdown(f"Words used: {plain(link['control_quote'])}")
    st.markdown(f"The model says **{link['relation'].replace('_', ' ')}**: {plain(link['rationale'])}")
    st.caption("Approve only if the control really does this and the relation is right. The model often says "
               "'equivalent' when it is only partly true.")
    if link["decided_by"]:
        st.info(plain(link_decision(link)))
    if run["stale"]:
        st.caption("Map again before you decide: these links belong to the old text.")
        return
    key = f"{code}-{run['finished_at']}-{name}"
    reason = st.text_input("Reason (at least 10 characters, needed to reject)", key=f"rv-reason-{key}")
    for column, decision, label in zip(st.columns(4), ("approve", "reject"), ("Approve link", "Reject link"),
                                       strict=False):
        if column.button(label, key=f"rv-{decision}-{key}") and record(
                f"mapping.link_{decision}", target=name, source="console/grc",
                reason=reason.strip() or "no comment"):
            try:
                grc.decide_link(code, run["finished_at"], link, decision, reason)
            except GrcError as error:
                st.error(plain(error))
            else:
                st.session_state[f"rv-saved-{code}"] = f"Saved: {decision} {name}."
                st.rerun()  # the counts, the verdicts and the next waiting link


@st.fragment(run_every="10s")
def show_mapping(code: str) -> None:
    """The control mapping of one regulation (A-04). A run is one model call per obligation, so this view asks GRC
    again every 10 s. The CISO approves or rejects each link in review_links()."""
    try:
        run = grc.mapping(code)
    except GrcError as error:
        if error.status != 404 or error.missing_route:
            show_error(error, "the mapping endpoint (A-04)")
            return
        run = None  # a normal state: nobody has started a run for this regulation yet
    decided = run["totals"]["approved"] + run["totals"]["rejected"] if run and run["status"] == "done" else 0
    sure = not decided or st.checkbox(f"Start again and lose {decided} review decision(s)", key=f"map-sure-{code}")
    if st.button("Map to controls" if run is None else "Map again", key=f"map-{code}", disabled=not sure):
        if record("mapping.start", target=code, source="console/grc",
                  reason="Map the checked obligations to the control catalog (the model proposes, rules check)"):
            try:
                grc.start_mapping(code)
                st.success("Mapping started. This view updates by itself.")
            except GrcError as error:
                st.error(plain(error))
        return
    if run is None:
        st.info("No mapping run yet. The model proposes which controls meet each obligation; fixed rules then check "
                "every quote. It takes one model call per obligation.")
        return
    if run["status"] == "processing":
        st.info(f"Mapping is running (started {plain(run['started_at'])} by {plain(run['started_by'])}).")
        return
    if run["status"] == "failed":
        st.error(f"The mapping run failed: {plain(run['reason'])}")
        return
    if run["stale"]:
        st.warning("The regulation was uploaded again after this run: these results belong to the old text. "
                   "Map again.")
    totals = run["totals"]
    st.markdown(f"**{totals['obligations']} obligations** · {totals['links']} links accepted · "
                f"{totals['framework_specific']} marked framework-specific · {totals['refused']} proposals refused")
    for column, name in zip(st.columns(len(VERDICTS)), VERDICTS, strict=True):
        column.metric(VERDICTS[name], totals[name])
    st.caption(plain(run["note"]))
    review_links(code, run)
    st.subheader("All obligations")
    choice = st.selectbox("Show", ["all", *VERDICTS], format_func=lambda v: "All obligations" if v == "all"
                          else VERDICTS[v], key=f"map-filter-{code}")
    wanted = None if choice == "all" else choice
    st.dataframe(mapping_rows(run["obligations"], wanted), hide_index=True, width="stretch")
    shown = [o for o in run["obligations"] if wanted in (None, o["verdict"])]
    for o in shown[:SHOWN_AT_MOST]:
        with st.expander(f"{o['obligation_id']} ({o['clause_id']}): {VERDICTS[o['verdict']]}"):
            st.markdown(f"Law: {plain(o['quote'])}")
            for reason in o["reasons"]:
                label = "Not applicable" if o["verdict"] == "not_applicable" else "Gap"
                st.markdown(f"- {label}: {plain(reason)}")
            if o["links"]:
                st.dataframe(mapped_link_rows(o["links"]), hide_index=True, width="stretch")
    if len(shown) > SHOWN_AT_MOST:
        st.caption(f"Cards for the first {SHOWN_AT_MOST} of {len(shown)} only; the table above lists all of them.")
    with st.expander(f"Proposals refused by the checks ({len(run['refused'])})"):
        st.dataframe([{"obligation": r["obligation_id"], "control": r["control_id"] or "framework-specific",
                       "why refused": r["reason"]} for r in run["refused"]], hide_index=True, width="stretch")
    with st.expander(f"Assets that follow a framework no implemented control cites ({len(run['asset_gaps'])})"):
        st.dataframe(asset_gap_rows(run["asset_gaps"]), hide_index=True, width="stretch")
    with st.expander(f"Controls that meet one framework but not another ({len(run['control_gaps'])})"):
        st.dataframe(control_gap_rows(run["control_gaps"]), hide_index=True, width="stretch")
    st.info(plain(run["conflicts"]))
    st.download_button("Download the report (Markdown)", run["markdown"], file_name=f"mapping_{code}.md",
                       mime="text/markdown", key=f"map-download-{code}")


def upload_form() -> None:
    """Send a new law to GRC (A-03). Uploading a code again replaces its text and makes old mappings stale."""
    with st.expander("Upload a regulation (PDF)"):
        new_code = st.text_input("Code for the new regulation", placeholder="SAPDPL", key="upload_code").strip()
        pdf = st.file_uploader("Regulation PDF", type="pdf", key="upload_file")
        replace = True
        if new_code:
            try:
                grc.regulation(new_code)
                replace = st.checkbox(f"Replace the regulation already uploaded as {plain(new_code)}",
                                      key=f"upload-replace-{new_code}")
            except GrcError as error:
                if error.status != 404 or error.missing_route:
                    show_error(error, "regulation upload and obligations (#82)")
                    return
        if not st.button("Upload and read", key="upload_send", disabled=not (new_code and pdf and replace)):
            return
        if record("regulation.upload", target=new_code, source="console/grc", details={"filename": pdf.name},
                  reason="Upload a regulation for obligation extraction"):
            try:
                sent = grc.upload_regulation(new_code, pdf.name, pdf.getvalue())
            except GrcError as error:
                st.error(plain(error))
                return
            st.session_state["reg_code"] = new_code  # show it below: that box is not drawn yet
            st.success(f"Received {sent['pages']} pages and {sent['clause_count']} clauses. The model is reading them; "
                       "this takes many minutes. Press r to see the status.")


with reg_tab:
    upload_form()
    code = st.text_input("Regulation code", placeholder="GDPR", key="reg_code")
    if code:
        try:
            regulation = grc.regulation(code.strip())
            st.markdown(f"**{plain(regulation['code'])}** · {plain(regulation['filename'])} · {regulation['status']}"
                        + (f" ({plain(regulation['reason'])})" if regulation.get("reason") else ""))
            st.dataframe(obligation_rows(regulation), hide_index=True, width="stretch")
            if regulation.get("rejected"):
                st.caption(f"{len(regulation['rejected'])} model quotes refused: not found word for word in the law.")
            if regulation.get("skipped"):
                clauses = sorted({s["clause_id"] for s in regulation["skipped"]})
                st.warning(f"{len(regulation['skipped'])} part(s) of the text were NOT read: the model gave no valid "
                           f"answer. A person must read them: {plain(', '.join(clauses))}.")
        except GrcError as error:
            show_error(error, "regulation upload and obligations (#82)")
    if code:
        show_mapping(code.strip())
    else:
        st.info("Type the code of an uploaded regulation to see its obligations and map them to controls.")

with optimizer_tab:
    budget_box, method_box, before_box = st.columns(3)
    budget_egp = budget_box.number_input("Budget (EGP)", min_value=0, value=100_000, step=10_000, key="opt_budget")
    opt_method = method_box.selectbox("Risk method", METHODS, key="opt_method")
    before = before_box.selectbox("Risk before", list(BEFORE), format_func=BEFORE.get, key="opt_before")
    try:
        plan = grc.optimize(budget_egp, opt_method, before)
    except GrcError as error:
        show_error(error, "the safeguard optimizer (G-07)")
    else:
        st.markdown(f"**{plan['total_reduction']:g} risk points reduced** · cost {plan['total_cost_egp']:,} EGP · "
                    f"{plan['budget_left_egp']:,} EGP left · {plan['points_per_100k']:g} points per 100,000 EGP")
        if plan["chosen"]:
            st.dataframe(optimizer_rows(plan), hide_index=True, width="stretch")
        else:
            st.info("No safeguard is chosen: none fits this budget, or none lowers the score with this method.")
        st.caption("Synthetic: every cost and every after-likelihood is a team assumption. Costs are one-time only (no "
                   "running cost). At most one safeguard per risk, so combined effects are not modelled. This only "
                   "recommends: a treatment still needs a CISO sign-off.")
        for warning in plan["warnings"]:
            st.warning(plain(warning))
        left_out = not_chosen_rows(plan)
        with st.expander(f"Why the others were not chosen ({len(left_out)})"):
            st.dataframe(left_out, hide_index=True, width="stretch")


@st.fragment(run_every="30s")
def show_breach(incident_id: str) -> None:
    """Asks GRC again every 30 seconds, so the countdown moves without a click. GRC works the time out."""
    try:
        data = grc.breach(incident_id)
    except GrcError as error:
        show_error(error, "the breach-notice endpoint (A-08, M12-03)")
        return
    st.caption(f"{plain(data['asset_id'])} · time now (UTC) {plain(data['now'])}")
    if not data["clocks"]:
        st.success("No breach clock: this incident is a false positive, or the asset is not under a breach law.")
    for clock in data["clocks"]:
        line = f"{clock['regulation']} {clock['article'] or ''}: {time_left(clock['remaining_sec'])}. {clock['reason']}"
        {"overdue": st.error, "due_soon": st.warning}.get(clock["state"], st.info)(plain(line))
        if clock["follow_up"]:
            st.caption(f"After the report ({clock['regulation']}): {plain(clock['follow_up'])}")
    if data["clocks"]:
        st.dataframe(clock_rows(data["clocks"]), hide_index=True, width="stretch")
    for notice in data["notices"]:
        with st.expander(f"Draft notice to the {plain(notice['recipient'])} (draft, not sent)"):
            for section in notice["sections"]:
                gap = " (a person must fill this in)" if section["needs_human"] else ""
                st.markdown(f"**{section['clause']}: {section['title']}**{gap}")
                st.markdown(plain(section["text"]))
    st.subheader("Who must be told")
    st.dataframe(step_rows(data["escalation"]["steps"]), hide_index=True, width="stretch")
    for note in data["escalation"]["notes"]:
        st.caption(plain(note))
    st.caption(f"{data['needs_human']} The minutes in the table are GRC estimates the CISO can change "
               "(data/horusmart/csirt.yaml). Nothing here sends a message.")


with breach_tab:
    if incident_id:
        show_breach(incident_id)
    else:
        st.caption("Type the Blue incident ID above.")


def show_side(side: dict) -> None:
    """One regulation of a candidate pair: document, article, pages and the checked quotes."""
    st.markdown(f"**{plain(side['regulation'])} · {plain(side['article'])}**")
    st.caption(f"Document: {plain(side['document'] or 'not uploaded')}")
    if side["status"] != "ok":
        st.warning(plain(side["note"]))
    for obligation in side["obligations"]:
        st.markdown(f"> {plain(obligation['quote'])}")
        st.caption(f"{plain(obligation['clause_id'])}, {pages(obligation['page_start'], obligation['page_end'])}, "
                   f"{plain(obligation['obligation_id'])}")


with conflict_tab:
    try:
        screen = grc.conflicts()
    except GrcError as error:
        show_error(error, "the conflict screen (A-04, OQ-04)")
        screen = None
    if screen:
        st.caption(plain(screen["note"]))
        counts = screen["counts"]
        st.markdown(f"**{counts['conflict']}** marked a real conflict · **{counts['no_conflict']}** not a conflict · "
                    f"**{counts['unsure']}** not sure · **{counts['undecided']}** undecided")
        st.dataframe(conflict_rows(screen), hide_index=True, width="stretch")
        for pair in screen["pairs"]:
            with st.expander(f"{pair['pair_id']}: {plain(pair['topic'])}"):
                st.markdown(f"Why it was flagged: {plain(pair['why'])}")
                left, right = st.columns(2)
                with left:
                    show_side(pair["sides"][0])
                with right:
                    show_side(pair["sides"][1])
                current_decision = pair["decision"]
                if current_decision:
                    st.info(f"Decision: {CONFLICT_DECISIONS[current_decision['decision']]} by "
                            f"{plain(current_decision['decided_by'])} at {plain(current_decision['decided_at'])}. "
                            f"Reason: {plain(current_decision['reason'])}"
                            + (" This was decided before a regulation was uploaded again: read it again."
                               if current_decision["stale"] else ""))
                if not pair["ready"]:
                    st.caption("A decision needs both quotes.")
                    continue
                choice = st.selectbox("Your decision", list(CONFLICT_DECISIONS), format_func=CONFLICT_DECISIONS.get,
                                      key=f"cf-choice-{pair['pair_id']}")
                reason = st.text_area("Reason (at least 10 characters)", key=f"cf-reason-{pair['pair_id']}")
                if st.button("Save decision", key=f"cf-save-{pair['pair_id']}"):
                    if record("conflict.decide", target=pair["pair_id"], source="console/grc",
                              reason=f"{choice}: {reason.strip()}"):
                        try:
                            grc.decide_conflict(pair["pair_id"], choice, reason)
                            st.success("Saved. Reload the tab to see it.")
                        except GrcError as error:
                            st.error(plain(error))
