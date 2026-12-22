"""SOC Analyst workspace (O-08, SRS M01-06): alerts, why each was raised, approve / reject, containment log.

Blue decides and acts; this page only shows and asks (console/blue_client.py). Every decision is written to the
audit log BEFORE it is sent to the policy gate, and is not sent if that entry could not be written (H-11 rule).
Log lines, hostnames and user names can be written by an attacker, so they are shown with plain() or in a table,
never as Markdown.
"""

import os

import streamlit as st
from console.blue_client import (
    BlueClient,
    action_steps,
    alert_rows,
    concluded_by,
    containment_rows,
    event_rows,
    explanation_problem,
    feature_rows,
)
from console.context import record, require
from console.grc_client import GrcError, plain

user, role = require("soc_analyst")
st.title("SOC alerts and approvals")
key = os.environ.get("BLUE_CONSOLE_KEY", "")
reads = BlueClient(os.environ.get("BLUE_CONSOLE_URL") or "http://blue-console-api:8092", key, user, role)
gate = BlueClient(os.environ.get("BLUE_BASE_URL") or "http://blue-api:8000", key, user, role)
st.caption(f"Signed in as {user} ({role})")
st.button("Refresh")          # any click reruns the page, which reads Blue again


def show_error(error: GrcError, waiting_for: str) -> None:
    if error.missing_route:
        st.info(f"Not in this Blue build yet: waiting for {waiting_for}.")
    else:
        st.warning(plain(error))


def show_explanation(explanation: dict, place: str) -> None:
    """Summary, who concluded it, the rule or the model's features, then the log lines it cites."""
    st.markdown(f"**Why:** {plain(explanation['summary'])}")
    st.markdown(f"**Concluded by:** {concluded_by(explanation)}")
    if explanation.get("rule_id"):
        st.markdown(f"**Rule:** {plain(explanation['rule_id'])}")
    for indicator in explanation.get("indicators", []):
        st.markdown(f"- {plain(indicator)}")
    if explanation.get("features"):
        st.dataframe(feature_rows(explanation), hide_index=True, width="stretch")
        st.caption("Contribution: above 0 pushed the model towards 'attack', below 0 away from it.")
    if explanation.get("model_confidence") is not None:
        st.caption(f"Model confidence {explanation['model_confidence']:.2f}. It is not evidence by itself.")
    cited = explanation["evidence_event_ids"]
    if st.toggle(f"Show the evidence ({len(cited)} events)", key=f"evidence-{place}"):
        try:
            found = reads.events(cited)["events"]
        except GrcError as error:
            show_error(error, "blue-console-api (O-08)")
            return
        st.dataframe(event_rows(found), hide_index=True, width="stretch")
        missing = set(cited[:100]) - {event.get("event_id") for event in found}
        if missing:
            st.warning(f"{len(missing)} cited events are not in blue.events: " + plain(", ".join(sorted(missing))))


def decide(item: dict, approve: bool) -> None:
    """Button callback, so it runs before the queue is read again. A click always acts on the proposal that was on
    the screen; if someone else has answered it meanwhile, the gate refuses and the analyst is told."""
    comment = st.session_state[f"why-{item['decision_id']}"].strip()
    if not comment:
        st.session_state["soc_result"] = ("error", "Write your reason first. Nothing was sent.")
        return
    word = "approve" if approve else "reject"
    details = {name: item.get(name) for name in ("decision_id", "proposed_action", "target", "asset_id")}
    if not record(f"containment.{word}", target=str(item.get("incident_id") or item["decision_id"]), reason=comment,
                  details=details, source="console/soc"):
        return                                                       # not audited, so not sent
    try:
        answer = gate.decide(item["decision_id"], user, approve, comment)
    except GrcError as error:
        # An HTTP status = the gate refused it (for example already answered). No status = no answer arrived, and
        # the gate may still have acted: say so instead of claiming that nothing happened.
        outcome, meaning = (("failed", "not applied.") if error.status else
                            ("unconfirmed", "no answer, it may still have been applied: check the containment log."))
        record(f"containment.{word}_{outcome}", target=item["decision_id"], reason=str(error)[:500],
               source="console/soc")
        st.session_state["soc_result"] = ("error", f"{item['decision_id']}: {meaning} {error}")
    else:
        action = f" Containment action {answer['action_id']}." if answer.get("action_id") else ""
        st.session_state["soc_result"] = ("success", f"{item['decision_id']}: {answer.get('decision', word)}.{action}")


if "soc_result" in st.session_state:
    level, text = st.session_state.pop("soc_result")
    (st.success if level == "success" else st.error)(plain(text))

queue_tab, alerts_tab, log_tab = st.tabs(["Approval queue", "Alerts", "Containment log"])

with queue_tab:
    try:
        pending = gate.pending()
    except GrcError as error:
        show_error(error, "the policy gate's approval API (O-05)")
        pending = None
    if pending is not None:
        st.subheader(f"Waiting for your decision ({len(pending)})")
    for item in pending or []:
        decision_id, explanation = item["decision_id"], item.get("explanation")
        problem = explanation_problem(explanation)
        with st.container(border=True):
            st.markdown(f"**{plain(item['proposed_action'])}** on {plain(item['target'])}")
            st.markdown(f"Asset {plain(item.get('asset_id') or 'unknown')}, tier {plain(item.get('asset_tier') or '?')}"
                        f" · incident {plain(item.get('incident_id') or '-')} · {plain(item.get('created_at') or '')}")
            st.markdown(f"**Needs a human because:** {plain(item.get('reason') or 'not stated')}")
            if item.get("stale_context"):
                st.warning("The asset data was out of date when the gate decided: check the tier before you approve.")
            if problem:
                st.error(f"This proposal can only be rejected, its explanation is not valid: {plain(problem)}")
            else:
                show_explanation(explanation, decision_id)
            with st.form(f"decide-{decision_id}"):
                st.text_area("Your reason (written to the audit log)", key=f"why-{decision_id}", max_chars=500)
                left, right = st.columns(2)
                left.form_submit_button("Approve", disabled=bool(problem), on_click=decide, args=(item, True))
                right.form_submit_button("Reject", on_click=decide, args=(item, False))

with alerts_tab:
    try:
        data = reads.alerts()
        if data["note"]:
            st.info(data["note"])
        runs = sorted({a["exercise_run_id"] for a in data["alerts"] if a.get("exercise_run_id")}, reverse=True)
        run = st.selectbox("Exercise run", ["all", *runs])
        shown = [a for a in data["alerts"] if run in ("all", a.get("exercise_run_id"))]
        st.dataframe(alert_rows(shown), hide_index=True, width="stretch")
        by_id = {a["detection_id"]: a for a in shown}
        picked = st.selectbox("Explain an alert", list(by_id), index=None, placeholder="Pick an alert")
        if picked:
            why = by_id[picked].get("explanation")
            if problem := explanation_problem(why):
                st.warning(f"This alert's explanation is not valid: {plain(problem)}")
            else:
                show_explanation(why, picked)
    except GrcError as error:
        show_error(error, "blue-console-api (O-08)")

with log_tab:
    try:
        data = reads.containment()
        if data["note"]:
            st.info(data["note"])
        actions = containment_rows(data["steps"])
        st.dataframe(actions, hide_index=True, width="stretch")
        st.caption("contained: seen on the device. dry_run, denied: nothing was changed. rolled_back: undone, by hand "
                   "or because the block expired.")
        picked = st.selectbox("Show every step of an action", [a["id"] for a in actions], index=None,
                              placeholder="Pick an action")
        if picked:
            st.dataframe(action_steps(data["steps"], picked), hide_index=True, width="stretch")
    except GrcError as error:
        show_error(error, "blue-console-api (O-08)")
