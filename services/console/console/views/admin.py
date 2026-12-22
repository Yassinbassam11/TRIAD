"""Admin workspace (H-11): asset inventory, LLM routing, token use, audit trail with chain check."""

import json
import os

import httpx
import psycopg
import streamlit as st
from console.context import audit_log, record, require
from console.data import budget_rows, fetch_assets, llm_routing, usage_files, usage_rows

from triad_common.llm_report import PRICES

require("admin")
st.title("Admin")

st.subheader("Asset inventory (GRC API-01)")
grc = os.environ.get("GRC_BASE_URL", "http://grc-api:8000")
try:
    assets, meta = fetch_assets(grc)
    st.caption(f"{grc} · profile version {meta['profile_version']} · valid until {meta['valid_until']}")
    st.dataframe(assets, hide_index=True, use_container_width=True)
except (httpx.HTTPError, KeyError, ValueError) as error:
    st.warning(f"GRC not reachable at {grc}: {error}")

st.subheader("LLM routing")
st.caption("Local models per role (D-005, D-006). Change them in .env (LLM_MODEL_*).")
st.dataframe(llm_routing(dict(os.environ)), hide_index=True)

st.subheader("Token budgets and usage")
usage_log = usage_files(dict(os.environ))
if not usage_log:
    st.info("No usage logs yet: LLM_USAGE_LOG is not set, or no service has called an LLM (G-14).")
else:
    price = json.loads(PRICES.read_text(encoding="utf-8"))
    rows, bad = usage_rows(usage_log, price)
    ref = price.get("hosted_reference") or {}
    st.caption(f"{len(usage_log)} file(s) in {usage_log[0].parent} · real cost 0 (local models) · estimated API "
               f"cost as if on {ref.get('display_name', 'no model set')} (prices read {ref.get('read_on', 'n/a')})"
               + (f" · {bad} unreadable line(s) skipped" if bad else ""))
    st.dataframe(rows, hide_index=True, width="stretch")
    st.caption("Budgets per run and role (.env LLM_BUDGET_*). A call over budget is stopped before it reaches a model.")
    st.dataframe(budget_rows(usage_log, dict(os.environ)), hide_index=True)
    st.caption("Per run and unit cost: python -m triad_common.llm_report --log <files> --count RUN_ID:unit=N")

st.subheader("Audit trail")
log = audit_log()
if log is None:
    st.info("Audit log offline: set CONSOLE_DATABASE_URL.")
    st.stop()
left, middle, right = st.columns(3)
actor = left.text_input("Actor") or None
role = middle.text_input("Role") or None
action = right.text_input("Action starts with") or None
try:
    st.dataframe(log.recent(limit=200, actor=actor, role=role, action=action), hide_index=True,
                 use_container_width=True)
    if st.button("Check the hash chain") and record("audit.verify", source="console/admin"):
        problems = log.verify()
        if problems:
            st.error(f"{len(problems)} problem(s): " + "; ".join(f"row {i}: {p}" for i, p in problems[:10]))
        else:
            st.success("Chain intact: no row was changed, removed or inserted in between.")
except psycopg.Error as error:
    st.warning(f"Audit log not reachable: {error}")
