import psycopg
import streamlit as st
from console.context import audit_log, require
from console.roles import ROLES, pages_for

user, role = require("home")
st.title("TRIAD console")
st.write(f"Signed in as **{user}**, role **{ROLES[role]}**.")
st.markdown("Your pages: " + ", ".join(f"**{page.title}**" for page in pages_for(role) if page.key != "home"))

st.subheader("Your recent actions")
log = audit_log()
if log is None:
    st.info("Audit log offline: set CONSOLE_DATABASE_URL.")
else:
    try:
        rows = log.recent(limit=10, actor=user)
        st.dataframe([{k: r[k] for k in ("id", "occurred_at", "action", "target", "reason", "source")} for r in rows],
                     hide_index=True, use_container_width=True)
    except psycopg.Error as error:
        st.warning(f"Audit log not reachable: {error}")
