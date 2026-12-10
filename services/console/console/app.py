"""TRIAD console entry point (H-11).   streamlit run console/app.py

Sidebar: pick a synthetic user; the role follows from the user. Changing user is recorded as console.sign_in.
Navigation lists only the pages that role may open (console/roles.py).
"""

import streamlit as st

from console.context import record
from console.roles import ROLES, USERS, pages_for

st.set_page_config(page_title="TRIAD console", layout="wide")

with st.sidebar:
    st.markdown("### TRIAD console")
    user = st.selectbox("Signed in as (synthetic user)", list(USERS),
                        format_func=lambda name: f"{name} ({ROLES[USERS[name]]})", key="user_picker")
    st.caption("Lab only: no real accounts. Every action is written to the shared audit log.")

if st.session_state.get("user") != user:
    st.session_state["user"], st.session_state["role"] = user, USERS[user]
    record("console.sign_in", target=user, source="console")

pages = [st.Page(page.file, title=page.title, url_path=page.key, default=page.key == "home")
         for page in pages_for(st.session_state["role"])]
st.navigation(pages).run()
