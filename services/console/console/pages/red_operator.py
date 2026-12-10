"""Red Operator workspace (H-11): lab scope, run start, verified findings, SARIF download."""

import os
from pathlib import Path

import streamlit as st
from console.context import record, require
from console.data import finding_rows, load_findings
from red.scope import ALLOWED_NETWORKS, PINNED_HOSTS

require("red_operator")
st.title("Red run")

st.subheader("Lab scope")
st.caption("The Red allowlist is hard-coded in services/red/red/scope.py (Y-03); this page only shows it.")
st.dataframe([{"allowed": str(net)} for net in ALLOWED_NETWORKS]
             + [{"allowed": f"{name} -> {ip}"} for name, ip in PINNED_HOSTS.items()], hide_index=True)

st.subheader("Start a run")
st.info("Waiting for Y-10 (Yassin): the Red run command/endpoint does not exist yet. When it does, this button "
        "records `red.run.start` in the audit log first and then calls it.")

st.subheader("Verified findings")
folder = Path(os.environ.get("RED_REPORTS_DIR", "/reports/red"))
findings, problems, sarif_files = load_findings(folder)
if findings:
    st.dataframe(finding_rows(findings), hide_index=True, use_container_width=True)
else:
    st.write("No verified findings yet.")
for problem in problems:
    st.warning(problem)

for path in sarif_files:
    st.download_button(f"Download {path.name}", data=path.read_bytes(), file_name=path.name,
                       mime="application/sarif+json", key=f"sarif-{path.name}",
                       on_click=record, args=("red.report.download",),
                       kwargs={"target": path.name, "source": "console/red"})
