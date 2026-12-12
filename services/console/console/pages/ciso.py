"""CISO / Risk Owner workspace. Built by Ahmed in A-10; this is the slot in the shared console (H-11)."""

import streamlit as st
from console.context import require

require("ciso")
st.title("GRC and sign-off")
st.info("Ahmed builds these pages in A-10: assets, mapping report, live risk register, BIA, optimizer, sign-off queue.")
st.markdown("""
How to plug in:
- Keep this file (or add more pages in `console/roles.py`, roles `{"ciso"}`) and the `require(...)` line.
- Before a sign-off (A-08, SRS M11-03), write the audit entry and act only if it worked:

```python
if record("risk.signoff", target=risk_id, reason=signed_rationale,
          details={"treatment": "accept"}, source="console/grc"):
    ...  # call GRC
```
""")
