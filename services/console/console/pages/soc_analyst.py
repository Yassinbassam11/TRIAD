"""SOC Analyst workspace. Built by Omar in O-08; this is the slot in the shared console (H-11)."""

import streamlit as st
from console.context import require

require("soc_analyst")
st.title("SOC alerts and approvals")
st.info("Omar builds this page in O-08: alert list, explanation panel, approve / reject, containment log.")
st.markdown("""
How to plug in:
- Keep this file and the `require("soc_analyst")` line at the top.
- Before an approve or reject, write the audit entry and act only if it worked:

```python
if record("containment.approve", target=incident_id, reason=analyst_note,
          details={"action": "block_ip", "ip": ip}, source="console/soc"):
    ...  # call Blue: POST /api/v1/approvals/{decision_id}
```
""")
