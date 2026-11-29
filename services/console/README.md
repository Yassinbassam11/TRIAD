# services/console — TRIAD Console (Streamlit)

Owner: Ganna (shell + Trace page). Pages by owners: Omar (Blue alerts/approvals, UI-02), Ahmed (GRC, UI-03), Yassin (Red run, UI-04).

```
services/console/
├── Home.py                 shell, role selector, links
├── pages/
│   ├── 1_Trace.py          UI-01  run timeline with provenance badges
│   ├── 2_Red_Run.py        UI-04
│   ├── 3_Blue_Alerts.py    UI-02
│   ├── 4_Approvals.py      UI-02
│   ├── 5_GRC_Mapping.py    UI-03
│   ├── 6_Risk_Register.py  UI-03
│   └── 7_Optimizer_BIA.py  UI-03
└── lib/api_client.py, lib/components.py (provenance badge: text + colour)
```
