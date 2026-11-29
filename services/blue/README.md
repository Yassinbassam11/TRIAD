# services/blue — CNC 411 Blue Pipeline

Owners: Omar (detection, triage, gate, incidents) · Hamza (collection, normalization, SOAR) · Ganna (ML, dataset, evaluation). Tasks: BLU-01…BLU-09, AI-02, AI-03, QA-02, QA-03, UI-02, DOC-02.

## Planned module layout

```
services/blue/
├── blue/
│   ├── ingest/           BLU-01  /ingest/raw -> Redis blue.raw
│   ├── normalize/        BLU-02  parsers/{windows,auditd,suricata,opnsense,fortigate,asa,nginx}.py, enrich.py
│   ├── detect/
│   │   ├── rules/        BLU-04  engine.py + rules/*.yml (Sigma-style subset)
│   │   └── ml/           AI-03   features.py, train.py, infer.py, explain.py (SHAP)
│   ├── triage/           BLU-05  grouping.py, rag.py, narrative.py, validator.py
│   ├── gate/             BLU-06  explanation.py, policy.py (decision table), approvals.py
│   ├── soar/             BLU-07  base.py (execute/verify/rollback), opnsense.py, fortigate.py, cisco.py, winrm_ad.py, linux_nft.py, modsec.py
│   ├── incidents/        BLU-08  lifecycle.py, metrics.py, correlation.py, export.py
│   └── api.py
├── collectors/           BLU-01  Fluent Bit configs per host type
├── scenarios/            BLU-03  attack scripts + manifests (lab only)
├── playbooks/            response playbooks (also RAG context)
├── tests/fixtures/       real-format sample log lines per vendor
├── Dockerfile
└── requirements.txt
```
