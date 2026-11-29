# services/grc — CNC 419 GRC Platform

Owner: Ahmed · Retrieval/evaluation: Ganna · Optimizer: Hamza. Tasks: GRC-01…GRC-13, INT-06, UI-03, DOC-03.

## Planned module layout

```
services/grc/
├── grc/
│   ├── api/              GRC-02  assets, findings, incidents, trace, audit, approvals, optimize
│   ├── ingest/           GRC-03  parsers (pdf, docx, html), clause_splitter.py, obligations.py (quote check)
│   ├── kb/               GRC-04  standards loader (licence-safe), embeddings, retrieve + rerank
│   ├── mapping/          GRC-05  judge.py (OLIR relations), checks.py, review_queue.py, report.py
│   ├── conflicts/        GRC-06  rules.py, detector.py
│   ├── risk/             GRC-07  methods/{nist80030,iso27005,octave_allegro}.py, stride.py, spof.py, register.py
│   ├── live/             GRC-08  update_rules.py, handlers.py
│   ├── bia/              GRC-09  validator.py, sites.py, sla_audit.py
│   ├── governance/       GRC-10/12/13  signoff.py, aar.py, notification.py, policy_hierarchy.py, ai_register.py
│   ├── optimizer/        GRC-11  cpsat.py, brute_force.py
│   └── trace/            INT-06  links.py, audit_chain.py
├── tests/
├── Dockerfile
└── requirements.txt
data/ (repo root): horusmart/assets.yaml, slas/, safeguards.yaml, standards/*.yaml, conflict_rules.yaml, notification_rules.yaml
```
