# services/red — CNC 418 Red Agent

Owner: Yassin (core) · Omar (LLM/ML, API/business-logic, web verifier modules). Tasks: RED-01…RED-10, UI-04, DOC-01.

## Planned module layout

```
services/red/
├── red/
│   ├── scope.py          RED-01  hard-coded ALLOWED_NETWORKS + check_url()  ← never configurable
│   ├── adapters/         RED-02  http.py, browser.py, openapi.py, mitm.py, chat.py
│   ├── recon/            RED-02  attack surface map
│   ├── planner/          RED-03  state.py, scoring.py, context_classifier.py, loop.py
│   ├── verify/           RED-07  oracle.py (ABC), verdict.py, export_gate.py
│   ├── domains/
│   │   ├── web/          RED-06  xss_callback.py, sqli_blind.py, ssrf_oob.py, cors.py, clickjacking.py, session.py
│   │   ├── logic_api/    RED-05  bola.py, mass_assignment.py, workflow.py, tokens.py
│   │   └── llm/          RED-04  injection.py, prompt_extraction.py, insecure_output.py
│   ├── chains/           RED-08  capabilities.py, chain_engine.py
│   ├── report/           RED-09  finding_json.py, sarif.py (chains as codeFlows)
│   └── api.py            FastAPI: start run, status, findings, SARIF download
├── prompts/              versioned prompt templates (deliverable!)
├── payloads/             payload dictionaries (deliverable!)
├── targets/assist/       RED-04 HorusMart Assistant chatbot target (lab only)
├── tests/
├── Dockerfile
└── requirements.txt
```

## README sections to complete for submission (DOC-01)
Prerequisites · architecture diagram · install · `.env` · API docs (OpenAPI at `/docs`) · how to run a scoped exercise · evidence locations.
