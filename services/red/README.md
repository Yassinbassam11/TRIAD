# services/red — CNC 418 Red Agent

Owner: Yassin (core) · Omar (LLM/ML, API/business-logic, web verifier modules). Tasks: Y-03, Y-05…Y-13.

## Planned module layout

```
services/red/
├── red/
│   ├── scope.py          Y-03    hard-coded ALLOWED_NETWORKS + check_url()  ← never configurable
│   ├── run_id.py         Y-03    exercise run ID check and header name
│   ├── net/              Y-03    http.py, browser.py ← the only code that sends traffic to targets
│   ├── adapters/         Y-05    http.py, browser.py, openapi.py, mitm.py, chat.py
│   ├── recon/            Y-05    attack surface map
│   ├── planner/          Y-09    state.py, scoring.py, context_classifier.py, loop.py
│   ├── verify/           Y-06    oracle.py (ABC), verdict.py, export_gate.py
│   ├── domains/
│   │   ├── web/          Y-06    xss_callback.py, sqli_blind.py, ssrf_oob.py, cors.py, clickjacking.py, session.py
│   │   ├── logic_api/    Y-07    bola.py, mass_assignment.py, workflow.py, tokens.py
│   │   └── llm/          Y-08    injection.py, prompt_extraction.py, insecure_output.py
│   ├── chains/           Y-11    capabilities.py, chain_engine.py
│   ├── report/           Y-10    finding_json.py, sarif.py (chains as codeFlows)
│   └── api.py            FastAPI: start run, status, findings, SARIF download
├── prompts/              versioned prompt templates (deliverable!)
├── payloads/             payload dictionaries (deliverable!)
├── targets/assist/       Y-08   HorusMart Assistant chatbot target (lab only)
├── tests/
├── Dockerfile
└── requirements.txt
```

## Scope guard (Y-03)
- Use `make_client()` / `make_async_client()` (`red.net.http`) or `scoped_browser_context()` (`red.net.browser`). Never build your own client or browser.
- Browser limits: WebSockets are blocked; redirects of sub-requests and of non-GET 307/308 navigations are not followed.
- Browser tests: `playwright install chromium`, then `pytest services/red -m integration`.

## README sections to complete for submission (Y-13)
Prerequisites · architecture diagram · install · `.env` · API docs (OpenAPI at `/docs`) · how to run a scoped exercise · evidence locations.
