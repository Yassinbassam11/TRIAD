# RISKS.md — Project Risk Register

> Reviewed weekly by the leader (Y-01). Score = Likelihood (1–5) × Impact (1–5). Status: Open / Watching / Mitigated / Occurred / Closed.

| ID | Risk | L | I | Score | Owner | Mitigation | Trigger / early warning | Status |
|---|---|---|---|---|---|---|---|---|
| R-01 | Hardware too small for the lab, LLMs and services (no one adds hardware) | 4 | 5 | 20 | Hamza | Fixed hardware plan (D-022): EVE-NG on Omar's laptop only; Docker not on the EVE host; Ahmed development only; lean lab; confirm Hamza's specs in H-02 | Any host above 85% RAM in tests | Open |
| R-02 | No GPU with enough VRAM → local LLM too slow or weak | 3 | 4 | 12 | Ganna | Small models (G-01); 4B-class models on 8 GB GPUs; hosted LLM for public/synthetic text only if allowed (D-005); deterministic fallbacks | p95 latency > 20 s on planner prompts | Open |
| R-03 | Deadlines shorter than 5 weeks | 3 | 5 | 15 | Yassin | Y-01 in W1; drop P1 tasks first (ROADMAP) | Instructor answer | Open |
| R-04 | Late integration breaks the demo | 3 | 5 | 15 | Yassin | Contracts frozen W1; walking skeleton W2; contract tests in CI; Friday integration check | Skeleton not passing by end W2 | Open |
| R-05 | Fortinet/Cisco devices cannot run or their APIs fail under trial limits | 3 | 3 | 9 | Hamza | Spike in W2 (H-04); FortiGate trial limits fit one deny policy; Cisco ASA only as a log parser; ask instructor | Spike fails | Open |
| R-06 | LLM hallucination leads to false findings/mappings/narratives | 4 | 4 | 16 | Omar / Ahmed / Yassin | Oracles, export gate, quote checks, evidence-ID validator, review queue | Any unverified claim reaches export (test) | Open |
| R-07 | Automated containment disrupts critical services (self-DoS) | 2 | 5 | 10 | Omar | Policy gate, never-block list, expiry + rollback, approvals for tier 1–2 | Gate test fails | Open |
| R-08 | Offensive traffic leaves the lab | 1 | 5 | 5 | Yassin | Hard-coded allowlist, internal Docker networks, no NAT on VMs, preflight before every session | Preflight failure | Open |
| R-09 | Dataset too small or leaky → meaningless confusion matrix | 3 | 4 | 12 | Ganna | Split by run; ≥ 5 runs per scenario; datasheet; run IDs excluded from features | Class counts < planned; leakage check fails | Open |
| R-10 | A member becomes unavailable or misses deadlines | 3 | 4 | 12 | Yassin | Contract §7 escalation; cross-training; every task has a supporter; small tasks | Two missed check-ins | Open |
| R-11 | Workload imbalance / unfair contribution records | 3 | 3 | 9 | Yassin | Effort-based split; audits at W2/W4 (Y-01) | > 20% deviation from average | Open |
| R-12 | Copyrighted standards committed to the repo | 2 | 3 | 6 | Ahmed | D-015; reviewer checklist item | Full ISO/PCI text found in PR | Open |
| R-13 | Secrets or personal data leaked in git | 2 | 4 | 8 | Hamza | `.env` ignored, gitleaks in CI, synthetic data only | gitleaks alert | Open |
| R-14 | Members cannot defend modules they did not build | 3 | 4 | 12 | Yassin | Explain-code round in Y-14, DEFENSE_QA.md, mock defenses | Mock defense failures | Open |
| R-15 | Agent over-fitted to known targets fails on the unseen target | 3 | 4 | 12 | Yassin | Teammate-modified targets; no target-specific code; recon-driven planning | Fails on modified target | Open |
| R-16 | Unseen regulation has an unusual layout and parsing fails | 3 | 3 | 9 | Ahmed | Test PDF, DOCX and HTML early; fallback page-based splitting | Clause split < 80% correct on a new doc | Open |
| R-17 | Our own LLM components get prompt-injected by attacker data | 3 | 4 | 12 | Omar | O-09 tests; strict schemas; LLM never acts directly | Injection test passes against us | Open |
| R-18 | Evaluation licences expire or limit features (Windows 180 days, FortiGate trial limits) | 2 | 2 | 4 | Hamza | Dates recorded; snapshots; trial limits fit lab design | Licence warning | Watching |

## Occurred risks / issues log

| Date | Risk ID | What happened | Action | Result |
|---|---|---|---|---|
| | | | | |
