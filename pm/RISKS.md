# RISKS.md — Project Risk Register

> Reviewed weekly by the leader (PM-03). Score = Likelihood (1–5) × Impact (1–5). Status: Open / Watching / Mitigated / Occurred / Closed.

| ID | Risk | L | I | Score | Owner | Mitigation | Trigger / early warning | Status |
|---|---|---|---|---|---|---|---|---|
| R-01 | Not enough hardware to run Blue VMs, LLM and services together | 4 | 5 | 20 | Hamza | INF-03 in W1; split across 3 hosts; drop EVE-NG/Wazuh (D-003, D-007); ask for a university server; stage heavy VMs | Any host above 85% RAM in tests | Open |
| R-02 | No GPU with enough VRAM → local LLM too slow or weak | 3 | 4 | 12 | Ganna | Benchmark small models (AI-01); quantized 7–8B; hosted LLM for public/synthetic text if allowed (D-005); deterministic fallbacks | p95 latency > 20 s on planner prompts | Open |
| R-03 | Deadlines shorter than 8 weeks | 3 | 5 | 15 | Yassin | PM-02 in W1; compression plan in ROADMAP §5 | Instructor answer | Open |
| R-04 | Late integration breaks the demo | 3 | 5 | 15 | Yassin | Contracts frozen W1; walking skeleton W2; contract tests in CI; Friday integration check | Skeleton not passing by end W2 | Open |
| R-05 | Fortinet/Cisco devices cannot run or their APIs fail under trial limits | 3 | 3 | 9 | Hamza | Spike in W2 (INF-07); single deny policy + address group fits 3-policy limit; recorded-log fallback (D-008); ask instructor | Spike fails | Open |
| R-06 | LLM hallucination leads to false findings/mappings/narratives | 4 | 4 | 16 | Omar / Ahmed / Yassin | Oracles, export gate, quote checks, evidence-ID validator, review queue | Any unverified claim reaches export (test) | Open |
| R-07 | Automated containment disrupts critical services (self-DoS) | 2 | 5 | 10 | Omar | Policy gate, never-block list, expiry + rollback, approvals for tier 1–2 | Gate test fails | Open |
| R-08 | Offensive traffic leaves the lab | 1 | 5 | 5 | Yassin | Hard-coded allowlist, internal Docker networks, no NAT on VMs, preflight before every session | Preflight failure | Open |
| R-09 | Dataset too small or leaky → meaningless confusion matrix | 3 | 4 | 12 | Ganna | Split by run; ≥ 5 runs per scenario; datasheet; run IDs excluded from features | Class counts < planned; leakage check fails | Open |
| R-10 | A member becomes unavailable or misses deadlines | 3 | 4 | 12 | Yassin | Contract §7 escalation; cross-training; every task has a supporter; small tasks | Two missed check-ins | Open |
| R-11 | Workload imbalance / unfair contribution records | 3 | 3 | 9 | Yassin | Effort-based split; audits at W2/W4/W6 (PM-04) | > 20% deviation from average | Open |
| R-12 | Copyrighted standards committed to the repo | 2 | 3 | 6 | Ahmed | D-015; reviewer checklist item | Full ISO/PCI text found in PR | Open |
| R-13 | Secrets or personal data leaked in git | 2 | 4 | 8 | Hamza | `.env` ignored, gitleaks in CI, synthetic data only | gitleaks alert | Open |
| R-14 | Members cannot defend modules they did not build | 3 | 4 | 12 | Yassin | Teach-backs W4/W7, DEFENSE_QA.md, mock defenses | Mock defense failures | Open |
| R-15 | Agent over-fitted to known targets fails on the unseen target | 3 | 4 | 12 | Yassin | Teammate-modified targets; no target-specific code; recon-driven planning | Fails on modified target | Open |
| R-16 | Unseen regulation has an unusual layout and parsing fails | 3 | 3 | 9 | Ahmed | Test PDF, DOCX and HTML early; fallback page-based splitting | Clause split < 80% correct on a new doc | Open |
| R-17 | Our own LLM components get prompt-injected by attacker data | 3 | 4 | 12 | Omar | AI-04 tests; strict schemas; LLM never acts directly | Injection test passes against us | Open |
| R-18 | Evaluation licences expire or limit features (Windows 180 days, FortiGate trial limits) | 2 | 2 | 4 | Hamza | Dates recorded; snapshots; trial limits fit lab design | Licence warning | Watching |

## Occurred risks / issues log

| Date | Risk ID | What happened | Action | Result |
|---|---|---|---|---|
| | | | | |
