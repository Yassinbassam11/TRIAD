# TRIAD — Business Model Canvas (Gate 1)

> **Status: DRAFT skeleton (6 Dec 2026).** Owner: Omar (O-12), with Ahmed (buyers, governance) and Ganna (cost numbers). Do not copy the example numbers from the instructor SRS; use our own measurements (G-01 benchmark, G-14 metering) and label every estimate.

| Block | Our answer |
|---|---|
| 1. Problem & status quo | _Top 3 failures (static scanners and logic flaws, SOC alert fatigue and black-box ML, GRC that goes stale after an exploit) and today's alternatives._ |
| 2. Customer segments & buyers | _Economic buyer (CISO, risk committee); daily users (pentesters, SOC analysts, compliance officers)._ |
| 3. Unique value proposition | _One sentence + high-level concept._ |
| 4. Solution & moat | _Verified Red PoCs (M02-M04), explainable Blue pipeline with safe SOAR (M05-M07), live GRC risk (M08-M12); moat = closed loop from exploit to residual risk and budget._ |
| 5. Key metrics | _418: % unverified findings exported (target 0), chain depth; 411: precision/recall/F1, MTTD/MTTC/MTTR; 419: mapping accuracy (G-08), time to risk update._ |
| 6. Cost structure (AI FinOps) | _Measured tokens and latency per Red run, per Blue triage, per GRC document (G-14). Local GPU cost vs the same tokens on a hosted API (estimate, say which price list and date)._ |
| 7. Revenue streams & pricing | _e.g. SaaS subscription by monitored assets + SOAR connectors; usage add-on._ |
| 8. AI governance, trust & compliance | _Synthetic data, local models, PDPL/GDPR, ISO 42001 register (A-09), human approvals (O-05, A-08)._ |
