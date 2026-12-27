# CHANGELOG.md

All important changes to the project plan, contracts and system. Newest first.
Format: date — type — description (task/decision IDs). Types: plan, contract, feature, fix, docs, infra, decision.

## [Unreleased]

### 2026-12-27 — feat — sahm, a Red-only interactive console (Y-13 family)

- `services/red/scripts/sahm.py`: a REPL (Windows and Linux) that is a thin shell over existing Red code only — no new attack logic. Reuses `demo_menu.py`'s `build_checks()`/`run_check()` for menu entries 1-11, wraps the `_verify_*.py` Juice Shop variants (SQLi error/union/time-blind, XSS reflected/DOM) as entries 12-16, and wires in ten more existing `red.domains.web.*` modules that had no menu entry anywhere before (entries 17-26: DVWA generic/error/union/time-blind SQLi, DVWA reflected/DOM/stored XSS, crAPI vehicle BOLA, chatbot insecure-output handling) — every attack in that package now has a menu entry, grouped into 9 families. `list` shows the families first (e.g. "1) SQL Injection (SQLi) (8 attacks)"); `list <n>|<name>` (e.g. `list sqli`) drills into one family's own attacks with their `run <n>` numbers; `list all` prints every entry at once. Reuses `export_chain_to_grc.py`'s own `run()` unchanged for `mode integrated`'s one GRC send (menu entry 8 only). `brain` and `evade` report truthfully that the codebase has no rule-based planner mode and no wired WAF-evasion path, instead of faking either. Every request still goes through the hard-coded scope guard. Tests: `services/red/tests/test_sahm.py`. Docs: `docs/red/SAHM_CONSOLE.md`.

### 2026-12-27 — chore — G-12 Completed

- Evidence: live run EXR-20261226-AI204 of `scripts/full_loop.py`, with Hamza as support; limits are in the task file.

### 2026-12-26 — feat — Red, Blue and GRC in one live run (G-12)

- `scripts/full_loop.py`: Red reads the assets from GRC, its AI planner chooses the attack, Blue detects it and writes a brief, a person types `yes`, the virtual patch blocks it, and the GRC trace shows the run. PASS only if finding, alert, incident, containment and risk update belong to the same run ID.
- Limits: one target and one patchable attack type were run, on one laptop, without the lab network. `purple_run.py` stays the standalone mode and points to it. Evidence: `docs/evidence/int/2026-12-26_full-loop_services-host.md`.
### 2026-12-26 — chore — G-10 Completed

- Trace tab shows a saved run and both course reports point to the model cards.

### 2026-12-26 — feat — Six standalone SQLi/XSS variant modules against DVWA, not wired in (Y-09)

- `sqli_error_based`, `sqli_union_based`, `sqli_time_blind` (the first live `SLEEP()` target in
  this codebase) and `xss_reflected`, `xss_stored`, `xss_dom` all live-verified against DVWA.
  New shared `dvwa_auth.py` helper. None of the six are added to `default_actions()` -- standalone
  and additive only, per the task. A real bug found and fixed live is reported in
  `docs/evidence/red/2026-12-26_dvwa-sqli-xss-variants.md`, not hidden.

### 2026-12-26 — docs — CNC 418 final report PDF (Y-13)

- Added `docs/reports/418/Team_TRIAD_CNC418_Report.tex` and `docs/reports/418/build.py`, matching `docs/reports/411`'s LaTeX style/template (same preamble, header, ADR table, figure conventions). Builds a 10-page PDF with `pdflatex`.
- Content is adapted from `docs/red/REPORT_418.md`, refreshed with today's numbers (test counts, Ganna's updated task table) and a fresh live run of the required multi-step attack chain (step 1 forge an `alg: none` JWT, step 2 cross-account BOLA, step 3 admin-only endpoint; all 3 steps verified against the live crAPI lab, run id `EXR-20261226-RPT418`). The resulting finding JSON and SARIF document are committed at `docs/evidence/red/2026-12-26_y13-report-chain-rerun.json` / `.sarif.json`, and validated against `contracts/schemas/finding.schema.json`.
- The report states plainly, rather than fabricating, that Red has no console/UI to screenshot (unlike Blue/GRC); CLI/JSON/SARIF listings stand in for screenshots. Also honestly flags: no live GRC pull inside the planner, Blue export not proven live, no live WAF run, no run against a teammate-modified target, and the planner step-budget bug from the FinOps evidence.

### 2026-12-26 — docs — REPORT_418.md: scope the "no data leaves the machine" claim to the planner's own LLM calls

- The Tools/models/frameworks table said the planner's local LLM call means "no data leaves the machine." That could be read as a claim about the whole project, which is no longer true: the AI-assistance statement says lab logs/outputs were processed in a Claude cloud workspace. Reworded to scope the claim to a live planner call at runtime, distinct from how the report/code was written.

### 2026-12-26 — fix — 419 report checklist: numpy vectors, Ganna's table, model-cards line, and a build.py bug (G-10, A-11)

- `docs/reports/419/Team_TRIAD_CNC419_Report.md`: the Database row said pgvector holds the knowledge-base vectors; it does not (numpy files, per G-06's own evidence). Fixed the wording. Ganna's row in the division-of-work table still showed the old 4/15, 15 h; updated to 11/15, 54 h to match PR #248 and `pm/PROGRESS.md`. Added the "AI model cards: docs/model_cards/" line to the AI-governance paragraph (G-10).
- `docs/reports/419/build.py`: a misplaced `# noqa` comment was silently swallowing `--headless=new`, `--disable-gpu`, `--no-first-run` and `--no-pdf-header-footer` from the Chrome command line (everything after `#` on that physical line was a comment, including those flags). Fixed by moving the comment above the argument list. Found while rebuilding the PDF for this fix: without it, the rebuild silently produced a byte-identical PDF, so the report text changes above would not have reached the PDF.
- The mapping-does-not-use-retrieval wording was already correct in the report (no change needed there).
- Checked `docs/red/REPORT_418.md` and found a line saying Red's planner LLM call means "no data leaves the machine" — flagged to Yassin for review, not edited, since the AI-assistance statement now says lab logs were processed in a Claude cloud workspace.

- `docs/reports/419/G-11_rag_section.md` now says retrieval is built and tested on its own, and what the mapping engine sends to the model.

### 2026-12-26 — docs — G-03 datasheet filled from the lab build; G-03 Completed

- `data/DATASHEET_blue_windows.md`: sources, window and run counts, where the dataset is and how to rebuild it. It has the SHA-256 of the combined and input files. The concatenation command and the build commit are TBD.

### 2026-12-26 — chore — Ganna's task statuses checked against main

- Completed with evidence: G-05, G-06, G-07, G-08, G-11, G-14. Not completed, with what is missing: G-03, G-04, G-09, G-10 (now In Progress), G-12.

### 2026-12-25 — plan — O-03, O-04 and O-06 completed

- Detection rules, LLM triage and the incident manager are merged (#179, #180, #181). Their evidence and known limits are in `pm/tasks/20_omar_blue.yaml`. O-09 stays open.

### 2026-12-25 — docs — CNC 419 report as a PDF (A-11)

- `docs/reports/419/`: the report in Markdown, its diagram, a small build script and the PDF.

### 2026-12-25 — docs — Lab session of 25 December: evidence for the CNC 411 report (H-10, H-07)

- Six attack runs, the automatic block of LNX05, a person's approval in AD04, Fluent Bit cost during an attack, the refused block of DC01 and two outages of the link, with UTC times.

### 2026-12-25 — fix — Gold score: same file hash on Windows and Linux (G-08, review of PR #213)

- `grc.gold_score` hashes the gold file with LF line endings. The value in the G-08 evidence is updated for the same file (no new model run); it now says the labels are "first draft by Claude, reviewed". Model cards no longer call PR #212 and #213 open.
- New model card `docs/model_cards/blue_alert_triage.md` (G-10): Blue alert triage (O-04) is now on main.

### 2026-12-25 — feat — A generic SQL injection probe, a 5th planner action (Y-09)

- `run_sqli_generic_probe` discovers a text field on whatever page it is given (a form or a URL's own query string) instead of knowing one target's field in advance, and tests it with the same `BooleanDiffOracle` every other action uses. Live-verified against a real, different SQLi surface (Juice Shop's product search) than the login-specific action covers. A first version (replacing the field's value) missed it; appending to the field's own value instead fixed it — reported honestly in the evidence file, not patched around quietly.

### 2026-12-25 — feat — Wire the blind SQLi login bypass into the planner's default registry (Y-09)

- `run_sqli_login_bypass` reuses the existing, already live-verified `sqli_blind.run()` unchanged; no new attack logic. It only matches Juice Shop's own login shape, same honest limit as the Y-11 chain's target-specificity.

### 2026-12-25 — feat — Upload a law from the Regulations tab (A-10)

- The console sends the PDF to GRC, after an audit entry. Replacing an uploaded regulation needs a tick.

### 2026-12-25 — docs — Combined CNC 411 report, first draft (O-10)

- `docs/reports/411/Team_TRIAD_CNC411_Report.tex` and `.pdf`: the parts of Omar, Hamza (H-10) and Ganna (G-05) in one report of 8 pages. Red text marks what is still missing.
- `docs/evidence/ml/2026-12-25_shap_samples.md`: SHAP samples from the test set (three alerts, one miss). The published G-05 numbers were reproduced first.

### 2026-12-25 — docs — 419 report draft, STRIDE model card and GRC diagram brought up to date (A-11)

- The open-TODO text is folded into `REPORT_419_DRAFT.md` and its separate file is removed.

### 2026-12-25 — decision — Revert D-030/D-031/D-032/D-034 to Proposed, matching CLAUDE.md's rule

- These four were marked `Accepted` / `Merged by team lead`, which CLAUDE.md's rule ("never mark any D-0xx ADR as
  Accepted") does not allow. The owner chose to keep the rule absolute rather than change it, so all four Status
  cells and D-032's and D-034's own `Status:` lines in `docs/DECISIONS.md` are reverted to `Proposed`. The sign-off
  facts stay in each decision's Context; nothing else changed.

### 2026-12-25 — docs — Fix two stale doc claims found in a fake-vs-real audit; raise the ADR-status question

- `docs/model_cards/ml_detectors.md` said `main` still uses `min_samples_leaf=20`; PR #212 (now merged) set it to 2,
  which is what the code and `REPORT_411_GANNA.md`'s numbers already reflect. `docs/grc/REPORT_419_DRAFT.md`'s TODO
  about `ARCHITECTURE.md`'s retrieval step was already fixed there; removed the stale TODO. Neither changes any
  behaviour, model, metric or claim: both docs now say what the code already does.
- `docs/DECISIONS.md`: added an open question (not a change) for the team about D-030/D-031/D-032/D-034 being
  marked `Accepted` / `Merged by team lead`, when `CLAUDE.md` says no D-0xx ADR is ever `Accepted` and this file's
  own legend defines only Proposed/Approved/Changed/Rejected/Superseded. No status cell was changed.

### 2026-12-25 — feature — Live planner step with a real local model (Y-09)

- New `services/red/scripts/live_planner_demo.py`: one real `Planner.step()` against local Ollama with stub actions (no traffic sent). `.env.example` planner model is now `qwen3.5:4b` (AI-01 scored it lower on Red than `gemma4:e4b-it-qat`); AI register, model card and REPORT_418 updated to match. Evidence: docs/evidence/red/2026-12-25_live-planner-run.md.
- New `docker-compose.demo.yml` and `lab/red-demo/`: a shell container that runs the planner test, the planner script and the GRC export against the compose `llm` service, forwarding the laptop's `127.0.0.1` ports (scope guard unchanged). Steps: docs/red/DOCKER_DEMO.md.

### 2026-12-25 — feature — Score the mapping engine on the gold set (G-08 part 2)

- New `python -m grc.gold_score --out <file.md>`: runs the unchanged mapping engine on the 20 gold pairs with the GRC model and writes a table (link found, type correct, refused proposals, errors counted apart; conflict detection not measured). Labels never reach the model. Tests use a fake model. First real run (qwen3.5:4b): expected link accepted 10/15, type correct 2/10, no-mapping correct 3/4 (docs/evidence/grc/2026-12-25_gold_score.md).

### 2026-12-24 — fix — Lab session: live DC01 records, DC01 answers and the S4 rollback check (H-03, H-05, H-06, H-07)

- `normalize/windows.py`, `linux.py`: the live records of the DC01 agent and `(systemd):` lines are read. Before, all live DC01 lines were dead letters.
- Live Sysmon fields are read by position, not from the message text: a line break in a command could forge another field, such as the user (found by Ahmed in the review of PR #211).
- `soar/hosts.py`: DC01 answers without progress text; a deleted iptables chain means "not isolated".
- DC01 agent: `net.keepalive off`, because it reused connections the collector had closed and went silent.
- Acceptance run in the lab: 14 PASS, 1 FAIL (S4, fixed; PASS when repeated on 25 Dec), 1 SKIP (S2, FortiGate). Attack runs NET02, AD01 and LNX01, and a real automatic block in LNX02.
- H-03, H-05 and H-06 to Completed, their acceptance lines are met. Evidence: `docs/evidence/blue/2026-12-24_lab-attack-runs_services-host.md`, `docs/evidence/blue/2026-12-24_lab-acceptance_services-host.md`.

### 2026-12-24 — docs — Real lab lines, clean clone and video script (H-06, H-09, H-10, H-14)

- 31,738 real lines of DC01, LNX-APP01 and OPNsense (O-02 runs, PR #161) give one valid event each. Evidence: `docs/evidence/blue/2026-12-24_h06-real-lines-every-lab-host_services-host.md`.
- Clean clone of `main` with a new `.env`: 7 containers, preflight 0 failed. Evidence: `docs/evidence/infra/2026-12-24_h09-h14-clean-clone_services-host.md`. The test by another member stays open.
- `scripts/lab/demo_411.ps1`: one step per command of Hamza's part of the CNC 411 video; `-DryRun` changes nothing.
- `docs/DELIVERABLES.md`, `docs/TESTING.md`: the optimizer and its tests are Ganna's (G-07).

### 2026-12-23 — fix — Real OPNsense lines and WAF lines with binary bytes are read (H-06)

- `normalize/network.py`: the BSD syslog format is read next to RFC 5424. On 20 Dec our OPNsense sent 314 lines in that format and none was normalized; all 314 are read now. Suricata's own notices are no longer dead letters.
- `normalize/web.py`: a control character that ModSecurity leaves unescaped no longer loses the line; `docker-compose.yml`: the WAF log leaves out response bodies.
- `docker-compose.gpu.yml`: the compiled GPU code is kept in the models volume, so a new `llm` container answers without compiling it again.
- Lab docs: tick RFC5424 in OPNsense's remote logging. Evidence: `docs/evidence/blue/2026-12-23_h06-real-opnsense-waf-lines_services-host.md`.

### 2026-12-23 — docs — CNC 411 report, defense answers and task evidence brought up to date (H-10, DOC-05)

- `docs/blue/REPORT_411_HAMZA.md`: approval screen and AI brief as built (O-08), new section on the virtual patch (O-07) and one web attack through the whole chain; lab results stay `TODO(result)`. `DEMO_411_HAMZA.md` follows.
- Report section 1.2, the figure in `docs/ARCHITECTURE.md` section 7 and `LAB_SETUP.md` section 9 now say that the ML models are evaluated offline and are not in the live pipeline (found by Ganna).
- `docs/DEFENSE_QA.md`: Hamza's 3 assigned answers and 12 questions on infrastructure, logs, containment and the console.
- Evidence of the web run of 22 Dec (`docs/evidence/blue/2026-12-22_web-run_services-host.md`); H-06 and H-11 to In Review, H-14 evidence added.

### 2026-12-25 — feature — Red demo menu for live questions (Y-13)

- `services/red/scripts/demo_menu.py` runs the existing Red checks one by one or all together and shows each oracle verdict. No new attack logic. `docs/red/DEMO_MENU.md`, `test_demo_menu.py`.

### 2026-12-25 — docs — CNC 418 report: team roster, division of work, AI statement, red-api Docker result (Y-13)

- `docs/red/REPORT_418.md` sections 1, 8 and 9. The `red-api` image builds but the container cannot run the chain: `docs/evidence/red/2026-12-25_red-api-docker-run.md`.

### 2026-12-25 — fix — grc-api starts in Docker again (A-04)

- `grc/mapping/conflicts.py` found `conflict_candidates.yaml` by counting folders up from its own file. In the image that raised `IndexError` and the service restarted forever. It now uses the same data folder as the other GRC loaders.
- Test: `test_container_layout.py` creates the app from a copy of the image's folder layout. It fails without the fix.

### 2026-12-22 — feature — Incident manager: Red's findings in, incidents to GRC (O-06)

- New compose service `blue-incidents` (`services/blue/blue/incidents/`): groups detections per run and asset, proposes their actions to the gate, follows approval and containment, computes MTTD / MTTC / MTTR and sends `incident.opened` / `incident.updated` to GRC. An unsent event keeps its ID across retries and restarts.
- After a review by Ahmed (#181): a virtual patch that was rolled back or removed no longer sends `poc_blocked: true` to GRC; `DELETE /internal/v1/virtual-patches/{finding_id}` reports a removal; an incident stays `contained` while a virtual patch still holds, also after the IP block expired.
- Incidents outside a run now go to GRC as `EXR-<YYYYMMDD>-LIVE` (UTC date), agreed by Yassin (Red) and Ahmed (GRC). Rule in `docs/integration/CONVENTIONS.md` section 1. No contract change.
- `POST /api/v1/findings` on Blue now exists (host port 8002, moved from `blue-api`, where nothing listened). Inside compose the address is `http://blue-incidents:8000`: **change `BLUE_BASE_URL` in an existing `.env`**.
- New rule `WEB-WAF-001`, so a web attack by Red becomes an incident linked to its finding. A detection takes the run ID from its evidence when Red's header is there.
- A virtual patch made before the alert now gives an empty `mttc_sec`, not 0 (found by Hamza with the O-07 evidence file). GRC would have counted the 0 as a met target.

### 2026-12-22 — feature — LLM triage with an evidence-ID check (O-04)

- `services/blue/blue/triage/` and compose service `blue-triage`: the local model writes a 5-8 line brief per detection from the alert, its evidence events, the asset's tier and owner, and retrieved ATT&CK notes (own words, `notes.yml`). Stored in `blue.triage`.
- Code rejects a brief that cites an event that does not exist, or that names an IP address or technique that is not in the input. After a second failed try, or without a model, code writes the brief from the same facts (`deterministic`). The gate never reads the verdict.
- `python -m blue.triage.check_model` tries the real model on five made-up alerts, two with a hidden instruction (O-09). First real run by Hamza (`qwen3.5:4b`): 4 of 5, the same in 3 runs; an instruction in a sudo command made it answer "likely_benign". The model can no longer give that verdict. The new version still needs a real run.

### 2026-12-22 — feature — Detection rules mapped to ATT&CK (O-03)

- `services/blue/blue/detect/`: 10 Sigma-style rules in YAML (`rules/`), a small matcher (`engine.py`) and the compose service `blue-detector`, which writes `blue.detections`. Covers password spraying, Kerberoasting, sudo and cron abuse, ARP spoofing and DNS tunnelling, two chains (spraying then Kerberoasting; ARP spoofing then DNS tunnelling) and the H-08 silence events. Severity is weighted by the asset's tier.
- Rules cannot read `labels` or `raw_log`, so they never know that an exercise is running (DEP-02). The run ID is stamped afterwards from the run markers.
- `python -m blue.detect.replay` checks exported events against `runs.jsonl`. Tested on synthetic logs and, for the Windows rules, on real DC01 logs of 3 attack and 3 benign AD runs (evidence in `docs/evidence/blue/`). Linux and network rules: not yet on real runs.

### 2026-12-25 — docs — Clean-clone run of main: failed (H-09, H-14)

- New `docs/evidence/clean-clone/`: `grc-api` crash-loops in Docker, the full-stack run was stopped before completion, and the setup guides miss steps.

### 2026-12-25 — feat — Saudi data transfer conflict candidate (A-04)

- A fifth conflict candidate, GDPR Art. 45 against Saudi PDPL Art. 29 on sending data abroad, for a person to decide (A-04).

### 2026-12-25 — docs — Evidence for the real-model runs on GDPR and PDPL (A-03, A-04, A-11)

- `docs/evidence/grc/2026-12-25_real-model-runs_gdpr-pdpl.md`: counts, skipped parts and token use, with no law text. The report now cites it.

### 2026-12-25 — docs — The risk methods compared on the same risks (A-05, A-11)

- `scripts/risk_methods_evidence.py` scores the 8 HorusMart scenarios with all five methods; result in `docs/evidence/grc/2026-12-25_risk-methods_comparison.md`. A test fails when the file is stale. CRAMM and MEHARI are our adaptations, so this compares our five plug-ins, not the published standards.

### 2026-12-25 — fix — Skipped text parts are kept in Postgres (A-03)

- With `GRC_DATABASE_URL` set, `grc/ingest/pg_registry.py` dropped the list of text parts the model could not answer, so the CISO page never showed its "were NOT read" warning. They are now kept in `grc.skipped_parts` (created at start). A regulation extracted before this fix must be uploaded again to get its list.
- `test_regulation_store.py`: the Postgres life-cycle test compared the wrong regulation code and could not pass; fixed, and it now checks the skipped parts too.

### 2026-12-25 — feature — Optimizer tab on the CISO page, and safeguard names no longer cut (G-07, A-10, 419-P3)

- The Optimizer tab was a "waiting for G-07" note. It now asks `POST /internal/v1/optimizer` for a budget, risk method and starting risk, and shows the chosen safeguards, the totals and why the others were left out.
- Fix: four names in `data/horusmart/safeguards.yaml` (SG-02, SG-05, SG-07, SG-11) were cut at a comma because they had no quotes. They are quoted now, and the loader refuses a safeguard with an unknown field. No cost, likelihood or result changed; the evidence file was regenerated (one name and the file hash differ).
- Tests: 5 new page tests and 2 loader tests; 9 deliberate breaks, all caught.
- Report draft: two optimizer limits from Ganna's review (one-time costs, one safeguard per risk), SG-10 named as the weakest assumption, and screenshots at 100,000 and 200,000 EGP in `docs/evidence/ui/`.

### 2026-12-25 — docs — Demo script and GRC diagram match what is built (A-11)

- `docs/grc/DEMO_419.md`: adds the link review and the optimizer, re-times the steps, explains that the mapping must be run the day before, and drops notes about pull requests that are merged.
- `docs/ARCHITECTURE.md` section 8: the diagram now shows the code (no retrieval or re-ranker in the mapping, dynamic programming, CISO review). D-013 itself is unchanged.

### 2026-12-24 — fix — After-action review ignores the end of every IP block, not only automatic ones (A-08)

- Blue's gate gives every `block_ip` the 30-minute timer, also a block that a person approved (`gate/policy.py`, `to_action`). The rule of #199 looked at `gate.decision: auto`, so an approved block still read as "MTTR 30 min, met". The rule now looks at `containment_action: block_ip`. This also fixes the opposite case: after a failed automatic block, a virtual patch keeps its real MTTR.
- Known limit: when an analyst ends a block early, that time is not used either, because the incident does not say why the block ended. MTTD and MTTC are still checked. Tests in `services/grc/tests/test_aar.py`, `test_api_aar.py` and `services/console/tests/test_ciso.py`.

### 2026-12-25 — feature — STRIDE threats on the CISO page (A-05, SRS M10-02)

- New `grc/api/stride.py` (console only): ask the local model for threats on one asset (CISO or admin, runs in the background), then the CISO accepts or rejects each one, with a reason to reject. Each decision is audited first. CISO page, Risk register tab: "Threats to an asset (STRIDE)".
- An accepted threat is a record only; it changes no risk score. Kept in memory: a GRC restart loses proposals and decisions.
- One real run (local `qwen3.5:4b`, 8 assets): 39 threats, not reviewed, quality not measured (`docs/evidence/grc/2026-12-25_stride_real-model-run.md`).

### 2026-12-25 — feature — Mapping runs and link reviews survive a restart (A-04)

- `grc/mapping/pg_registry.py`: with `GRC_DATABASE_URL` set, GRC keeps the newest mapping run per regulation in `grc.mapping_runs` and every CISO decision in `grc.link_decisions` (both created at start). Two decisions at once are saved one after the other. A run cut off by a restart ends as `failed`.
- CISO page: "Map again" needs a tick when it would drop review decisions. Old decisions stay in the database, but the new run does not use them.
- Tested on a real Postgres 16 with the project's roles: the saved GDPR run (546 links) came back the same after a restart. Conflict decisions and the list of skipped text parts are still not kept.

### 2026-12-25 — feature — The CISO approves or rejects each mapping link (A-04)

- New `grc/mapping/review.py` and `POST /internal/v1/regulations/{code}/mapping/decisions`: only the CISO, one link at a time, with a written reason to reject. A rejected link stays visible but no longer counts, and the verdicts, totals and report are worked out again. Each decision is audited first; an older run or a regulation uploaded again is refused (409).
- CISO page, Regulations tab: "Review the links" shows the law and the control side by side. There is no "approve all" on purpose.
- Limits: decisions are kept in memory with the run; a link that waits for review still counts; "framework-specific" marks cannot be reviewed yet.

### 2026-12-25 — docs — AI register brought up to date (A-09, G-10)

- `data/grc/ai_register.yaml`: new entry for the STRIDE threat proposals (7 entries now); the embeddings and the ML detectors are built but no service runs them; Blue triage is in PR #180; the GRC analyst has real model runs, weak gold set results, and **no screen yet to approve a link** (the old text suggested there was one). Each entry links to its model card in `docs/model_cards/` (PR #214).
- `grc/governance/ai_register.py`: `model_card` became the list `model_cards`; two entries may share an LLM role if they name the same model, and the drift check now covers every entry of a role.

### 2026-12-25 — fix — Mapping verdicts: public-body duties and general policies no longer count as "met" (A-04)

- The first real GDPR mapping (local `qwen3.5:4b`, 188 obligations) said 159 met, which was too generous. Two deterministic rules now limit it: (1) `not_applicable`, a new verdict, when the duty belongs to a public body (`grc/mapping/scope.py`, with names and article numbers per law in `data/horusmart/regulation_scope.yaml`, GDPR only so far); (2) a control marked `general: true` in `controls.yaml` (only `CTL-GOV-01`, the security policy) gives `partly_met` at most when no specific control fully covers the obligation.
- Same saved model answers, new rules: 58 met, 44 partly met, 0 not met, 2 not reviewed, 84 not applicable. The model was not run again. Every link is still an unreviewed proposal.
- Any doubt keeps an obligation in scope, so a HorusMart duty is not hidden. A law without an entry gets no `not_applicable` verdict. Report, API totals and the CISO Regulations tab show the new verdict.
- Tests: new `test_mapping_scope.py`, plus cases in the gaps, controls, API and CISO page tests; 19 deliberate breaks, all caught.

### 2026-12-25 — docs — Model cards for the AI components on main (G-10)

- New `docs/model_cards/`: one card for each of 7 AI components on main, with a list in its README. Measured results point to evidence files; where there is none the card says "not measured".

### 2026-12-25 — docs — ML results with min_samples_leaf=2 (G-05)

- New `docs/evidence/ml/2026-12-25_g05_leaf2.md`; `docs/blue/REPORT_411_GANNA.md` shows the old (20) and new (2) results. The test results with 20 were seen before 2 was chosen by cross-validation on train runs only, so the new result is not a blind test. ML stays offline evaluation only.

### 2026-12-25 — fix — Supervised detector can learn from few malicious windows (G-05)

- `ml.train`: `min_samples_leaf=2` for HistGradientBoosting (`MIN_SAMPLES_LEAF`; the sklearn default 20 is too large for 35 malicious training windows), chosen by leave-one-run-out cross-validation on train runs only. The value is recorded in `metadata.json`. Isolation Forest, features, split and threshold are unchanged. Models must be retrained; numbers reported so far come from the old setting.
- New `python -m ml.select_leaf --data <dataset>`: repeats that comparison (20, 10, 5, 2, 1) on the train split only and prints totals.

### 2026-12-24 — fix — Extraction skips a text part the model cannot answer, and lists it (A-03)

- First real run (local `qwen3.5:4b`, GDPR, 126 clauses): after about 28 minutes one clause was cut at the 512-token limit twice (a repetition loop) and the whole extraction failed with 20 clauses done. Now a part whose answer is not valid (`LLMOutputError`, also a timeout) is skipped and recorded in `Extraction.skipped` (clause, part number, size, reason), returned as `skipped` by `GET /internal/v1/regulations/{code}`, and shown as a warning on the CISO Regulations tab: a person must read that text. If every part fails, or the error is not a bad answer (connection, policy), the run still fails.
- Tests: 7 in `test_ingest_obligations.py`, 2 in `test_api_regulations.py`, 2 in `test_ciso.py`; 11 deliberate breaks, all caught. Known gap: the Postgres store does not keep `skipped` (it needs a new table); after a restart with Postgres the list is empty. The GDPR run itself has NOT been repeated with this change.

### 2026-12-24 — feature — Fresh demo events and a corrected demo script (A-11)

- `scripts/demo_events.py`: copies `envelope_finding.json` and `envelope_incident.json` with every time moved so the incident was detected 5 minutes before the run (the examples are dated 2026-12-15, which made every breach clock read overdue), new event IDs, today's date in the run, finding and incident IDs, and `residual_status` `contained` (or `--status`). Both events are checked against the contract schemas. `--out DIR` writes the files; `--send URL` posts them with `RED_API_KEY` and `BLUE_API_KEY`, only to `localhost`, `127.0.0.1`, `::1` or `grc-api`.
- `docs/grc/DEMO_419.md`: uses the script instead of hand-editing a copy, and lists what a first walk-through found (a typed URL resets the user, four tabs behind the scroll arrow, the incident ID is typed on each tab). The walk-through was plain Python with an in-memory audit log and no model; it was not on Docker and not timed.
- Tests: 29 in `tests/test_demo_events.py`; 14 deliberate breaks, all caught.

### 2026-12-24 — fix — CISO page polish from the demo walk-through (A-10, A-11)

- One incident box at the top of the page now serves After-action review and Breach notice (it was typed again on each tab). The Trace tab offers a button that fills its run ID from that incident (`INC-EXR-20261223-001-01` gives `EXR-20261223-001`).
- The 11 tabs wrap onto a second line instead of hiding four of them behind a scroll arrow (a small style rule; checked in a real browser).
- After-action review shows `not measured` and `not yet` (with a one-line explanation) instead of `None` and `not_yet`. The columns are text, so the table keeps one type.
- Tests: 10 new test functions (17 cases) in `services/console/tests/test_ciso.py`; 13 deliberate breaks, all caught. Looked at in a real browser: tab wrapping, the shared box on both tabs, the run button, and the new AAR words.

### 2026-12-24 — feature — Conflict screen: GDPR and PDPL side by side, with a human decision (A-04, OQ-04, 419-C6)

- `data/horusmart/conflict_candidates.yaml`: four **candidates** where the two laws read differently (report duty, telling the people affected, storing data abroad, erasure). Each has two article numbers and a one-line "why" in the team's own words; no law text (D-015). They were found by reading the official GDPR text against the **unofficial** PDPL translation, so they are candidates for a reviewer, not findings.
- `GET /internal/v1/conflicts` (`grc/api/conflicts.py`, `grc/mapping/conflicts.py`): for each candidate, both sides with the checked quote, document, page and article taken from the uploaded regulations. The PDPL translation numbers its promulgation articles before the law's own, so each side has a `page_from` that skips them. A side says why it has no quote (not uploaded, still processing, failed, nothing kept from that article).
- `POST /internal/v1/conflicts/{pair_id}/decision`: `conflict`, `no_conflict` or `unsure` with a reason of at least 10 characters. Only `ciso` and `admin`; refused (409) unless both sides have a quote. Every decision is kept, the newest counts, and a decision made before a regulation was uploaded again is marked stale. GRC never decides a conflict itself.
- Console: a **Conflicts** tab (last): a table, then one card per candidate with the two citations in two columns and a decision box. The audit entry is written before the decision is sent.
- Not done: decisions are in memory (lost on restart); the pairs are a short list read by people, not a detector, so "seeded conflict recall" (419-C6) is not measured; nothing was run with real extracted obligations, because the model run needs Ollama. The mapping note and report now say conflicts are decided on this tab.
- Tests: 36 in `test_api_conflicts.py`, 12 in `test_ciso.py`. Deliberate breaks: 27 (all caught).

### 2026-12-24 — feature — Control mapping of an uploaded regulation, on the CISO page (A-04, 419-V1)

- The mapping code (links, checks, gap finder, report) was built in #88 and #89 but nothing ran it. Now `POST /internal/v1/regulations/{code}/mapping` starts a background run (one model call per obligation, through `triad_common.llm`, role `grc`, local model) on the checked obligations of an uploaded regulation, and `GET` gives the result as data (`grc/mapping/view.py`) plus the Markdown report. Console key plus user and role; only `ciso` and `admin` may start a run; a run that fails ends as `failed` with the reason.
- Runs are kept in memory (`grc/mapping/registry.py`): a restart loses them. A Postgres version is not built. `stale` is true when the regulation was uploaded again after the run.
- Console: the **Regulations** tab now has a mapping view that refreshes itself every 10 s while a run goes: totals per verdict, a table of obligations (law's clause and pages, verdict, controls, why not met) with a filter, a card per obligation (first 50) with each link's relation, rationale, both quotes and the other frameworks it also meets, refused proposals, asset and control gaps, and a Markdown download. Starting a run writes the audit entry first.
- Limits, written on the page: every link is a draft (no human approval is built), and conflicts between regulations are not checked (needs a second regulation and the PDPL text). Not tested: the 10 s refresh in a real browser, and any run with a real model.

### 2026-12-23 — feature — Breach-notification clock, draft notice and CSIRT escalation (A-08, SRS M12-03)

### 2026-12-23 — feature — Breach-notification clocks (GDPR and Egyptian PDPL), draft notices and CSIRT escalation (A-08, SRS M12-03)

- `GET /internal/v1/incidents/{id}/breach` (`grc/api/breach.py`, console key plus user and role; Red and Blue keys get 403). It reads the newest stored version of the incident and works out, on every read: one clock per breach law in the asset's `applicable_standards` (`grc/breach.py`), draft notices, and the CSIRT steps (`grc/csirt.py`).
- Clock: 72 h from the incident's `detected_at` for GDPR (Art. 33) and for the Egyptian PDPL (Law 151 of 2020, Art. 7: report to the Center within 72 h of becoming aware), then `running`, `due_soon` (last 12 h), `overdue`. An asset with no personal data gets `not_applicable`; a false positive gets no clock. The PDPL's duty to tell the data subject within **three working days of the report to the Center**, and its "report immediately if national security is concerned", are shown as text under the clock, not counted down: GRC does not record when the report was made, and has no working-day calendar. A regulation with no `hours` in `data/horusmart/breach_rules.yaml` still gets a clock that says "deadline not known".
- PDPL source: an **unofficial** English translation by Youssry Saleh & Partners on Legal 500 (printed 2026-12-23), whose disclaimer says it does not replace the official text. Art. 7 also leaves the reporting procedure to the Executive Regulations, which were **not read**. Both need confirming with the instructor or a lawyer. The law text is not copied into the repo.
- Draft notices, one per law the asset lists, laid out in `breach_rules.yaml`: GDPR Art. 33(3)(a)-(d) and PDPL Art. 7(1)-(6) as clause numbers and short titles, no regulation text (D-015). Facts come from the incident and the register; every other field is `[to fill in]` and marked for a person. Status is always `draft`. The API returns `notices` (a list).
- CSIRT matrix (`data/horusmart/csirt.yaml`): roles from lecture CNC 419 L7 (IR duty officer, CSIRT lead, CISO, DPO, asset owner) and minutes per severity. The minutes are **GRC estimates**, not from a standard; the CISO edits one file to change them. Rules on top: a Tier 1 asset is escalated at least as `high`; an asset with personal data adds the DPO within 60 min.
- Console: a **Breach notice** tab (last tab) that asks GRC again every 30 s, so the countdown moves. It shows red for overdue and amber for due soon.
- Limits, written in the code and the tab: the clock starts at detection, the law may count from a later moment; whether the incident is a personal-data breach is the DPO's decision; nothing is sent. Not tested: the 30 s refresh in a real browser (Streamlit's test tool cannot run a timer), and any lab run.

### 2026-12-24 — docs — Red AI FinOps evidence for the CNC 418 report (G-14)

- Finding: Red's tested attack path (the five generalized web engines, bola/param_tampering/workflow_bypass) makes zero LLM calls of its own — `llm_extraction.py` sends prompts to a *target's* chatbot (no Red-side FinOps cost), and the only place Red's own code calls an LLM for its own reasoning is `red/planner/planner.py`'s `Planner`, which was never actually run against a real LLM anywhere in the repo before this task (only fakes, in its own unit tests).
- `services/red/red/planner/planner.py`: `_ask_llm()` now wraps its one `complete_json()` call in `triad_common.llm_usage.llm_context(run_id=self.run_id, module="red")`. `LLMClient` already metered every attempt (tokens, latency, model) to the shared `LLM_USAGE_LOG` file regardless — that needed no change — but without an active `llm_context` the record carried no `run_id`, so a planner run's own calls could not be told apart in the shared per-service file the console's admin usage view already reads. Exact existing G-14 format reused, no new log shape; confirmed neither GRC's nor Blue's own LLM call sites set an `llm_context` either (a platform-wide gap, closed here only for Red's planner, as scoped). One new unit test, fake LLM client only.
- Real measurement (`services/red/scripts/finops_planner_run.py`, run against the live lab): 3 real `qwen2.5:1.5b` calls via the platform's own `llm` Ollama service (started for this task, removed after) — average 335.7 tokens/call, 2.01 s latency/call, $0.00 on local Ollama (D-005), labelled estimate ≈$0.0002 total at a small hosted model's list price (never a real charge). Full output in `docs/evidence/red/2026-12-24_finops.md`.
- Also found, reported, not fixed (out of scope): `Planner.run()` with no `max_steps` can call the LLM far more than its `StepBudget` implies (budget only advances on an *executed* decision) — observed 65+ real calls in under a minute from a small model repeating itself; `red/report/usage.py`'s `UsageLog` class is dead code (never constructed outside its own test); `services/red/requirements.txt` is missing `jsonschema`/`openai`, so the shipped `red-api` image cannot import `triad_common.llm` at all without them installed by hand.

### 2026-12-24 — feature — Generalize Red's SQLi/session/SSRF/XSS checks for unseen targets (unseen-target follow-up)

- `services/red/red/domains/web/sqli_blind.py`: `judge_login()` and `run()` gain `success_check: Signal = _has_auth_token` (closing the gap the previous follow-up left: a `login` parameter alone made the request portable, not the judging). DVWA adapter `dvwa_success_check()` added to `services/red/scripts/unseen_target_dvwa_login.py` (reads the `Location` header). Run for real against DVWA: a genuine success/failure control VERIFIES, the actual SQLi payload correctly REJECTS (DVWA's own `login.php` escapes both fields with `mysqli_real_escape_string()` — confirmed from the container's source — so there is no bypass to find).
- `services/red/red/domains/web/session.py`: `run_hijack()` gains `auth_headers: AuthHeaders` (the one remaining Juice-Shop-specific piece; `cookie_name`/`cookie_path`/`protected_path`/`login` were already parameters). New `services/red/scripts/unseen_target_dvwa_session.py` adapts both checks to DVWA's own `PHPSESSID` cookie. Both VERIFIED for real against DVWA: it never calls `session_regenerate_id()` at login, so a pre-login session cookie stays valid after login (fixation) and is fully reusable from a second client that never logs in (hijack) — a genuine finding, with a negative control (failed login) correctly INCONCLUSIVE.
- `services/red/red/domains/web/ssrf_oob.py`: `run()` gains `path`/`field_name`/`auth_headers` parameters (which endpoint, which POST field, how auth is attached). Investigated DVWA's File Inclusion module (`vulnerabilities/fi/?page=`) as the candidate target; confirmed live (`services/red/scripts/unseen_target_dvwa_ssrf.py`) that this DVWA image's `allow_url_include=Off` blocks `include()` from ever fetching a remote URL — no honest SSRF-equivalent surface on this image. Reported plainly; no fit forced.
- `services/red/red/domains/web/xss_callback.py`: the three context builders and `run()` gain `path`/`param` parameters (which page, which query field); `run()` also gains `cookies` to seed the browser's cookie jar for a target whose vulnerable page needs a login. New `services/red/scripts/unseen_target_dvwa_xss.py` logs in over plain HTTP, seeds the session cookie, and runs the unmodified `html_body` payload against DVWA's real `vulnerabilities/xss_r/?name=` — VERIFIED for real with a headless-browser listener hit, the same `OobCallbackOracle` standard Juice Shop's check already enforces.
- `bola.py`, `param_tampering.py` and `workflow_bypass.py` are untouched: all three test Juice-Shop-specific business features (shopping cart, admin panel) DVWA has no equivalent of.
- New unit tests for every new parameter, against fakes only (no real network call), in `test_sqli_blind.py`, `test_session_hijack.py`, `test_ssrf_oob.py` and `test_xss_contexts.py`. All pre-existing tests across every module pass unmodified. See `docs/evidence/red/2026-12-24_unseen-target-dvwa.md`'s new follow-up section for full output.

### 2026-12-24 — feature — Generic `login` parameter on `sqli_blind.run()` (unseen-target follow-up)

- `services/red/red/domains/web/sqli_blind.py`: `run()` now takes an optional `login: LoginAttempt = _juice_login_attempt` parameter, the same pattern `session.py`'s `login=_juice_login` already uses, so a caller that knows a different target's login shape can supply its own `(http, base_url, payload) -> HttpResult` callable. The default is byte-for-byte Juice Shop's own JSON `POST /rest/user/login`; `judge_login`, `judge_login_error_based`, `_has_auth_token` and `_has_db_error` — the actual SQLi detection logic — are untouched. All 16 pre-existing tests pass unmodified; `repeat_attacks.py` and the chain need no change (no `login` argument, so the default applies).
- 3 new unit tests in `test_sqli_blind.py`, all against fake `login` callables (no real network call): the custom `login` is called with the exact true/false payload pair and its results are judged; a `login` with no signal difference still rejects; with no `login` argument, `run()` still sends Juice Shop's exact original request.
- `services/red/scripts/unseen_target_dvwa_login.py` (outside `services/red/red/domains/web/`, a one-off unseen-target adapter alongside `repeat_attacks.py`): a working DVWA login adapter (one-time `setup.php` database creation, fresh CSRF `user_token` per attempt, DVWA's real `username`/`password` form). Run against the live DVWA container (added in the previous docs PR): the adapter itself worked, but `sqli_blind.run()` still returns no finding — not because of the login mechanics, but because `_has_auth_token`'s signal (the literal word "authentication" in the body) never appears in any DVWA response, success or failure, so `judge_login` cannot tell them apart even on a genuinely successful real login (confirmed with a real admin/password vs admin/wrong-password control). Fixing that needs a pluggable judging signal, not just a pluggable login — out of scope here, reported honestly rather than forced by touching the oracle. See `docs/evidence/red/2026-12-24_unseen-target-dvwa.md`'s new "Follow-up" section for the full output.

### 2026-12-24 — docs — Unseen-target test: DVWA against Red's existing generic engines (Y-13 ad hoc)

- Added one new lab target, `dvwa` (`vulnerables/web-dvwa`, Docker Hub) in `docker-compose.yml`, profile `targets`, on `lab_targets` at `172.30.0.60` (free; already inside the allowlist's `172.30.0.0/24`, so `red/scope.py` needed no change). No host port is published: `lab_targets` is `internal: true`, and a container only on it cannot have a host-published port (Docker silently drops it) without also joining `targets_edge`, which would give DVWA an outbound route and weaken the "no internet access for targets" rule for a one-off demo target. Reachable instead at `172.30.0.60` from anything already on `lab_targets`, same as Red itself.
- `docs/evidence/red/2026-12-24_unseen-target-dvwa.md`: classified every `services/red/red/domains/web/*.py` module as generic (`base_url`/`path` parameters, no target-specific API or auth needed: `clickjacking.py`, `cors.py`) or chain/target-specific (the rest — Juice Shop's REST API, crAPI's OpenAPI paths, or the HorusMart chatbot). Ran the two generic engines, unmodified, against DVWA: `clickjacking` verified a real finding (DVWA ships with no `X-Frame-Options`/`frame-ancestors`); `cors` ran correctly and correctly found nothing (DVWA sends no `Access-Control-Allow-Origin` on the page tested). Also ran `sqli_blind.run()` unmodified, as an example of a `base_url`-parameterized engine that is still *not* generic: it 404s against DVWA because its hard-coded login path/JSON body are Juice Shop's own API shape, not DVWA's real `POST /login.php` HTML form with a CSRF `user_token` — reported as a real failure, not patched around.
- DVWA stays running in the lab (`profile: targets`) as a standing demo target but is not wired into `repeat_attacks.py` or the main attack chain.

### 2026-12-24 — fix — GRC starts again in Docker (A-07)

- `grc/bia/scenarios.py` looked for `data/horusmart/scenarios` four folders above itself. The image has fewer folders, so `grc-api` stopped at start with `IndexError: 4` on every new build of main. It now uses `find_contracts_dir()`, like the asset register. New test with the image's path.

### 2026-12-23 — feature — EBIOS Risk Manager, adapted CRAMM and adapted MEHARI: five ISRM methods (A-05)

- `grc/risk/methods/ebios_rm.py`: severity G1 Minor to G4 Critical times likelihood V1 Rather unlikely to V4 Nearly certain, with the three acceptance classes (Low acceptable as is, Moderate tolerable under control, High unacceptable). The level names and classes are the ones printed in the ANSSI guide "EBIOS Risk Manager - The method" (English v1.0, 2019); the guide's scales are an example for a sample company, and GRC adopts them for HorusMart. Names only, no text copied (D-015). Chosen like the others: `GRC_RISK_METHOD=ebios_rm`, `?method=ebios_rm`, and the console method picker.
- **GRC assumptions, not from the guide** (the guide draws a grid and says the level is "deduced", with no rule): our 0-5 ratings map to four levels (impact 1-2 G1, 3 G2, 4 G3, 5 G4; likelihood the same way to V1-V4), score = G x V (1-16), level Low 1-4, Moderate 6-8, High 9-16. Written in the module and in the method's `source`.
- **CRAMM and MEHARI are built as ADAPTED methods, not with their published scales** (`cramm_adapted`, `mehari_adapted`). CRAMM's scales sit in a commercial tool and manual, the free sources we found disagreed, and for MEHARI we found no free document with them (the ENISA inventory of 2006 describes both and gives none). Copying scales from memory would be a false citation, so each plug-in takes only the structure of the method and uses GRC's own scales, as the handout allows ("support or adapt", 419-P2). CRAMM, adapted: asset value (2 x the worst impact, 1-10) x likelihood, score up to 50, bands in thirds. MEHARI, adapted: impact level + likelihood level - 2 on four levels, kept between 1 and 4, Low to Very high. The module, the method's `source`, the scale text and the last step of every score say "adapted" and "not the published scales". This departs from the A-05 step wording ("each using its own published rating scales"); if the instructor requires the real scales, replace the one file.
- Tests: 28 for EBIOS RM and 37 for the two adapted methods (every rating, every band, ties, N/A, the "adapted" labels), plus API tests; the existing tests that run every registered method pass with all five. Deliberate breaks: 20 on EBIOS RM, 19 caught (the miss, Low up to 5, changes nothing, because no product equals 5); 25 on the adapted methods, all caught.

### 2026-12-23 — feature — Compliance drift on the CISO page (A-06, SRS M09-03)

- `GET /internal/v1/drift` (`grc/api/drift.py`, console key plus user and role; Red and Blue keys get 403): the existing drift rule (`grc/mapping/drift.py`, rule A) was only tested, never shown. The endpoint reads the stored Red findings (the newest stored version of each) and returns the flagged controls with their names, the findings behind each flag, the clauses in doubt per framework, and the number of verified findings. Read-only; worked out on every read. D-029 route list updated. No contract change.
- Console: a **Compliance drift** tab on the CISO page, with a table of flagged controls, the clauses to re-check, the reason for each flag, and a caption with the limits: a flag names every claiming control on the asset (the catalog does not say which one an attack beat), planned controls are not flagged, no model is used, and **closing a flag after a re-check is not built**. GRC accepts only verified findings (SRS M01-04), so a flag is never cleared by Red.
- Tests: 15 for the endpoint (every flag against the catalog, planned controls, clauses per framework, two findings on one asset, newest version and late older version, unverified refused, access by key and role) and 8 on the console side (client path, rows, page states, text from others shown as text, and the client against real GRC). 19 deliberate breaks, all caught after adding two missing assertions. Stacked on #185 (which stacks on #184): it needs the controls list that #184 loads in `app.py`.

### 2026-12-23 — feat — Control test requests are kept in Postgres (A-12 step 3)

- `grc/pg_proof_store.py`: with `GRC_DATABASE_URL` set, GRC keeps control test requests and the CISO's decisions in `grc.proof_requests` (created at start, like the treatment table), so they survive a restart. Without a database it still uses memory. Same methods as the memory store, so the API does not change.
- One change per test request at a time: each change takes a transaction lock on the request ID first, so two people proposing the same test, or two CISOs deciding on it, at once run one after the other and the rule refuses the second. A database that is down gives 503, as for the other stores.
- Tested without a database (row conversion, statements against the column list, statement order and rollback with a fake connection, wiring), and on 2026-12-23 against a throwaway `pgvector/pgvector:pg16` container set up with `lab/postgres-init`: the five integration tests (`GRC_DATABASE_URL`, role `grc_svc`) passed, and a full GRC start-up, propose, approve and restart through the API kept the approval. Without the lock, the two race tests fail there. Not run: the compose stack itself, or the other services together with it.

### 2026-12-23 — feat — Control proof: CISO approval of control tests and a console tab (A-12 step 3)

- `GET /internal/v1/proof`, `POST /internal/v1/proof/requests` and `POST /internal/v1/proof/requests/{id}/decision` (console only, `grc/api/proof.py`, `grc/proof_approval.py`). A control test request (step 1) is proposed by a console user and approved or rejected by the CISO: not their own proposal, a rationale of 10 to 2000 characters, audited first. The proof status (step 2) is shown only for an approved request.
- New **Control proof** tab on the CISO page: decide on requests (the console writes its own audit line first), propose a test, and read each approved request's proof steps with their evidence.
- Limits: storage is in memory without a database (lost on restart; with `GRC_DATABASE_URL` it is Postgres, see the entry below), and Red cannot read an approval (the contracts are frozen, D-025), so a Red operator runs the test by hand. Whether "remediated" should wait for a proven control (D-026 option C) is not part of this change.
- Limits: storage is in memory (lost on restart; Postgres follows in a separate PR), and Red cannot read an approval (the contracts are frozen, D-025), so a Red operator runs the test by hand. Whether "remediated" should wait for a proven control (D-026 option C) is not part of this change.

### 2026-12-24 — feature — Optional approval form in n8n (H-13, D-030)

- New profile `n8n` (not in `all`): `n8n` with one flow (`lab/n8n/approval.json`) and `blue-approval-relay` (`services/blue/blue/approval_flow/relay.py`). A pending decision of the gate also gets a form; no answer in time means rejected.
- n8n only carries messages: no gate key, no internet, no host port, telemetry off. The gate itself is unchanged.
- `.env.example`: `N8N_RELAY_KEY`, `N8N_ENCRYPTION_KEY`, `APPROVAL_FORM_USER`, `APPROVAL_FORM_PASSWORD`, `APPROVAL_TIMEOUT_MINUTES`.

### 2026-12-23 — feature — Linux and network logs of the O-02 lab runs for G-03 (O-02, O-03)

- `tests/fixtures/lab_runs/logs/`: LNX-APP01 events of one attack and three benign Linux runs. The runner's clean-up after each run is cut off; EXR-20261220-LNX02 has no logs because the host's clock was about 16 minutes behind (README there).
- 12 new attack runs of 23 December, four per scenario, with logs. Every scenario now has at least 5 completed attack runs. The README says why the dataset must be built per scenario.
- OPNsense events of all five network runs. The detection rules were replayed on these logs: evidence in `docs/evidence/blue/2026-12-23_o03-rules-on-linux-and-network-logs_omar-laptop.md`.

### 2026-12-24 — feature — Slow password-spraying run for the ML drift test (O-02)

- `config.spray_delay` sets the gap between spray attempts (default 1 s). `config.slow-spray.example.yaml` uses 40 s so the run stays under WIN-SPRAY-001 (5 accounts in 120 s) and `variant: slow-spray`, which keeps it out of training and gives the unseen-attack case (411-X5).

### 2026-12-23 — fix — The attack-runner resets the lab inside the run (O-02)

- On Linux the reset uses the same sudo command as the attack. It ran after the end marker, also after benign runs, so it raised alerts that belonged to no run. Attack runs now reset before the end marker; benign runs change nothing and are not reset.

### 2026-12-23 — fix — O-02 runner writes the run list in G-03's format

- `runs.jsonl` lines now load in `services/ml/ml/runs.py` (Hamza's review of #161): `variant` is true/false, benign runs have no attacker or target, no `note`, and a failed run is `aborted`.
- The runner waits 65 s between two attack stages, so each stage gets its own 60 s label window. An attack run is about one minute longer.

### 2026-12-22 — feature — Policy gate service with the approval API (O-05, part 2)

- New compose service `blue-gate` (`services/blue/blue/gate/api.py`, port 8000, no host port): Blue's services propose an action, the gate decides, stores it in `blue.decisions`, and sends automatic and approved actions to `blue-soar`. The approval queue and `POST /api/v1/approvals/{decision_id}` follow the examples the SOC page (O-08) was built on.
- Proposing needs `BLUE_API_KEY`, approving needs `BLUE_CONSOLE_KEY` (new, same as in O-08) and the role `soc_analyst`. The audit entry is written before anything is sent. If blue-soar did not take the request, the decision stays in the queue; an unknown outcome is never sent again by itself.
- `detect/README.md`: `blue.detections` gets a `severity` column (asked by Hamza for the SOC page).

### 2026-12-24 — fix — After-action review ignores the timer of an automatic block (A-08)

- Blue (Omar, #181): for an automatic block (`gate.decision: auto`) `mttr_sec` is the block's 30-minute timer, not a recovery. The after-action review used it as the repair time, so a timer read as "MTTR 30 min, met", and a long one as "missed" with a "review the recovery plan" suggestion. Now MTTR (against the RTO and every SLA) is "not yet" for such an incident, the AAR carries a `notes` entry that says why, and the CISO page shows it. MTTD and MTTC are still checked. Incidents with another gate decision, or without a gate (peers), keep their reported repair time.
- Tests: 8 in `services/grc/tests/test_aar.py` and `test_api_aar.py`, 2 in `services/console/tests/test_ciso.py`; 10 deliberate breaks, all caught. Assumption to confirm with Blue: `gate.decision == "auto"` is the only way to tell a timer from a repair (Omar's wording).

### 2026-12-23 — feat — Live risk: `monitoring` ends a containment (A-06, D-036)

- A Blue incident with `residual_status: monitoring` (its containment was rolled back or expired) puts residual likelihood back up to inherent, but only where that incident was holding it down. A fix (`remediated`) or another incident's containment still holds. Inherent is never changed by Blue.
- Before this, residual stayed lowered after an automatic block expired. Proposed as D-036 (one exception to "Blue never raises risk" in D-026); Blue should confirm what `monitoring` means.

### 2026-12-24 — feature — Safeguards file for the optimizer, and its first results (G-07, 419-V5)

- `data/horusmart/safeguards.yaml`: 14 safeguards for the 8 risks (one to three alternatives per risk), each with a cost in EGP and the likelihood after it. SYNTHETIC: every number is a team assumption and the file says so. Before this the optimizer stopped with "the safeguards file is missing".
- `scripts/optimizer_evidence.py` writes `docs/evidence/grc/2026-12-24_optimizer-sweep_safeguards.md` (four budgets, the reasons for 200,000 EGP, and a 28-budget sweep: the chosen set changes at 19 of them). A test fails when the committed file is out of date.
- Tests: 25 in `services/grc/tests/test_safeguards_real.py`, including a brute-force check of the optimizer on the real file at 13 budgets; 9 deliberate breaks, all caught.

### 2026-12-24 — feature — BIA what-if scenario: both rules failing, with worked numbers (A-07, 419-V4)

- `data/horusmart/scenarios/bia_what_if.yaml` (synthetic): five changes to three assets, each with a reason. AST-SHOP-WEB breaks rule 1 (270 > 240), AST-MOBILE-API breaks rule 2 (backup 120 > RPO 60), AST-DC01 breaks both (150 > 120 and 240 > 60). The real register is not changed (it still fails 0 of 8) and Red and Blue never see the scenario.
- `grc/bia/scenarios.py`: loads the files and refuses a wrong one at start (unknown asset, not a BIA number, bad or unchanged value, no reason, a number changed twice, bad file name).
- `GET /internal/v1/bia` takes an optional `scenario`; the answer lists the scenario, its changes and a `changed` list per asset (404 for an unknown name). The console's Assets and BIA tab has a Data switch (real register or what-if) with a warning, a table of changes and a `changed` column.
- `scripts/bia_worked_numbers.py` writes `docs/evidence/grc/2026-12-24_bia-what-if_bia_what_if.md` (the arithmetic of both rules before and after, and what the CISO could do). A test fails when the committed file is out of date.
- Tests: 29 in `services/grc/tests/test_bia_scenarios.py` and 5 in `services/console/tests/test_ciso.py`; 20 deliberate breaks, all caught.

### 2026-12-24 — docs — CNC 411 ML section and ARP wording fix (G-05)

- New `docs/blue/REPORT_411_GANNA.md`: ML section of the CNC 411 report, with the leak-free confusion matrices and limits. Evaluation evidence added in `docs/evidence/ml/`. ML stays offline evaluation only, not connected to containment.
- `ml.evaluate` wording fix: T1557.002 windows are left out of the per-technique table only; they were never removed from the headline or scenario numbers. No number changed.

### 2026-12-24 — docs — CNC 419 report draft text (A-11)

- `docs/grc/REPORT_419_DRAFT.md`: the nine report sections written out (about 3,600 words). Each statement names its source and says whether it is on `main` or only in an open PR (#183 to #193). Results nobody has produced (real-model mapping run, gold-set score, optimizer sweep, screenshots) are `TODO(result)`; team facts are `TODO(team)`. Found while checking: the optimizer cannot run because `data/horusmart/safeguards.yaml` does not exist.

### 2026-12-23 — docs — SRS and Business Canvas ready for the final review (O-11, O-12)

- `docs/srs/SRS.md`: working review table and old task statuses removed (progress lives in `pm/PROGRESS.md`), cable link in A-05, dated updates on DEP-02, OQ-01 and OQ-02, tiers in M07-02 as agreed in A-01.
- `docs/srs/BUSINESS_CANVAS.md`: block 6 has the measured tokens of one GRC document and the labelled API estimate (G-14). Blue triage and Red runs are still marked as not measured.

### 2026-12-20 — infra — Lab link built and tested (H-03, H-05, O-02)

- Cable link EVE host ↔ services host built; L1, L3, L4, L6, L8 pass, L2 skipped, L5 and L7 open. Evidence in `docs/evidence/lab/H-03/2026-12-20_lab-link_omar-laptop.md`. On Omar's laptop the cable uses the EVE VM's 4th NIC (`eth3`/`pnet3`/Cloud3), because Cloud1/Cloud2 already carry the attack-runner legs; `docs/lab/LAB_LINK.md` updated, with notes on the IPv4 binding coming back, markers counted as `opnsense`, and `sender` = Docker's gateway. O-02 run markers verified in `blue.raw_events` (6 of 6).

### 2026-12-23 — decision — D-035 (Proposed): owner merges PRs locally while GitHub Actions is unavailable

- `docs/DECISIONS.md`: GitHub Actions has been blocked (Actions budget $0) since 2026-12-18, so CI cannot run on any PR. Yassin, repo owner and team lead, temporarily disabled main's "Do not allow bypassing the above settings" and merges PRs himself with `gh pr merge --merge --admin`, only after running ci.yml's own checks locally (lint, contracts, pm-check, tests, secrets). D-035 status is Proposed, not Accepted.

### 2026-12-22 — fix — Lab acceptance run reads the silence alarms (H-07, H-08)

- `scripts/lab/acceptance.py`: L7 and L9 would have failed in the lab even with a correct monitor, because an empty last column was lost when reading Postgres. Found by running the real monitor with short limits.
- `--rehearse` sends its test lines to the address in `PLATFORM_BIND_IP`, not always to 127.0.0.1.
- `docs/lab/ACCEPTANCE_RUN.md`: how to rehearse without the cable; attack-runner instead of Kali (D-034).
- Lab runbook, found by rehearsing on the real services host: ports that Windows reserves after a restart, an empty `known_hosts` before the session (without it `blue-soar` does not start), and `ssh-keyscan` output written as ASCII instead of PowerShell's UTF-16.

### 2026-12-22 — feature — Virtual patch from a Red finding, proven by replaying its PoC (O-07)

- `services/blue/blue/soar/virtual_patch.py` and `scripts/lab/virtual_patch.py`: a verified SQL injection finding becomes one ModSecurity rule for exactly that method, path and field. The tool replays Red's PoC before and after, checks normal use and four variants of the attack, proves from the WAF log that this rule blocked it, and removes the patch if any check fails. Output includes the contract object `virtual_patch_validation`.
- The lab proxy loads `lab/proxy/virtual-patches/*.conf`; the engine stays in DetectionOnly for all other traffic.
- Red's blind SQL injection finding now carries the exact request bodies (`verified_poc.requests[].json`), because Blue could not replay the free-text note. No schema change.

### 2026-12-22 — feature — SOC Analyst page: alerts, explanations, approval queue, containment log (O-08)

- `services/console/console/views/soc_analyst.py`: the analyst sees why an action was proposed and the log lines behind it, then approves or rejects with a reason. The audit entry is written before the gate is asked; a refusal and a lost answer are told apart; a proposal without a valid explanation cannot be approved. After an approval the page says what happened on the device: green only when it is contained, not for a dry run, a refusal or an unknown result. Tested live with the real gate of #121 (O-05 part 2); the proposals were test data and the device was a pretend one.
- The page shows the triage brief (O-04) next to each alert: the verdict and who wrote it in the table, the sentences with the events they cite under the alert, marked as AI advice that can be wrong. New read-only route `/internal/v1/triage` in `blue-console-api`.
- New read-only service `blue-console-api` (`services/blue/blue/console_api.py`) for alerts, evidence events and the containment log, with its own key `BLUE_CONSOLE_KEY` (`make_env.py` generates it; add it to an existing `.env`).

### 2026-12-22 — feature — Admin page shows LLM token use and budgets per service (H-11, G-14)

- The "Token budgets and usage" part of the Admin page was a placeholder waiting for G-14. It now reads every service's usage file from the `llm-usage` volume (#172) with `triad_common.llm_report`'s own loaders: one row per service and role (calls, errors, prompt/output tokens, p50/p95 latency, budget stops, estimated equivalent API cost), and per role the budget per run and the largest run. Labels outside the ID pattern are shown as `?`, so no free text from a log reaches the page. 5 new tests (`services/console/tests/test_admin_usage.py`), including the page itself.

### 2026-12-21 — feature — Run markers and the ARP spoofing signal from the lab (H-06)

- `normalize/network.py`: `triad_run start|end EXR-... <time>` from program `triad-runner` on port 5514 is stored as source `other`, action `run_marker`, event_code `run_start` / `run_end`, timed by the runner's own clock, with `labels.exercise_run_id`. Until now these lines were stored as OPNsense events (Omar's finding 1 in the 20 Dec lab-link test, #162). Other runner text stays unrecognised. The OPNsense kernel warning `arp: <ip> moved from <mac> to <mac>` becomes action `arp_change`, event_code `arp_moved`, `mitre_hint` T1557.002 (the ARP spoofing signal Omar asked for in the attack-runner README); LAB_TOPOLOGY adds `kernel` to OPNsense's remote logging.

### 2026-12-21 — infra — Postgres stays on 127.0.0.1 when the APIs move to the lab address (H-14)

- `docker-compose.yml`: Postgres is published on `POSTGRES_BIND_IP` (default `127.0.0.1`) instead of `PLATFORM_BIND_IP`, so integrated runs no longer expose 5432 on 10.10.99.10 (finding 4 of the 20 Dec lab-link test, #162). `.env.example` and LAB_SETUP section 3.1 updated.

### 2026-12-21 — docs — FortiGate cabling that matches the EVE Cloud1 network; Hamza confirms D-034 (H-04)

- `docs/lab/LAB_TOPOLOGY.md` section 5: on Omar's laptop `lab-attack` is itself the Cloud1 network (runner leg 1 and OPNsense OPT1 on one segment). With the FortiGate, the Cloud1 network becomes `runner-edge` (port2) and a new bridge `lab-attack` holds port3 and OPNsense vtnet2, re-linked in a fixed order with a `brctl` check; otherwise the virtual wire is shorted. Leftover "Kali" wording in section 5 and the H-03 checks replaced by the attack-runner.
- `docs/DECISIONS.md`: D-034 accepted by Hamza (H-04) with that cabling condition.
- `lab/fortigate/`: the FortiGate settings as three CLI files to paste (base and syslog 5515, virtual wire with two logged accept-all policies, SOAR API user with trusted host 10.10.99.10 only) and a README with the reason and the check for each block. LAB_TOPOLOGY §5 steps 2-5 now point to them. The API profile group and the trial limits are marked as not checked on the device yet.

### 2026-12-21 — docs — H-10 report and video script brought up to date

- `docs/blue/REPORT_411_HAMZA.md`: status markers checked on 21 Dec (#97, #98, #99, #102, #109, #110, #122, #123, #127 merged); the 20 Dec lab-link results (L1, L3 with P7 +0.935 s, L4, L6, L8; 6 of 6 run markers); no Kali, attack-runner on Omar's laptop (D-034); `blue-soar` service with its two locks and fail-closed GRC list; the gate's draft rules (#121); the ARP signal and run markers (#163); Postgres kept local (#164). Only lab numbers stay `TODO(result)`.
- `docs/blue/DEMO_411_HAMZA.md`: pre-recording checklist (Wi-Fi off, clock sync, SOAR files, `SOAR_ALLOW_EXECUTE` only while recording) and fallbacks if the gate, the SOC page or the FortiGate are not ready.

### 2026-12-21 — docs — Rebuild guide covers the llm service and blue-soar (H-09)

- `docs/lab/LAB_SETUP.md` section 10: disk for the models, ports 5516 and 11435, `SOAR_API_KEY` from `make_env.py`, `blue-soar` in the expected services, a step for the `llm` service and its models (`llm_models.py`, GPU and native options), and the SOAR files with `SOAR_ALLOW_EXECUTE=false` by default.

### 2026-12-21 — feature — Lab certificates so SOAR can check TLS on OPNsense and the FortiGate (H-07)

- `scripts/lab/make_lab_certs.py`: a lab CA and one web certificate per device for the IP in `OPNSENSE_URL` / `FORTIGATE_URL` (lab-mgmt addresses only); the CA key is never written, so the CA signs nothing else. Before, `SOAR_CA_BUNDLE` was to hold the devices' own self-signed certificates, which do not name 10.10.99.1 / 10.10.99.2, so the TLS check would have failed. Tests make a real TLS handshake (right address passes, other address fails). `lab/soar/README.md` and the ACCEPTANCE_RUN set-up table updated.

### 2026-12-21 — infra — One-command Fluent Bit agent install on DC01 and LNX-APP01 (H-05)

- `lab/collectors/windows/install_fluent_bit.ps1` and `lab/collectors/linux/install_fluent_bit.sh`: unpack or install the agent offline, check the config with `--dry-run`, register the service (restart after a crash, not after `Stop-Service` for L9), ask for `INGEST_TOKEN` without showing it, and end with a PASS/FAIL check (service, token, inputs, TCP 8090 to the collector; P1 CPU/RAM on DC01; a `logger` marker for L5 on Linux). On DC01 the token is now set in the service's own environment instead of `setx /M`, which a service only sees after a reboot. DC01 agent writes its own log file. `tests/infra/test_collector_configs.py`: tags are schema sources, both agents send the heartbeat and keep retrying. Closes the "agents not installed" gap of the 20 Dec link test (L5, L7) once Omar runs them.

### 2026-12-21 — docs — Runbook for the next lab session (H-03, H-04, H-05, H-07, H-10)

- `docs/lab/LAB_SESSION_RUNBOOK.md`: everything still open in the lab after the 20 Dec link test, in order, with who acts and the check for each step: preparation each alone (downloads, lab certificates, DC01 check after the hard stop, SOAR accounts), link up, OPNsense changes, Fluent Bit agents (L5), FortiGate (#165), the acceptance run, attack runs with markers, the video's lab parts, and closing (SOAR execute off, test rule removed, keys deleted, clean baseline). About 3.5 h, with the order of importance if time runs short.

### 2026-12-21 — infra — LLM usage log gets a writable volume, one file per service (H-14)

- The G-14 usage log (`triad_common.llm_usage`) had no writable place in the containers, so every line fell back to stderr. Each image now has `/var/log/triad` (writable by its service user), and `docker-compose.yml` mounts the shared `llm-usage` volume there for grc-api, red-api and console, each with its own `LLM_USAGE_LOG` file (`grc-api.jsonl`, `red-api.jsonl`, `console.jsonl`), which `llm_report --log` reads together. `.env.example` comment updated.

### 2026-12-21 — fix — Red image builds again: libatomic1 for Playwright (Y-13)

- `services/red/Dockerfile`: `playwright install --with-deps chromium` stopped with `libatomic.so.1: cannot open shared object file` (exit 127), because Playwright 1.65.3's bundled node needs `libatomic1` and `python:3.12-slim` does not have it. The image now installs it first. Found while testing H-14 (#172).

### 2026-12-18 — feature — Repeated-run results script for the CNC 418 report (Y-13)

- `services/red/scripts/repeat_attacks.py` and 5 unit tests: runs 16 live cases (12 positives, 4 negative controls: Juice Shop CORS, clickjacking, session fixation and crAPI's token-in-URL) N times each and prints a table of verified, not verified, errors and false positives or negatives. It counts only what it sees. Not run yet: it needs the lab (and the chatbot with Ollama for the LLM case), so no numbers exist; the report keeps its `TODO(result)` until it is run. Hand-written numbers are not allowed.

### 2026-12-18 — docs — CNC 418 video shot list (Y-13 prep)

- `docs/red/VIDEO_418.md`: 3 to 5 minute plan for 418-V1 to V4, using only commands that exist on `main`, with a "do not claim" list (no real-Blue export, no WAF or modified-target live run, planner not wired to all engines, Red image not built, no QA-06 tables). Y-13 stays Not Started: nothing has been recorded.

### 2026-12-18 — decision — D-034 accepted by Omar with two conditions

- `docs/DECISIONS.md` D-034: Omar (Blue, O-02 owner) accepted it with two conditions, now written in it: the compose attack-runner is dev/convenience only and not valid for graded acceptance (source 10.10.99.10, skips FortiGate); the 10.10.20.50 ARP leg is disabled by default and up only during the ARP stage (traffic then bypasses both firewalls, so connectivity tests such as `ping 10.10.20.30` run with it off). Hamza (H-04) has not confirmed.
- `services/blue/blue/attack/guard.py`: `arp_leg_enabled` (default off). The ARP source is refused unless it is on, and while it is on no other stage runs. 2 new tests.
- `docs/lab/LAB_TOPOLOGY.md`, `docs/lab/ACCEPTANCE_RUN.md`: same rules. `docs/lab/LAB_SETUP.md`: Npcap is needed for the ARP stage on Windows.

### 2026-12-18 — infra — Red Dockerfile; red-api is a one-shot job (Y-13, D-031)

- New `services/red/Dockerfile` (and `.dockerignore`); `docker-compose.yml`'s `red-api` now has the `libs` and `contracts` build contexts, `restart: "no"`, and no published port 8001 (nothing listens there: Red has no HTTP app). The container runs `scripts/export_chain_to_grc.py`. Not built or run inside Docker yet (no Docker daemon where this was written); the compose `config` check passes. A CI step `docker compose --profile red build red-api` is still to be added by someone who can edit workflows.

### 2026-12-18 — docs — CNC 418 report draft (Y-13 prep)

- `docs/red/REPORT_418.md`: report on the DELIVERABLES §1 skeleton, answering handout §4-A to §4-D and §3 with facts from the code and `docs/evidence/red/`. Open items are marked `TODO(...)`: team names and IDs, QA-06 result tables, screenshots, a run on a teammate-modified target, a live Blue export, and the missing Red Dockerfile (section 8). Y-13 itself stays Not Started: the report, video and README are not finished.

### 2026-12-18 — feature — Attack-runner safety frame (O-02, D-034)

- `services/blue/blue/attack/guard.py` and 8 unit tests: hard-coded target check (only 10.10.20.0/24), source check (acceptance runs only from 10.10.30.50, or 10.10.20.50 for the ARP stage; 10.10.99.10 always refused), and a JSON-lines run log with start/end times. It holds no attack code: the three scenarios of O-02 are still Omar's and O-02 stays Not Started. No compose service yet, no contract change. Not run against the lab.

### 2026-12-18 — decision — Attack scripts run on Omar's laptop, no Kali in EVE-NG (D-034, O-02)

- Dr. Hataba: no Kali in EVE-NG. New D-034 (Proposed): the O-02 attack-runner runs as Python on Omar's laptop through a VMware host-only adapter -> EVE Cloud -> FortiGate port2 -> lab-attack, keeping source 10.10.30.50; a second leg 10.10.20.50 is used only for the ARP stage. The same code is also the compose `attack-runner` service for the single-command rule, but from the services host the source is 10.10.99.10 (never-block, misses the FortiGate), so it is not used for acceptance runs.
- Updated: `docs/DECISIONS.md`, `docs/PLAN.md` §10.7 point 4, `pm/tasks/20_omar_blue.yaml` (O-02), `docs/lab/LAB_TOPOLOGY.md`, `docs/lab/ACCEPTANCE_RUN.md`, `docs/lab/LAB_SETUP.md`, `docs/ARCHITECTURE.md`. No contract or behaviour change. (Corrected on 2026-12-18 after Omar's review: this entry first said "no code change", but `scripts/lab/acceptance.py` was edited: prompts and the constant name only.) Not tested: the host-only adapter and EVE Cloud cabling is not built yet. `scripts/lab/acceptance.py` prompts and `KALI_TARGET` renamed to attack-runner / `ATTACKER_SRC` (same value 10.10.30.50, no behaviour change), plus wording in Hamza's demo/report docs, soar README and LAB_LINK §6. Omar (O-02) and Hamza (H-04) still need to confirm.

### 2026-12-18 — contract — CONTRACTS.md's approvals row matches its existing 404 (Ahmed's open question on #121)

- `docs/integration/CONTRACTS.md`: `POST /api/v1/approvals/{decision_id}`'s summary row now lists `404` beside `200 · 403`, with a one-line note. `contracts/openapi.json` already had this 404 ("Unknown decision_id") since 2026-12-06 — this is a doc-only sync fix, no schema, code or behaviour change. Needs contract-change sign-off (D-025: CONTRACTS.md is frozen at 1.0.0) even though nothing changes in practice.

### 2026-12-18 — fix — Kerberoasting target must be RC4-only (hardened KDC ignores the downgrade)

- `lab/windows/02_dc_populate.ps1`, `lab/windows/README.md`: the CVE-2026-20833 hardening makes the KDC issue an AES ticket whenever the account has an AES key, even for an RC4-only request, so a `0x1C` (RC4+AES) account cannot be roasted to `0x17`. Verified against DC01 on 18 Dec: an RC4-only request to each `0x1C` svc account returned `0x12`. Fix: `svc_sql` set to `0x04` (RC4-only legacy account) -> roasts to `0x17` (the `WIN-KERB-001` signal); `svc_web`/`svc_backup` stay `0x1C` AES decoys (`0x12`). O-02 target setting. Live DC already changed; script now reproduces it. Flagged to Hamza (populate script) and Ganna (one 0x17 among 0x12 in the AD scenario labels).

### 2026-12-18 — decision — D-032 confirmed by Blue

- `docs/DECISIONS.md`: Omar (Blue owner) confirmed all 4 of D-032's open points (team group chat, no objection or follow-up change on any). Status changed from "Blue confirmation pending" to "confirmed 2026-12-18".

### 2026-12-18 — docs — Note H-14's outstanding clean-clone acceptance item (D-031)

- `docs/lab/LAB_SETUP.md` §9: the compose table's `llm` row already shows the H-14 service as built, but did not say H-14 itself is still 🟦 In Progress. Added a line noting the one open acceptance item (a clean clone of the repo starting the whole stack on another member's laptop, not yet done). No status, owner or table content changed; the Omar-owned `blue-detector`/`blue-triage` placeholder on the row above is unrelated to H-14 and stays as written, since O-03/O-04 are accurately still Not Started.

### 2026-12-17 — fix — Trace endpoint is console only (BONUS-3D, A-10, review on #104)

- `GET /api/v1/trace/{exercise_run_id}` now needs the GRC console key (`GRC_API_KEY`): Red and Blue keys get 403, a missing or wrong key 401. This matches the contract change in #104. D-029 corrected: it said Red and Blue may read the trace.

### 2026-12-15 — feature — GRC trace graph of an exercise run (BONUS-3D, A-10)

### 2026-12-17 — docs — Note the trace's unused `aar`/`reviews` values (review on #104)

- `contracts/schemas/trace.schema.json`: `aar` (node kind) and `reviews` (link relation) stay in the schema per Omar's second option on his review of #104 (keep them, document as unused), rather than dropping them. No producer builds either in 1.1.0. Schema behaviour is unchanged; description text only. Pushed on Yassin's (Red) call, still pending Omar's and Ahmed's confirmation that this is the resolution they want.

### 2026-12-17 — contract — Trace is console only (BONUS-3D, A-10, review on #104)

- `GET /api/v1/trace/{exercise_run_id}`: only the GRC console key (`GRC_API_KEY`) may read it; the Red and Blue keys get 403 (added to `openapi.json` and `CONTRACTS.md`). The trace holds Red's findings and Blue's detections, so either team reading it during a running exercise would see the other side's ground truth (Omar, Blue). Access after a run is closed would be a later minor change.

### 2026-12-15 — contract — Trace graph schema for GET /api/v1/trace/{exercise_run_id} (BONUS-3D, A-10)

- `GET /api/v1/trace/{exercise_run_id}` (`grc/trace.py`; Red, Blue or console key): asset -> finding -> detection -> incident -> containment -> risk update -> CISO decision, built only from stored events, the A-06 risk history and A-08 sign-offs. Each node keeps its producer's provenance (verified PoC, deterministic rule, AI conclusion, human approval); only links with both ends present. Response follows `trace.schema.json` (contract-change PR).
- Trace: an incident whose `containment_action` is `none` gets no containment node (nothing was done to contain it).
- New `contracts/schemas/trace.schema.json` (1.0.0) and the path in `openapi.json` (1.0.0 -> 1.1.0) for the endpoint CONTRACTS.md already lists: nodes (asset, finding, detection, incident, containment, risk, risk_update, decision, aar), each with `provenance` and `source_system`, and links with a fixed `relation` list. One valid and three invalid examples. Additive only: no existing field changes. Needs Red, Blue and GRC owner approval (`contract-change`).

### 2026-12-17 — feature — Red sends X-Attack-Stage on its own lab traffic (SRS M01-03; Y-03, Y-09, Y-11)

- New `services/red/red/attack_stage.py`: the `X-Attack-Stage` header and a fixed allowed set of stage names (`recon`, `exploit`, `verify`, `cleanup`, `chain-<n>`; a subset of what the Blue normalizer accepts). `validate_attack_stage` refuses anything else, so the value can never come from a target response or LLM text (no header injection).
- `red/net/http.py`: the scoped transport (sync + async) places the header **after** the scope check, like `X-Exercise-Run-ID`, so it never goes to a host outside the allowlist; default is no header. `HttpTool`/`BrowserTool`/`ApiClient`/`ChatClient` take an optional `attack_stage`, and the stage is mutable per step (`set_attack_stage`).
- Planner (Y-09) labels each step with its action's stage; the chain (Y-11) sets `chain-1/2/3` per step. The Reporter is unchanged, so findings to GRC/Blue carry no stage.
- `docs/srs/SRS.md` M01-03 updated: X-Attack-Stage and its proxy-log field are now built (the field and Blue label came with H-05/H-06).

### 2026-12-17 — fix — vehicle_bola seeds add_vehicle from the signup mail (Y-11)

- `services/red/red/domains/web/vehicle_bola.py`: the chain's step 2 no longer sends the crAPI spec's hard-coded example VIN/pincode (rejected 403 by a live instance, since crAPI mails each account its own VIN/pincode). It now reads the account's own values back from its "Welcome to crAPI" mail via MailHog (`<base>/mailhog/api/v2/search`), through the same scoped `HttpTool`. `EXAMPLE_VIN`/`EXAMPLE_PINCODE` removed; `run()` gained `mailhog_base` (default `<base_url>/mailhog`). Oracle and scope guard unchanged.
- Proven live: the 3-step chain `chain_leaked_token_bola_admin.run_chain()` now verifies end to end against the running crAPI, and `export_chain_to_grc.py` exported it (run_id `EXR-20261217-TW01`, 3 steps) to a throwaway GRC+Postgres — accepted, then duplicate on a re-run with no new row. Evidence updated in `docs/evidence/red/2026-12-11_y11-vehicle-bola-add-vehicle-403.md` and `..._y13-export-chain-to-grc.md`.

### 2026-12-17 — feature — Red logs a dropped finding explicitly (Y-10; D-022)

- `services/red/red/report/sender.py`: when a finding is given up on after the retry budget is spent (connection errors or repeated 503, the same cases as before), the sender now logs one `finding_dropped` line with `finding_id`, `run_id`, the last status or transport error, and the number of tries. No value or key from the reply body is logged. Retry behaviour is unchanged.
- `docs/DECISIONS.md`: added the missing D-022 entry (final 5-week plan, strict roles, no outbox: plain REST + retry + duplicate check + dead-letter), copied faithfully from `docs/PLAN.md` section 9, status kept as "Proposed — approve at the kick-off".

### 2026-12-14 — feature — Web proxy logs reach Blue (H-05, H-06; SRS M01-03)

- `proxy-forwarder` (Fluent Bit, profiles `targets`/`all`, `lab/collectors/proxy/fluent-bit.conf`): ships the Red targets proxy's `access.json` and ModSecurity `modsec.json` to blue-api `/ingest/raw` as `web_proxy.access` / `web_proxy.modsec`; read positions and unsent chunks survive restarts. `BLUE_INGEST_HOST` in `.env.example`. The unused `proxy-logs` mount on blue-api is removed.
- After Yassin's review: nginx `request_id` in every access line (repeated identical requests stay separate events); `deny` only when ModSecurity itself interrupted the request (`is_interrupted`), so an application's own 403 is never a WAF block; labels only from the two header fields, never from the URL; the forwarder's unsent buffer capped at 200 MB. Live check with the engine On.
- `services/blue/blue/normalize/web.py`: access lines -> `http_request` events on the target behind the proxy port (so enrichment finds AST-SHOP-WEB etc.); ModSecurity transactions -> `waf_alert` / `deny` only past CRS's own anomaly threshold (949110), with rule ID, message and an ATT&CK hint. Run ID and attack stage only in `labels`. New optional fields `url`, `http_method`, `user_agent` (ECS names).
- Normalizer: parsers may return `IGNORED` (recognised, not an event): counted as `ignored`, not dead-lettered.
- `lab/proxy/nginx/triad.conf`: the access log also records `X-Attack-Stage` and the upstream address (M01-03 asks for both headers in the proxy log).

### 2026-12-15 — feature — One-command lab acceptance run for the cable meeting (H-07, H-03, H-05, H-08)

- `scripts/lab/acceptance.py`: runs LAB_LINK tests L1-L8, SOAR block -> person check -> rollback on OPNsense, FortiGate, AD and Linux (S1-S4), the DC01 guard (S5), Fluent Bit cost on DC01 (P1) and "every device's lines parse" (R1); writes one evidence file. `--rehearse` runs on the local stack only, SOAR dry-run, no prompts.
- `docs/lab/ACCEPTANCE_RUN.md`: who does what before and during the meeting. 16 unit tests in `tests/infra/test_acceptance.py`.
- Rehearsal evidence `docs/evidence/blue/2026-12-15_lab-acceptance-rehearsal_services-host.md`: 6 PASS, 0 FAIL, 4 DRY (SOAR planned only), 6 SKIP (lab-only steps). Fixed after Omar's review: S3 network logon on DC01, L4 sure filterlog line, rollback always runs, DRY status, setup list for the lab accounts.

### 2026-12-17 — feature — Gold set labels written (G-08 part 1b)

- `data/grc/gold_mappings.yaml`: all 20 pairs have labels drafted by Claude and individually reviewed and confirmed by Ganna (type or no mapping, rationale, labelled_by "reviewed; first draft by Claude"). GM-01 conflict candidate removed; GM-02 is the one conflict pair (GDPR Art. 44 vs PDPL Art. 14).
- Counts: equivalent 3, overlapping 6, partial 6, framework-specific 1, no mapping 4. Part 2 (scorer for the A-04 engine) is not done.

### 2026-12-17 — feature — Gold set skeleton for the mapping quality check (G-08 part 1)

- `data/grc/gold_mappings.yaml`: 20 requirement -> control pairs (GM-01..GM-20) with empty label fields, later filled with labels drafted by Claude and individually reviewed and confirmed by Ganna.
- `grc.gold`: `show GM-01` prints both sides of a pair; `check` validates the file; `check --complete` fails until all 20 are labelled.
- The 20 pairs include 2 set up as GDPR vs PDPL conflicts and 4 expected to have no mapping. Part 2 (measuring Ahmed's engine) is not done.

### 2026-12-17 — docs — RAG section draft for the CNC 419 report (G-11, part 1)

- `docs/reports/419/G-11_rag_section.md`: report text, results table, demo narration and defense Q&A for the knowledge base and retrieval. Numbers come from `docs/evidence/grc/`. G-11 stays In Progress (the 411 ML part and the video are not done).

### 2026-12-16 — feature — Blue policy gate decisions and explanation object (O-05, part 1)

- `blue/gate/policy.py`: `decide()` gives auto / approval / deny for one proposed action. The SOAR guard (never-block list, GRC protected assets, lab networks) runs first and always wins; no valid explanation = deny; only a self-expiring `block_ip` on a Tier 3/4 asset, from `GATE_AUTO_BLOCK_SOURCES`, with confidence >= `GATE_MIN_CONFIDENCE_BLOCK_IP` is automatic (SRS M07-02, M07-03). LLM triage is not an input.
- `blue/gate/explanation.py`: builds and checks the incident `explanation` object (M06-03); a bare score is refused.
- `blue/gate/README.md`: approval API for the console (O-08). The service and storage come in part 2.

### 2026-12-16 — feature — GRC standards knowledge base and retrieval (G-06)

- `data/standards/nist_800_30.yaml`: 15 tasks and 12 concepts from NIST SP 800-30 Rev. 1.
- `grc/kb/`: local embedding index (numpy files in `data/index/`, not committed) and `retrieve()` over 335 clauses; GDPR clauses cleaned of leftover HTML and headings.
- Default embedding model is `qwen3-embedding:0.6b` (1024 dimensions). This differs from D-006 (`nomic-embed-text`): a follow-up proposal is in `grc/kb/README.md`, Yassin must approve.
- Question sets: 14 (used to choose the model; 12 in the top 5) and 6 held out (6 in the top 5, 3 at rank 1). Small sets, indicative only.
- Limit: `retrieve()` does not work in the GRC container yet (the Dockerfile copies only `data/horusmart`).

### 2026-12-17 — feature — Optimizer: API endpoint and command line (G-07, PR 4)

- `POST /internal/v1/optimizer` (console key, like the risk register): budget in EGP, optional method, `before` = `estimate` or `live` residual, optional `sweep`. Answers with the chosen set, totals, points per 100,000 EGP and a reason per safeguard. Bad budget or method gives 422; a missing or wrong safeguards file gives 503 with the reason (no made-up data). Outside the frozen contract (D-029), so no schema change.
- `python -m grc.optimizer --budget N [--sweep] [--json]`: the same report as text or JSON; exit code 2 on bad input. `grc/optimizer/report.py` builds the report for both.
- The safeguards file is read from `GRC_SAFEGUARDS_PATH`, else `data/horusmart/safeguards.yaml` (not created yet: it waits for the GRC owner's data).

### 2026-12-17 — feature — Optimizer: reasons per safeguard and budget sweep (G-07, PR 3)

- `grc/optimizer/explain.py`: one fixed-template reason per safeguard, from numbers only (chosen with score before/after, reduction, cost and points per 100,000 EGP; not chosen because of zero reduction, same risk, over budget, or a better use of the budget). If no reason is true the plan is refused instead of explained.
- `grc/optimizer/sweep.py`: the solver over a list of budgets (default: 0, then 10% steps of the cheapest way to treat every risk, up to the dearest), and the budgets where the chosen set changes.

### 2026-12-17 — feature — Optimizer: exact grouped-knapsack solver (G-07, PR 2)

- `grc/optimizer/solver.py`: dynamic programme, at most one safeguard per risk; most reduction, then lower cost, then lower ids. Tests compare it with brute force on 600 random cases. `Plan.chosen` is now a tuple of safeguard ids.
- Decision D-033 (Proposed): dynamic programming instead of OR-Tools; SRS M11-02 notes the difference.

### 2026-12-17 — feature — Unseen variant: decision buckets and drift (G-05, second part)

- `ml.evaluate` puts each window in `alert`, `analyst review` or `ignore` (supervised score + Isolation Forest flag; fixed default limits, not tuned on test). Variant windows get their own bucket table and a blind-spot line; false alarms are counted on normal benign windows. Analyst review is never auto-actioned: Blue SOAR must not use it for containment.
- New `python -m ml.drift`: PSI per feature of the variant windows against the train windows of the same class, with a top-features table, a small-sample warning and a summary (PSI > 0.25 is a rule of thumb).
- Synthetic tests only; no real numbers yet. G-05 stays In Progress.

### 2026-12-17 — chore — Pin matplotlib and test the figure (G-05)

- `matplotlib==3.11.2` is pinned in `services/ml/requirements.txt` (direct import only). The figure uses the Agg backend, so CI needs no display, and a new test checks the PNG; it is skipped only off CI, like the model tests.

### 2026-12-17 — fix — Evaluation figure and git-ignore (G-05)

- `data/evaluation/` is git-ignored. The sweep figure now has titles, window and run counts, a small-sample note and the 0.5 default marked. The `--budget` threshold is documented as informational: train benign windows are optimistic for the supervised model.

### 2026-12-17 — feature — Evaluation core, first part (G-05, SRS M06-05)

- `python -m ml.evaluate` reads `<split>_predictions.csv` and writes a Markdown report and CSV tables: confusion matrix, precision, recall, F1 and accuracy (supervised at 0.5, Isolation Forest at its own rule), for all windows and for the leak-free subset (benign + `ip` rows), recall per technique and scenario, and a threshold sweep.
- Variant windows are in their own section, never in the headline. ARP spoofing (T1557.002) is listed as not measurable by ML, not as a miss. Every table shows windows and runs; fewer than 20 windows gets a small sample warning.
- The sweep is a curve; the operating point stays 0.5. The optional alert-budget threshold uses train predictions only. Figures need matplotlib (not installed here, so skipped).
- Tested with synthetic predictions only: no real numbers yet. G-05 is In Progress.

### 2026-12-17 — feature — ML detectors and explanations, first part (G-04, SRS M06-02, M06-03, DEP-02)

- `python -m ml.train` trains HistGradientBoosting and an Isolation Forest (benign windows only) on the train split; `ml/predict.py` returns both scores with their top features (TreeSHAP, or a named fallback without shap). Columns other than `FEATURE_COLUMNS` are refused; tests show run ID and stage do not change predictions.
- `python -m ml.predict` writes `<split>_predictions.csv`: the label columns (`label_reason`, `stage`, `technique`, `variant`) next to the scores, never as features, for the G-05 reports.
- Pinned the ML packages in `services/ml/requirements.txt` (adds numpy) and fixed the TreeSHAP path, now run by tests; CI must not skip the model or SHAP tests.
- New `services/ml/requirements.txt`. Tested with synthetic rows only: no real model or numbers yet.

### 2026-12-17 — feature — ML dataset part 4: labels by stage, ambiguous windows dropped (G-03, SRS M06-02)

- Agreed with Omar (O-02): a window of an attack run is malicious only if it overlaps a stage and has an attacker IP or a `mitre_hint` matching the stage technique or its parent. Other windows of the run are dropped and counted in `stats.json`.
- `web_proxy` events are excluded from the dataset (no HTTP feature); `target_hosts` no longer changes a label.
- Labels files have `label_reason` (`ip` or `hint`), counted per split in `stats.json`, so G-05 can report metrics without the hint-labelled windows.

### 2026-12-17 — feature — ML dataset: several event files and an RC4 ticket feature (G-03, SRS M06-02)

- After Omar's review: `build_dataset --events` takes several `.jsonl` / `.jsonl.gz` files; repeated `event_id`s count once.
- New feature `kerberos_rc4_ticket_count` (service tickets with `mitre_hint` T1558.003); 20 fixed features now.
- Datasheet: ARP spoofing is not an ML miss; web events are grouped by target host; `other` events are dropped.

### 2026-12-17 — feature — ML dataset part 3: split, build and datasheet (G-03)

- `python -m ml.build_dataset` writes train and test CSV files (features and labels apart) and `stats.json`; `ml/split.py` splits by run, per scenario, seed 42, variants always in test. `runs.jsonl` stages are now checked objects, and `.jsonl.gz` input is accepted.
- `data/DATASHEET_blue_windows.md` is a template: no real data and no real numbers yet.

### 2026-12-16 — feature — ML dataset part 2: features and DEP-02 guard (G-03, SRS M06-02)

- `ml/features.py`: 19 fixed features per window (authentication, DNS, lateral movement, host activity). Feature code reads only a few copied fields, never labels, run ID, attack stage, raw log or source IP; `check_matrix` refuses any other column. Run ID, entity and label go in a separate table.
- SRS M06-02: windows are labelled by attacker IP or target host. Tested with synthetic rows only.

### 2026-12-16 — feature — ML dataset part 1: runs, windows, labels (G-03, SRS M06-02)

- New package `services/ml/` (owner Ganna). `ml/runs.py` checks `data/datasets/runs.jsonl` and returns completed runs; `ml/windows.py` makes 60 s windows per source IP or host; `ml/labels.py` labels them by attacker IP or target host and drops windows that are near a run, outside every run or over two runs.
- Tested with synthetic rows only. No features, split or real dataset yet.
- After Hamza's review: `web_proxy` events are grouped by target host (the proxy sees only the Docker gateway address), and silence-monitor events (source `other`) make no window.

### 2026-12-17 — feature — Optimizer: safeguard model, loader and risk reduction (G-07, PR 1)

- `grc/optimizer/`: `Safeguard` (cost in whole EGP, likelihood after), a loader that checks a safeguards file and reports every problem at once, and the reduction of one safeguard = score before - score after, using the analyst's method on the same scenario. No solver yet (next PR) and no `safeguards.yaml` yet: it waits for Ahmed's data; the tests use a synthetic fixture. Note: `octave_allegro` ignores likelihood, so every reduction is 0 with it.

### 2026-12-17 — docs — G-09 fault injection report

- `docs/evidence/int/G-09_fault_injection_report.md`: pass/fail per case from a real run (13 passed). 4 PASS, 2 differ from the docs (TESTING F3, F4), 3 not tested yet. G-09 stays In Progress.

### 2026-12-17 — feature — Fault test: GRC stopped (G-09, part 2a)

- `tests/integration/test_faults_grc_down.py`: Red's sender against an unreachable GRC that comes back.
- Finding: after 3 tries the finding is not sent again (no outbox, D-022), and Red has no cached asset profile. `docs/TESTING.md` F4 still says otherwise.

### 2026-12-17 — fix — Secret scan false positive on PR #132 (G-09)

- Reworded the docstring of `tests/integration/test_faults.py` and added `.gitleaksignore` for the one finding in the earlier commit. No secret was involved.

### 2026-12-17 — feature — Fault tests inside a Purple run (G-09, part 1)

- `tests/integration/test_faults.py`: duplicate, malformed and late events injected into the standalone run.
- Finding: an incident that arrives before its finding gives the same final risk values, but the risk history never names the incident, and there is no pending correlation (`docs/TESTING.md` F3). The test records this actual behaviour.

### 2026-12-17 — feature — Purple runner, standalone mode (G-12, part 1)

- `scripts/purple_run.py` (`make e2e`): one run ID through the real GRC code (fresh in-memory store, fake keys) with stand-in Red and Blue events from the contract examples; JSON and Markdown evidence.
- G-12 stays open: stand-in steps are marked STAND-IN and the alert step MISSING. Integrated mode is not implemented.

### 2026-12-16 — feature — LLM usage report and first measured numbers (G-14, part 3)

- `python -m triad_common.llm_report`: calls, tokens, latency p50/p95/total and estimated equivalent API cost per run, module and role; per-finding/alert/document figures only from counts the caller gives. `--log` takes several files (identical files count once); a missing file is an error.
- `triad_common/llm_prices.json`: one hosted reference price (Gemini 3.5 Flash-Lite, official page, read 2026-12-16). Real cost of our local models is 0.
- `docs/evidence/llm/`: GRC obligation extraction measured on a GDPR excerpt. Red and Blue are not measured yet.

### 2026-12-16 — feature — LLM token budgets and timeout fallback (G-14, part 2)

- Token budget per `run_id` and role (`LLM_BUDGET_*`, unlimited by default), checked before each attempt; `BudgetExceeded` (an `LLMError`) is raised and recorded.
- On timeout: one retry, then the role's fallback model (`LLM_FALLBACK_*`, `llama3.2:3b` for triage only), then `LLMTimeoutError`. Before, a timeout was tried 3 times.
- Calls to local model hosts no longer go through `HTTP_PROXY`/`HTTPS_PROXY` (D-005).

### 2026-12-16 — feature — LLM call metering and local-host check (G-14, part 1)

- `triad_common/llm_usage.py` + `llm.py`: one record per LLM attempt (module, role, model, run_id, unit, latency, outcome, token counts; `estimated` when the server sends none), never prompt, answer or error text. Callers label work with `llm_context(run_id, unit)`; file path in `LLM_USAGE_LOG`.
- With `LLM_PROVIDER=ollama`, a base URL that is not local is now refused (D-005). **If your `.env` uses `host.docker.internal`, add `LLM_ALLOWED_HOSTS=host.docker.internal`.**
- Budgets, fallback, prices and reports are not in this part.
- After Hamza's review: `.env.example` uses `LLM_USAGE_LOG=/var/log/triad/llm_usage.jsonl`; if the file cannot be written, records go to stderr as JSON lines with one warning. `::1` counts as local. The volume and image folders come with H-14.

### 2026-12-17 — feature — blue-soar containment service for the approval gate (H-07, D-031)

- `services/blue/blue/soar/api.py`, compose service `blue-soar` (profiles `blue`/`all`, no host port): `POST /soar/v1/actions`, rollback, status. Same guard, runner and `blue.soar_actions` log as the CLI; a device changes only with `execute: true` and `SOAR_ALLOW_EXECUTE=true`; GRC protected assets are added to the guard, and without GRC's list no device is changed; key `SOAR_API_KEY` (generated by `make_env.py`); the expiry loop runs inside the service. API for Omar: `docs/blue/SOAR_API.md`.
- The SSH adapter can read a `known_hosts` file (`LINUX_SSH_KNOWN_HOSTS`); blue-soar mounts `SOAR_SECRETS_DIR` read-only at `/run/soar` for the SSH key, known_hosts and the lab CA (`lab/soar/README.md`).

### 2026-12-16 — infra — Platform llm service and compose completeness (H-14, D-031)

- `llm` service (Ollama, profiles `llm`/`all`, platform network only, separate from the targets' own `ollama`): models in `OLLAMA_MODELS_DIR` or the `llm-models` volume, healthcheck, host port `LLM_HOST_PORT` (11435), optional GPU with `docker-compose.gpu.yml`. `LLM_BASE_URL` now defaults to `http://llm:11434/v1`.
- `scripts/lab/llm_models.py`: pulls the models named in `.env` into the llm service (or a native Ollama with `--native`).
- LAB_SETUP section 9: what runs in EVE-NG and every compose service by SRS layer, with the placeholders still owed. README: clean-clone steps. CI job `compose`: `docker compose --profile all config -q`, also with the GPU file.

### 2026-12-16 — feature — Sysmon DNS queries and an events export for the ML dataset (H-06, for Ganna's G-03)

- Sysmon event 22 (DNS on DC01) now fills `dns_query`, in the same form as the OPNsense Unbound parser.
- `scripts/lab/export_events.py`: `blue.events` for a UTC time range as JSON lines, ordered, optional `--source` filter; reads Postgres through the compose container. Events stored before a parser change keep their old fields.

### 2026-12-17 — fix — Treatment plan and rationale limited to 2000 characters (A-08, review on #86)

- A treatment `plan` or sign-off `rationale` over 2000 characters is refused with 422 and nothing is written to the audit log (2 MB was accepted before).

### 2026-12-17 — docs — G-13 and G-15 marked Completed

- G-13 (Gate 2 smoke test, PR #83) and G-15 (SRS rows, PR #80) are merged. G-13 keeps one open item: the clean-clone `docker compose --profile all up` check (D-031, needs H-14).

### 2026-12-17 — docs — SRS E08-01: no "no lost records" without an outbox (G-09, D-022)

- `docs/srs/SRS.md` row E08-01 only: Red's sender tries 3 times with the same `event_id`, then gives up (`finding_send_failed`, `ok=False`); nothing resends after GRC returns, so the finding is lost. Blue keeps cached profiles and marks them stale. "Differs from the draft" notes the changed promise.

### 2026-12-17 — docs — Architecture matches what is built: no Redis, no outbox (D-009 superseded by D-022)

- `docs/DECISIONS.md`: D-009 marked Superseded by D-022 (PLAN.md section 9). Nothing new is decided; the table now matches the accepted plan.
- `docs/ARCHITECTURE.md`: Blue pipeline figure and tech table show Postgres `blue.raw_events` -> `blue.events` instead of Redis Streams; integration reliability shows retry with back-off and the same `event_id` instead of an outbox; compose profiles and the platform host list without Redis. `services/blue/README.md` and the H-10 report note updated.

### 2026-12-16 — fix — Console keeps the first user pick after a server start (H-11)

- `console/pages/` is renamed to `console/views/`. With a `pages/` folder, Streamlit ran the first script after a start in its old multipage mode and the first "Signed in as" pick was ignored. New pages go in `console/views/`.

### 2026-12-16 — fix — Treatment store answers 503 when the database is down (A-08)

- `grc/risk/pg_treatment_store.py` uses the same connect wrapper as `PostgresStore`, so a database outage gives 503 with `Retry-After` instead of 500.

### 2026-12-16 — fix — CISO page: second CISO, safe IDs, plain text (A-10, review on #92)

- `console/roles.py`: second synthetic CISO `r.owner`. With one CISO nothing could be signed, because nobody signs their own proposal.
- Typed IDs are checked before they become part of a URL path (letters, digits, `.`, `_`, `-`), so `../` cannot reach another GRC endpoint with the console key.
- Text written by users or other services (plans, AAR suggestions, file names, GRC errors) is escaped: no Markdown links or images.
- Follow-up (Yassin): escaping still let bare web and email addresses become links, so that text is now shown inside an inline code span, where nothing is formatted or linked.

### 2026-12-14 — feature — CISO / Risk Owner workspace in the console (A-10)

- `console/pages/ciso.py` replaces the H-11 placeholder: tabs for assets and BIA, risk register, sign-off queue, after-action review, regulations and optimizer. Reads GRC over HTTP (`console/grc_client.py`); a tab whose endpoint is in an unmerged GRC PR says what it waits for. Proposals and sign-offs write the console audit entry first and call GRC only if that worked.
- GRC `GET /internal/v1/bia?budget=low|medium|high` (`grc/api/bia.py`, console key only): the A-07 BIA rule checks, recommended resumption site and SLA audit findings per asset.

### 2026-12-12 — feature — GRC reads DOCX regulations (A-03)

- `grc/ingest/readers.py`: `read_docx()` (python-docx, D-013) keeps paragraphs and tables in order and takes page numbers from Word's page-break hints; zip bombs and non-Word zips are refused. `read_document()` picks PDF or DOCX from the file's first bytes; the upload endpoint now accepts both.

### 2026-12-12 — feature — GRC regulation upload endpoint (A-03, SRS M08-02)

- `POST /internal/v1/regulations` (PDF + code) reads and splits at once, then extracts quote-checked obligations in the background; `GET /internal/v1/regulations/{code}` returns status, obligations and rejected quotes. GRC-internal (console only, `GRC_API_KEY`), documented in `services/grc/README.md`. GRC now pins `openai` and `python-multipart`.
- Review fixes: the key and size are checked before the body is read (411 without `Content-Length`); files are parsed in a worker thread; an unpacked DOCX is limited to 40 MB; GRC refuses to start when `GRC_API_KEY` equals the Red or Blue key; a database outage gives 503.

### 2026-12-14 — feature — Live risk from Red findings and Blue incidents (A-06, SRS M10-03, M10-04)

- `grc/risk/live.py`: a verified Red finding (or every verified step of a chain) sets the asset's inherent and residual likelihood to 5; Blue `residual_status` contained returns residual to the estimate, remediated to 1; other statuses change nothing and Blue never raises residual. TEAM ASSUMPTION (Ahmed), not from a standard. Every change names its event.
- GRC applies the rules to each newly accepted finding or incident (duplicates change nothing) and replays the stored events on start, so values and history survive a restart. `events()` added to both stores.
- `GET /internal/v1/risks` now gives estimate, inherent and residual scores; `GET /internal/v1/risks/history` lists the changes, newest first.
- Review fix (Hamza, #100): the result no longer depends on which event reaches GRC first. Each risk keeps the time of Blue's last containment (`contained_at`) or remediation (`recovered_at`); a finding verified before that time (`verified_at`, else `event_time`) raises only inherent likelihood, not residual.
- Review fixes: a Blue result older than the newest proof no longer lowers residual, however late it arrives. GRC now refuses an impossible or zone-less `date-time` with 422 (Red and Blue see this; their current payloads pass), and skips a stored event with a bad time on restart instead of failing to start.

### 2026-12-14 — infra — Step-by-step rebuild guide and fuller isolation check (H-09)

- `docs/lab/LAB_SETUP.md` section 10: empty laptop to a running, checked stack, with the expected output of each step, the manual P3 check for lab VMs, the pre-exercise checklist and the problems we have hit. Section 4 now lists the Red allowlist exactly as `scope.py` has it.
- `scripts/lab/make_env.py`: `.env` from `.env.example` with random passwords that match their `*_DATABASE_URL`, plus `RED_API_KEY` and `BLUE_API_KEY`; prints names only, never overwrites.
- `scripts/preflight.py`: P4 (Red allowlist in `scope.py` equals the approved list, read as text) and P7 (NTP offset to `PREFLIGHT_NTP_SERVER` under 2 s); honours `COMPOSE_PROJECT_NAME`; first line gives UTC time and commit for evidence.
- `pm/tasks/30_hamza_blue.yaml`: `pr` filled for H-05, H-06, H-07, H-08 and H-11.

### 2026-12-12 — feature — GRC after-action review from a Blue incident (A-08, SRS M12-04)

- `grc/aar.py`: timeline from Blue's timestamps; MTTD/MTTC against GRC targets per tier (`data/horusmart/response_targets.yaml`, GRC estimate, not a standard), MTTR against the asset's RTO and any covering SLA; met / missed / not yet; fixed-rule policy-update suggestions with their reason; status draft. The console reads it at `GET /internal/v1/incidents/{incident_id}/aar` (`GRC_API_KEY` only; Red/Blue keys get 403), built from the newest stored incident update by `event_time`.
- Review fixes (Hamza, #87): a false positive (`status` or `residual_status`) gets no MTTD/MTTC/MTTR checks and one suggestion, tune the rule that fired; an incident still open (`residual_status` open and `status` not recovered/closed) gets no AAR yet: `AarNotReady`, HTTP 409.

### 2026-12-14 — feature — Risk register endpoint for the CISO console (A-10)

- GRC `GET /internal/v1/risks?method=iso27005_nist80030|octave_allegro` (`grc/api/risks.py`, console key plus user and role): every scenario in `risks.yaml` scored by the chosen A-05 method, with its working steps and its current A-08 treatment state. Score changes from Red findings and Blue incidents come with A-06.

### 2026-12-12 — feature — GRC risk treatment and CISO sign-off (A-08, SRS M11-01, M11-03)

- `grc/risk/treatment.py` + `/internal/v1/risks/...`: every risk gets Mitigate, Transfer, Avoid or Accept; a proposal is `PENDING_CISO_APPROVAL` until the CISO role signs with a written rationale (longer for Accept), never their own proposal; others get 403. Every step is written to the audit log first (`common.audit_log` with a database). With a database the current state is kept in `grc.risk_treatments` (row lock per risk).

### 2026-12-15 — feature — Policy-to-Proof test request for a control (A-12 step 1, PROPOSAL-A5)

- `data/horusmart/control_tests.yaml` (GRC estimate): how Red can try to break a control; first plan CTL-ACC-03 (object-level authorisation) on AST-MOBILE-API, CWE-639 / T1190, the BOLA of the demo.
- `grc/proof.py`: `load_plans` refuses unknown controls, assets the control does not cover, bad CWE/technique IDs and duplicates; `build_request` gives a `proposed` test request (Red runs it only after a human approves) and refuses planned controls (a gap, not a test).
- `proof_status` (step 2): walks the matching stored events in time order: Red verified finding -> failed; Blue remediated -> fixed, waiting for retest; Blue's `virtual_patch_validation` replay of that PoC blocked -> proven (not blocked -> failed); Red rejected retest after the fix -> proven. Each step keeps its evidence refs. Contained is not a fix; a rejected attempt with no fix since the attack proves nothing.

### 2026-12-14 — feature — Compliance drift from verified Red findings (A-06, SRS M09-03)

- `grc/mapping/drift.py`: a verified Red finding (or each verified step of a chain) flags every implemented or partial control in `controls.yaml` that lists the attacked asset (rule A, decided by Ahmed); planned controls are not flagged. One flag per control and asset with all findings behind it, plus the clauses per framework whose evidence is now in doubt. Logic only: the endpoint and console view come after #86 and #88 merge.

### 2026-12-14 — feature — HorusMart policy hierarchy (A-09 part 2, SRS M08-03)

- `data/horusmart/policy.yaml` (our wording) + `grc/governance/policies.py`: Executive Policy POL-ISMS-01 -> 13 control standards (one per control domain) -> 27 SOPs (one per control, fixed template). Each item names its parent; `trace()` goes from an SOP up to the policy and down to framework clauses. Draft until the CISO approves. Output `docs/grc/POLICY_HIERARCHY.md`; a test fails if it is out of date or edited by hand.

### 2026-12-12 — feature — GRC risk method chosen in config (A-05)

- `grc/risk/engine.py`: `GRC_RISK_METHOD` (in `.env.example`, default `iso27005_nist80030`) picks the ISRM method; an unknown name is refused with the list of choices. `compare(asset_id)` scores one asset with every method.

### 2026-12-14 — feature — AI model governance register (A-09 part 1, SRS M08-04)

- `data/grc/ai_register.yaml`: one entry per AI component (Red planner, Blue triage, GRC analyst, shared embeddings, ML anomaly detector, and HorusMart's customer chatbot): purpose, data minimization, autonomy, privilege limits, prompt-injection controls, output checks, GDPR / PDPL status and open issues. `grc/governance/ai_register.py` refuses an incomplete entry and reports drift when an LLM role or the embedding model in `.env.example` is not registered with the same model name.

### 2026-12-12 — feature — GRC regulation reading, clauses and quote-checked obligations (A-03, SRS M08-02)

- `grc/ingest/`: PDF reader (PyMuPDF, D-013), clause splitter keeping article and pages (running headers removed; paragraph fallback when a document has no headings), and LLM obligation extraction kept only when the quote is in the source word for word. Evidence: GDPR (seen) and NIST SP 800-53 r5 (unseen) in `docs/evidence/grc/`.

### 2026-12-14 — feature — GRC control catalog for cross-framework mapping (A-04 step 1, SRS M09-01)

- `data/horusmart/controls.yaml`: 27 synthetic HorusMart controls (GRC estimate), each with the ISO 27001, NIST SP 800-53, PCI DSS and GDPR clause IDs it meets (IDs only, D-015; no PDPL or ISO 42001 yet). `grc/mapping/controls.py` refuses a catalog with a bad ID, unknown asset or framework, or a clause that does not exist.
- `grc/mapping/links.py` (step 2): many-to-many obligation -> control links typed equivalent / overlapping / partially overlapping, or an obligation marked framework-specific. Each needs a rationale and a word-for-word quote (3+ words) from both sides; a broken proposal is kept in `rejected` with its reason.
- `grc/mapping/gaps.py` (step 3): each obligation is met / partly met / not met / not reviewed, with reasons; asset gaps (a framework the asset must follow that no implemented control cites) and control gaps (419-C5: a control meets one of its assets' frameworks but not another). Today: Egypt PDPL and ISO 42001.
- `grc/mapping/propose.py` + `report.py` (step 4): the local `grc` model proposes links per obligation (schema allows only catalog control IDs); `check_links` decides; a failed call leaves the obligation not reviewed. The Markdown mapping report shows verdicts, both quotes, the other frameworks reached through each control, refused proposals and gaps. Tested with a fake model only.

### 2026-12-11 — feature — GRC single points of failure and STRIDE proposals (A-05, SRS M10-02)

- `grc/risk/spof.py`: deterministic SPOFs from the register's `dependencies` (failure flows to everything that needs an asset), ranked by most critical tier hit, then reach; cycles and unknown assets are errors.
- `grc/risk/stride.py`: the local LLM proposes up to 6 STRIDE threats per asset (JSON schema, contract STRIDE names, data class `lab`); the code sets the asset and status, and only a named human review accepts or rejects.

### 2026-12-11 — feature — GRC risk engine part 1: scenarios, plug-in interface, ISO 27005 / NIST 800-30 and OCTAVE Allegro (A-05)

- `data/horusmart/risks.yaml`: 8 synthetic risk scenarios (one per asset), likelihood and impact 0-5 in the five OCTAVE impact areas (CNC 419 Lec. 3 scales); `grc/risk/scenarios.py` checks them.
- `grc/risk/methods/`: one `RiskScore` shape (score, scale, level, steps, source) and `METHODS` by name; `iso27005_nist80030` (likelihood x worst impact, slide 17 matrix) and `octave_allegro` (sum of area priority x Low/Moderate/High).

### 2026-12-15 — contract — Trace graph schema for GET /api/v1/trace/{exercise_run_id} (BONUS-3D, A-10)

- New `contracts/schemas/trace.schema.json` (1.0.0) and the path in `openapi.json` (1.0.0 -> 1.1.0) for the endpoint CONTRACTS.md already lists: nodes (asset, finding, detection, incident, containment, risk, risk_update, decision, aar), each with `provenance` and `source_system`, and links with a fixed `relation` list. One valid and three invalid examples. Additive only: no existing field changes. Needs Red, Blue and GRC owner approval (`contract-change`).

### 2026-12-14 — infra — OPNsense and LNX-APP01 built in EVE-NG (H-03)

- Built on Omar's laptop: OPNsense 26.7.11p1 (rules, Suricata ET Open, Unbound query log, NTP from DC01, remote syslog) and LNX-APP01 (Ubuntu 24.04.5, `setup_lnx_app01.sh` verify passes, P3 PASS). Evidence: `docs/evidence/lab/H-03/2026-12-14_opnsense-lnx-app01_omar-laptop.md`.
- `docs/lab/LAB_TOPOLOGY.md`: OPNsense RAM 2 → 3 GB (Suricata with all ET Open rules used 90 % of 2 GB); LAN rule order; Unbound added to remote logging; install notes.
- `lab/windows/01_dc_prepare.ps1`: DC01 announces its clock as reliable (`LocalClockDispersion` 0, `w32tm /reliable:yes`); without it OPNsense's ntpd never syncs to DC01.

### 2026-12-12 — docs — Gate 2 smoke test (G-13)

- `tests/integration/test_gate2_smoke.py` (marker `integration`): API-01 -> API-03 -> API-04 on the GRC API plus 422 for a schema-invalid and an unverified finding, and a SARIF 2.1.0 finding (built by Red's exporter from the contract example); runs in-process or against a live URL (`TRIAD_SMOKE_GRC_URL`). Evidence: `docs/evidence/int/2026-12-12_g13-gate2-smoke.md` (4/4 pass in-process and on the real grc-api in Docker; SARIF fresh accept seen in-process only; mock-grc accepts an unverified finding, known gap; Red and Blue not running yet).

### 2026-12-12 — fix — mock-grc rejects non-verified findings (M01-04)

- `tests/mocks/mock_grc.py`: `POST /api/v1/findings` answers 422 and dead-letters any finding whose `exploit_status` is not `verified` (envelope or bare payload), with the same reason text as the real GRC. Tests and the mock README updated.

### 2026-12-14 — infra — Plan for the EVE lab ↔ services host link (H-03, H-05; issue #95 point 4)

- `docs/lab/LAB_LINK.md`: one Ethernet cable extends lab-mgmt (EVE Cloud1 / pnet1 bridged to Omar's wired NIC) to the services host at 10.10.99.10, so lab logs reach the Compose Blue stack and SOAR reaches the lab devices, as Dr. Hataba's 14 Dec notice requires (EVE = network + victims only). Steps on both laptops, the OPNsense OPT3 rules SOAR needs, a link test L1-L8, and the open question of attack ingress (waits for #95).
- `lab/services-host/lab_link.ps1`: `-Check` (read-only), `-Apply`, `-Remove` for the services host address, routes to the lab segments via OPNsense and collector firewall rules on the wired adapter only.

### 2026-12-14 — feature — Cisco ASA syslog parser, simulated (H-04, H-06; D-008, SRS M05-01)

- `services/blue/blue/normalize/cisco.py`: Cisco ASA / FTD syslog -> normalized_event (source `cisco_asa`). ACL denies and permits (106001, 106023, 106100), built connections with the right direction (302013/302015), management and AAA logins (605004, 605005, 113015), threat detection (733100); any other message keeps its ID only.
- Aggregator listens on 5516 UDP/TCP (tag `cisco_asa.syslog`, already planned in LAB_SETUP §7); `send_test_events.py` sends two ASA lines.
- No Cisco device in the lab, so the parser is tested on sample lines written in the formats of Cisco's message guide (`tests/fixtures/cisco_asa/`) and is reported as **simulated**.

### 2026-12-15 — feature — Alert source when a log source goes quiet (H-08, for Omar's R-SILENT-01 and R-HEALTH-01)

- `services/blue/blue/normalize/silence.py`: per-host `source_silent` / `source_resumed` events, or one `pipeline_silent` / `pipeline_resumed` when everything goes quiet at once; source `other`, contract 1.0.0 unchanged. Runs in the normalizer loop; settings `SILENCE_*` in `.env`.
- Windows and Linux Fluent Bit agents send a heartbeat every 60 s (`dummy` input, tag `other.<host>`); the normalizer counts and drops it.
- 18 unit tests; live test with two real Fluent Bit agents: `docs/evidence/blue/2026-12-15_h08-source-silence_services-host.md`.

### 2026-12-11 — fix — Asset matching ignores loopback and shared addresses (H-06)

- Since A-01 (PR 62) three web assets share `127.0.0.1` (ports 8080/8081/8082). The event has no port, so the IP lookup gave every 127.0.0.1 event AST-ASSIST-LLM (tier 3). Now loopback addresses and any address used by several profiles are left out of the IP lookup (logged once); hostname matching is unchanged. Found by Yassin in the PR 67 review.

### 2026-12-16 — contract — Batch 2 merged by team-lead override, Blue confirmation pending (D-032)

- PRs #71, #72, #76 and #73 were merged by the team lead (Yassin, Red owner); Ahmed (GRC) wrote them. Omar approved earlier commits of #71 and #72; the newest commits, and #76 and #73, had no Blue review.
- Red side: unit tests passed, the export script got `accepted` then `duplicate` against the merged GRC (crAPI attack faked), and the sender retries on 503 (PR #112).
- Blue to confirm or object: the retry rule and bare incident = `incident.opened` only (#72); matching run IDs (#76); LNX-APP01 Tier 3, eligible for auto-block (#73); GRC refusing to start on empty or equal keys (#71). See `docs/DECISIONS.md` D-032.

### 2026-12-11 — contract — example LNX-APP01 matches the register: Tier 3 (contract-change, example only)

- `contracts/examples/valid/asset_profiles.json`: AST-LNX-APP01 tier and BIA values copied from `data/horusmart/assets.yaml` (Tier 3, agreed with Omar). New contract test `test_example_profile_matches_register`, so the mock GRC and the real API cannot drift apart again.

### 2026-12-11 — contract — envelope and payload exercise_run_id must match (contract-change, no schema change)

- `grc/intake.py`: an envelope whose `exercise_run_id` differs from its payload's gets 422 + dead-letter (findings, SARIF and incidents). CONTRACTS.md section 3 states the rule.

### 2026-12-11 — contract — document X-TRIAD-Key and the 401 / 403 / 503 replies (contract-change, no field change)

- `contracts/openapi.json`: `securitySchemes.TriadKey`; `POST /api/v1/findings` and `/incidents` list 401, 403, 503 (with `Retry-After`); the key is optional on `GET /api/v1/assets/profile`. CONTRACTS.md section 2: a bare incident means `incident.opened` only.

### 2026-12-11 — fix — GRC API hardening after the reviews of PRs 64 and 65 (A-02)

- Bad input is 422 + dead-letter, never a 500: malformed SARIF results, invalid UTF-8, the NUL character; a missing SARIF `step_index` stays missing (was 0). A non-ASCII `X-TRIAD-Key` is 401.
- Database down: 503 with `Retry-After`, and `/healthz` is 503 too. GRC logs now reach the container log.
- Keys are tied to endpoints: findings only with `RED_API_KEY`, incidents only with `BLUE_API_KEY` (403 otherwise). `GET /api/v1/assets/profile` stays open until the console sends a key.

### 2026-12-16 — fix — Red sender retries 503 as the contract rule requires (Y-13)

- `services/red/red/report/sender.py`: a 503 reply is now sent again with the same `event_id`, after `Retry-After` seconds (capped at 30, 1 if missing or not a number). `retry_attempts` (3) is the total number of tries per target, shared with the existing retry on transport errors. 401, 403, 422 and 500 are not retried. The rule is written in CONTRACTS.md by PR 72.
- `test_export_chain_to_grc.py`: the fake proof had no requests, so the real GRC would have answered 422. It now has one, and the test validates the built finding against `finding.schema.json`.

### 2026-12-15 — docs — CNC 411 report and video sections, first draft (H-10)

- `docs/blue/REPORT_411_HAMZA.md`: architecture and lab, §4-A log schema and artifacts, §4-C containment, for Omar's report (O-10). Each claim points to code or evidence; status markers per part; unmeasured numbers left as `TODO(result)`.
- `docs/blue/DEMO_411_HAMZA.md`: video parts A (0:00–0:40, topology and logs) and B (2:40–3:40, containment and safety) with what to show and say.

### 2026-12-14 — docs — CNC 419 report outline and live demo script (A-11)

- `docs/grc/REPORT_419.md`: the report skeleton with every CNC 419 handout label, its answer, code and status (merged / open PR / missing with reason), the results and screenshots still needed, and open questions (no BIA violation in the real register; optimizer owner; conflict without PDPL).
- `docs/grc/DEMO_419.md`: 5–7 min executive walkthrough built only from what the code does, event-sending commands, inject answers, and what must merge before a rehearsal.
- Update 2026-12-15: outline adds the trace (BONUS-3D, #104/#105), Policy-to-Proof (A-12, #107), compliance drift (#101), D-026 (#108) and both review fixes; demo adds the Trace tab and two injects (incident before finding, AAR of an open incident).

### 2026-12-14 — docs — FortiGate placement and setup steps (H-04)

- `docs/lab/LAB_TOPOLOGY.md` section 5: FortiGate-VM as a virtual wire between Kali (e0) and lab-attack, so attack traffic passes FortiGate and OPNsense with no IP changes; trial activation once on `setup-nat`; mgmt 10.10.99.2, hostname `fortigate`, syslog to 10.10.99.10:5515, REST API user for the SOAR quarantine driver (token only in `.env`). Items still to confirm on the device are listed there.

### 2026-12-15 — decision — D-026 proposed: live risk rules (A-06)

- `docs/DECISIONS.md` D-026 (Proposed): the A-06 rules as built in PR #100 (fixed likelihood values, Blue lowers residual only, ordered by when things happened), the options against the ARCHITECTURE.md §8.1 draft, and a follow-up option to require the A-12 proof before "remediated" lowers residual risk. §8.1 now points to D-026; its table is unchanged.
- D-027 (word-for-word quote check, no similarity), D-028 (stored events are the record, replayed on start) and D-029 (console-only endpoints under `/internal/v1/`, outside the frozen contract), all Proposed: decisions already in the GRC code, written down for review (GATE-3 decision records).

### 2026-12-12 — docs — Ganna's SRS rows confirmed (G-15)

- `docs/srs/SRS.md`: *Draft* removed from M01-02, M01-04, M06-02, M06-05, M08-01, M09-02, M11-02, E02-01, E05-01, E06-01, E07-01, E08-01; each row has a "Differs from the draft" line. DEP-02 and OQ-01 are now *Confirmed*. Review status table updated.
- `pm/tasks/40_ganna_ai_qa_grc.yaml`: G-15 In Review.

### 2026-12-16 — decision — EVE-NG scope and docker-compose reproducibility (D-031)

- Dr. Hataba's notice limits EVE-NG to the CNC 411 network and victim machines; everything else must run from docker-compose.yml. New task H-14 (Hamza); G-13, G-14 and O-02 get +1 h; Blue stages become separate compose services; LLM_BASE_URL and an llm service; attack-runner container. Planned hours 397 h -> 402 h.

### 2026-12-10 — decision — Workflow tools such as n8n: allowed as glue, not adopted for now (D-030)

- Dr. Hataba allows self-hosted n8n only as integration glue; core engines must be our own code. One optional stretch task, H-13 (Hamza). Planned hours unchanged.

### 2026-12-11 — feature — Export the Y-11 chain to a real GRC (Y-13)

- `services/red/scripts/export_chain_to_grc.py`: runs the Y-11 chain against crAPI through the proxy, builds the finding with `finding_json.build_chain_finding()`, and sends it to GRC with `sender.Reporter`. Reads `GRC_BASE_URL` and `RED_API_KEY` from the environment (or the repo's `.env`); stops with a clear message, before any network call, if `RED_API_KEY` is empty. Prints only `run_id`, `finding_id`, the step count and GRC's accepted/duplicate reply; never a key. Uses `RunController.finding_id_for(chain.CHAIN_ID)`, so re-running the script with the same `--run-id` is a duplicate in GRC, not a second finding.
- `services/red/red/report/sender.py`: `Reporter.blue_url` is now optional, and `send_finding(..., send_to_blue=True)` can skip Blue (needed here: Blue is not running). Existing callers, which always give both URLs and never pass `send_to_blue`, are unaffected. `SendResult` gained a `body` field (the parsed JSON reply), so a caller can tell GRC's `accepted` apart from `duplicate`, not only the HTTP status code.

### 2026-12-11 — feature — GRC API part 2: Postgres store, X-TRIAD-Key, OpenAPI match (A-02)

- `services/grc/grc/pg_store.py`: tables `grc.events` and `grc.dead_letter`; duplicates found by the database (`ON CONFLICT DO NOTHING` on event_id and on finding_id / incident_id).
- `app_from_env()`: `GRC_DATABASE_URL`, or `GRC_STORE=memory` (no silent fallback); `GET /healthz`; `services/grc/Dockerfile`.
- POST endpoints need `X-TRIAD-Key` = `RED_API_KEY` or `BLUE_API_KEY` (401; 503 if none set). `GET /api/v1/assets/profile` stays open for Blue's enrichment.
- `test_api_openapi.py`: GRC paths, methods and query names must match `contracts/openapi.json`.

### 2026-12-11 — feature — GRC API part 1: asset profiles, findings (JSON + SARIF), incidents (A-02)

- `services/grc/grc/api/app.py`: `GET /api/v1/assets/profile` (from `data/horusmart/assets.yaml`, < 500 ms), `POST /api/v1/findings` (JSON, envelope or SARIF 2.1.0; only `verified` accepted, SRS M01-04), `POST /api/v1/incidents`. 202 accepted / duplicate (same event_id, or a second create for the same finding_id / incident_id), 422 + dead-letter with `detail`.
- In-memory store for now; Postgres, `X-TRIAD-Key` and the OpenAPI match follow in part 2.

### 2026-12-11 — docs — SRS and Canvas follow-ups after PRs #37-#40 (O-11, O-12, O-13)

- `docs/srs/BUSINESS_CANVAS.md`: Ahmed's block 2 and block 8 changes from PR #38 (market as *Assumption*, risk owners as users, A-09 register sentence).
- `docs/srs/SRS.md`: review status table updated to 11 Dec (12 *Draft* rows left, all with Ganna, G-15); Gate 1 risk now says contracts are frozen (D-025).
- `pm/tasks/20_omar_blue.yaml`: O-13 Completed (PR #37 merged).

### 2026-12-11 — fix — Normalizer sends X-TRIAD-Key to GRC (H-06)

- `fetch_profiles` sends Blue's own `BLUE_API_KEY` as `X-TRIAD-Key` on GET `/api/v1/assets/profile`, so GRC (A-02) can require a key on that endpoint too. Empty key: request without the header and a warning at start. A refused key (401) counts as GRC unavailable: events get `stale_context: true`. It logs its own warning ("GRC rejected our X-TRIAD-Key (401): check BLUE_API_KEY"), so a wrong key does not look like a GRC outage.

### 2026-12-11 — fix — Asset register uses the target addresses Red uses (A-01)

- `data/horusmart/assets.yaml`: `ip_or_url` of AST-SHOP-WEB, AST-MOBILE-API and AST-ASSIST-LLM is now the proxy address Red uses (`http://127.0.0.1:8080/8081/8082`, `services/red/red/lab.py`) instead of container IPs that change on rebuild (Yassin's answer).

### 2026-12-11 — fix — Red gives each finding a stable finding_id per run (Y-10 follow-up)

- `services/red/red/report/run_control.py`: `RunController.finding_id_for(key)` returns `FND-<run_id>-<nnn>` (CONVENTIONS.md), the same ID for the same key (the `chain_id` for a chain), so a re-exported chain is a duplicate in GRC, not a second finding. `record()` keeps one copy per `finding_id`, so the run list and SARIF export hold each finding once.

### 2026-12-11 — fix — SARIF chain steps carry domain and oracle (Y-10 follow-up)

- `services/red/red/report/sarif.py`: `_code_flow()` now writes `domain` and `oracle` into each threadFlow location's `state`, next to `step_index` and `verdict`. The finding contract requires both per chain step, so without them GRC's SARIF intake (PR #64) answered 422 to every chain finding sent as SARIF. Two new tests in `test_sarif.py`: every step location carries the four fields, and the steps read back from SARIF pass the contract's `chain_steps` rule.

### 2026-12-11 — contract — Valid asset example passes the BIA rules (A-07)

- `contracts/examples/valid/asset_profiles.json`: AST-LNX-APP01 `rto_minutes` 300 -> 240 and `backup_interval_minutes` 60 -> 30, so RTO + WRT <= MTD and backup <= RPO hold. Example only; schemas stay 1.0.0. Tier unchanged (2), so mocks and Blue tests keep their behaviour.
- `services/grc/tests/test_bia_validator.py`: new contract test, valid asset examples must pass both BIA rules.

### 2026-12-10 — docs — close out Y-09, Y-10, Y-11, Y-12, Y-15 as Completed

- All five are merged into main. Status in `pm/tasks/10_yassin_red.yaml` and the matching `docs/srs/SRS.md` rows (M02-01, M02-02, M02-05, M03-01, M03-02, M03-03, M03-04, M04-02, M04-03, M04-04, E01-01) moves from In Review to Completed. Yassin reviewed and accepted, as-is, the two flagged questions: Y-10's SARIF-conformance limitation (own structural checker, not the official OASIS schema) and Y-11's chain-design choice (gating on each step's verdict, not a literal token handoff between steps). No code change.

### 2026-12-10 — feature — WAF / rate-limit adaptation (stretch, Y-12)

- `net/adaptive.py`: new `AdaptiveRequester` wraps `HttpTool`; on a 403/429 it switches strategy (timing backoff -> path case variant -> percent-encoded path) and logs the switch, sticky across calls on one instance. Not yet wired into the planner or any attack engine (scope note in the evidence file). 8 new unit tests, no contract file changed.

### 2026-12-10 — feature — Multi-step attack chain: forged token -> crAPI vehicle BOLA -> admin endpoint (Y-11)

- `domains/web/vehicle_bola.py`: new crAPI vehicle-location BOLA engine (real path from `crapi-openapi.json`), same shape as Y-07's Juice Shop `bola.py`. `domains/web/chain_leaked_token_bola_admin.py`: chain orchestrator reusing Y-07's `check_weak_jwt` and `check_exposed_management_endpoint` unchanged, gated so each step only runs once the previous step's own oracle verified. Wired into the Y-09 planner's `default_actions()` (`run_leaked_token_bola_admin_chain`) and exported through the Y-10 reporter (JSON validated against the real contract schema, SARIF with a 3-step `codeFlow`). Tested running the same planner code against two different target configs with no code change. 14 new unit tests, no contract file changed.

### 2026-12-10 — feature — Red SRS gap check: XSS contexts, error-based SQLi, timing wiring, debug-endpoint search, HAR import (Y-15)

- `docs/evidence/red/2026-12-10_y15-srs-gap-check.md`: full gap table for M02-02, M02-05, M04-02. Closed: XSS attribute/inline-JS payload builders (`domains/web/xss_callback.py`), SQLi error-based form and timing-sampler wiring (`domains/web/sqli_blind.py`), a generalized debug-endpoint search over real `crapi-openapi.json` paths (`domains/web/token_checks.py`), a new HAR traffic importer (`adapters/traffic_import.py`). 39 new unit tests; the 23 pre-existing Y-06/Y-07 tests for these files still pass unchanged. Known gaps stated honestly, not guessed around: no DNS OOB listener (no DNS component in `lab/oob-listener`, new lab infrastructure); mitmproxy's native `.flow` format not read (unsafe pickle deserialization without the `mitmproxy` package); new XSS/error-based-SQLi code is unit-tested but not yet proven against a confirmed live sink/response.

### 2026-12-10 — feature — Reporter: JSON + SARIF 2.1.0, send to Blue and GRC (Y-10)

- `services/red/red/report/`: `finding_json.py` shapes a VerifiedFinding into the full finding.schema.json document (single and chain), checked against the real contract schema with jsonschema; `sarif.py` exports a SARIF 2.1.0 log with `codeFlows` for chains (own structural checker, not the official OASIS schema — no verified internet access this session to fetch/licence-check it, noted in the evidence file); `sender.py` sends one envelope (one `finding_id`) to both GRC and Blue over the scoped transport (`red.net.http`); `run_control.py` and `usage.py` cover the H-11 run-API and G-14 usage-logging steps. 28 new unit tests, no contract file changed.

### 2026-12-10 — feature — AI planner: code-built allowed list, LLM proposes next step (Y-09)

- `services/red/red/planner/`: session store (M03-01), target ordering by criticality and regulatory exposure (M02-01), context inspector (M03-02), step budget / rate limiter / payload dedup (M03-04), and the planner orchestrator. The LLM sees only a code-built action/target enum and a short session summary (OQ-02); an out-of-list choice is refused and never run. Only `cors` and `clickjacking` are wired into the default action registry today (noted scope limit). 36 new unit tests, no live LLM needed.

### 2026-12-10 — docs — Y-04, Y-05, Y-06, Y-07, Y-16 and T-02 Completed

- `pm/tasks/10_yassin_red.yaml`: six tasks In Review -> Completed after checking each acceptance criterion against its merged PR (#4, #5, #17, #16, #21) and evidence; T-02 on Yassin's confirmation that the proposal was submitted. `docs/srs/SRS.md` Tasks columns (also stale Y-02 and Y-03 entries in M01-02..M01-05) and the T-02 row in `docs/PLAN.md` updated.

### 2026-12-10 — docs — Y-08 Completed

- `pm/tasks/10_yassin_red.yaml`: Y-08 In Review -> Completed (PR #24 merged 2026-12-06; live evidence for every attack). `docs/srs/SRS.md` M02-04 Tasks column updated.

### 2026-12-10 — docs — Y-03 scope guard evidence; task Completed

- `docs/evidence/red/2026-12-10_y03-scope-blocked_EXR-20261210-CCD806.txt`: six out-of-scope requests through the Red client, all blocked and logged, none reached the network.
- `pm/tasks/10_yassin_red.yaml`: Y-03 Completed (PR #2). `docs/srs/SRS.md` M04-01 points to the evidence.

### 2026-12-10 — docs — Yassin's SRS rows brought up to date (Y-16)

- `docs/srs/SRS.md`: M02-04 now describes the built and live-verified Y-08 LLM attacks, and says insecure output is checked at the API, not in a headless browser; M01-03 lists Y-02 as Completed; DEP-01 notes the 1.0.0 freeze (D-025) and that no git tag is set.

### 2026-12-10 — decision — D-025 Approved; Y-02 Completed

- `docs/DECISIONS.md`: D-025 "Contracts v1 frozen" Approved. The Blue and GRC owners confirmed it to Yassin outside GitHub; PR #47 has no GitHub reviews.
- `pm/tasks/10_yassin_red.yaml`: Y-02 Completed with evidence (PR #47, `ee73567`).

### 2026-12-10 — contract — Contracts v1 frozen (D-025, Y-02)

- `contracts/schemas/*.schema.json` and `contracts/openapi.json`: version `0.x.0-draft` -> `1.0.0`. No field changes.
- `docs/DECISIONS.md`: D-025 "Contracts v1 frozen". `docs/integration/CONTRACTS.md` status and change log, `tests/mocks/README.md` updated to 1.0.0.
- Merged by team-lead override (Yassin, PR #47) without the Blue and GRC owner approvals a `contract-change` PR needs; their review is pending (see D-025).

### 2026-12-10 — feature — Shared console with role workspaces and append-only audit log (H-11)

- `common.audit_log` (`lab/postgres-init/03_audit_log.sh`): append-only for every role (privileges + trigger), hash-chained, `common.audit_verify()` finds edits (SRS M01-06, E04-01); new login role `console_svc`.
- `libs/triad_common/audit_log.py`: `AuditLog.record/recent/verify` for the console and the services.
- Streamlit console: synthetic user picker, each role sees only its pages; Red Operator page (lab scope, schema-checked findings, SARIF download) and Admin page (GRC assets, LLM routing, audit trail with chain check); slots for O-08 and A-10.
- Compose: console in the grc, red, blue and all profiles; `CONSOLE_PORT` is now used. Evidence: `docs/evidence/ui/2026-12-10_h11-console-audit-log_services-host.txt`.

### 2026-12-09 — feature — Reliable delivery in the Blue normalizer (H-08, part 1)

- `libs/triad_common/reliability.py`: shared `retry()` with exponential back-off and jitter; only the listed errors are retried.
- Normalizer worker: duplicates counted (in a batch and across batches); bad rows go to `blue.dead_letter` with the reason (no parser, unknown format, parser error, schema check failed); every event is checked against `normalized_event.schema.json` and gets `ingested_at`; back-off when Postgres or GRC is down.
- The Blue image now builds with `libs` and `contracts` as extra build contexts (compose only).
- Acceptance tests for duplicate, malformed, out-of-order and GRC-down cases; live run in `docs/evidence/blue/2026-12-09_h08-reliable-delivery_services-host.txt`.

### 2026-12-09 — feature — Normalizer worker and GRC asset enrichment (H-06, part 3)

- `services/blue/blue/normalize/worker.py` + compose service `blue-normalizer`: reads `blue.raw_events` after a saved cursor, normalizes, enriches, writes `blue.events` (event_id primary key, so repeated lines are stored once); one transaction per batch; unparsed rows are counted and logged.
- `enrich.py`: `asset_id` / `criticality_tier` from GRC `GET /api/v1/assets/profile` (match by host name, then destination IP, then source IP), cached until `valid_until`; GRC down or expired profiles -> `stale_context: true`.
- Live run with the GRC mock: 712 raw rows -> 359 events, 0 unparsed, 355 with an asset (`docs/evidence/blue/2026-12-09_h06-normalizer-worker_services-host.txt`).

### 2026-12-09 — feature — Normalizer parsers for firewalls, IDS, DNS and Linux (H-06, part 2)

- `services/blue/blue/normalize/network.py`: OPNsense RFC 5424 stream (filterlog allow/deny with IPs and ports, Suricata alerts with SID and signature, Unbound DNS queries) and FortiGate key=value (time from `eventtime` or date/time, `devname` as host).
- `services/blue/blue/normalize/linux.py`: auth.log (SSH failed/accepted logons, sudo commands), syslog, and auditd (rule keys from LAB_SETUP §6 -> actions and hints; SOCKADDR -> destination IP and port).
- Two extra fields the rules need, `dns_query` and `rule_name` (the schema allows extra fields; proposed for Y-02). Tests on synthetic lines in each vendor format; unknown formats return None.

### 2026-12-09 — feature — Normalizer core + Windows/Sysmon parser (H-06, part 1)

- `services/blue/blue/normalize/`: `make_event` builds `normalized_event` records (event ID = hash of source, host and raw line; UTC with Z; `labels` only for run ID and attack stage, DEP-02); `pipeline.normalize` picks the parser by source; unknown shapes return None instead of a guess.
- Windows Security (4624/4625, 4672, 4688, 4720/4722/4728/4738, 4768/4769/4771/4776) and Sysmon (1, 3, 11-14, 19-22) with action names and MITRE hints (RC4 4769 -> T1558.003, Run key -> T1547.001, WMI -> T1546.003). All 353 DC01 fixture events validate against the schema. The Fluent Bit winevtlog format is added once the DC01 agent runs (H-05).

### 2026-12-09 — feature — SOAR host adapters and expiry (H-07, part 2)

- `services/blue/blue/soar/hosts.py`: `disable_account` on DC01 over WinRM (NTLM, encrypted) and `isolate_host` on LNX-APP01 with an iptables chain over SSH (key auth, unknown host keys refused, sudo for iptables only); lab-mgmt stays reachable while a host is isolated. Fixed command templates; account names are checked by the guard and again by the adapter.
- `services/blue/blue/soar/expire.py`: rolls back actions past their `expires_at` under the same action ID (`soar-expiry`). `blue.soar_actions` gets `expires_at`; CLI `--rollback --action-id`.
- Tests with fake DC01 / Linux hosts; live check of the log and expiry SQL in `docs/evidence/blue/2026-12-09_h07-soar-log-expiry_services-host.txt`.

### 2026-12-09 — feature — SOAR containment core + firewall adapters (H-07, part 1)

- `services/blue/blue/soar/`: one action interface (execute / verify / rollback), a runner that checks a hard-coded guard first (lab target networks only, never-block IPs and accounts, GRC `protected` assets), dry-run by default, rolls back when the change cannot be verified, and logs every step to `blue.soar_actions`.
- Adapters: OPNsense (alias `TRIAD_BLOCK` / `TRIAD_ISOLATE`) and FortiGate (quarantine with 30-min expiry). CLI `python -m blue.soar` for the lab test. Tests against fake device APIs; the real block-and-rollback test runs in the lab.
- Never-block list matches SRS M07-03 (O-13): OPNsense gateways, DC01 and the ModSecurity proxy 10.10.10.20; lab-mgmt (services host, FortiGate mgmt) can never be a target.

### 2026-12-08 — feature — Log collection path: Fluent Bit -> /ingest/raw -> blue.raw_events (H-05, part 1)

- `services/blue`: first Blue code. `POST /ingest/raw` (port 8090) checks the `X-Ingest-Token` and the tag (`<source>.<host>`, source from `normalized_event.source`), rejects bad batches with 422 and stores each record unchanged in `blue.raw_events` (owned by `blue_svc`). `GET /ingest/stats` shows events per source. 20 unit tests.
- `docker-compose.yml`: `fluent-bit` aggregator (4.0.14, profile `blue`) for OPNsense/Suricata syslog on 5514 and FortiGate on 5515, bound to `PLATFORM_BIND_IP`; `blue-api` healthcheck. New `.env` setting `INGEST_TOKEN`.
- `lab/collectors/`: aggregator, DC01 (Security + Sysmon) and LNX-APP01 (auth, syslog, auditd) configs + README. `scripts/lab/send_test_events.py` sends synthetic syslog and the DC01 fixtures. Evidence: `docs/evidence/blue/2026-12-08_h05-ingest-local_services-host.txt`. Lab agents not installed yet (needs H-03).

### 2026-12-08 — infra — Blue lab topology and Ubuntu setup script (H-03)

- `docs/lab/LAB_TOPOLOGY.md`: EVE networks, nodes with vCPU/RAM/NICs/IPs, OPNsense interfaces, rules, Suricata, Unbound query logging and remote syslog, H-03 done-when checks. Kali gets a second NIC on lab-internal (10.10.20.50) so the ARP scenario works.
- `lab/linux/setup_lnx_app01.sh`: `packages` (on temporary NAT), `configure` (auditd rules from LAB_SETUP §6, UTC, time from DC01, static 10.10.20.30) and `verify` (includes the P3 no-internet check). Not run yet.

### 2026-12-09 — docs — Business Model Canvas draft (O-12)

- `docs/srs/BUSINESS_CANVAS.md`: all 8 blocks drafted. Block 6 uses only measured numbers from `docs/evidence/llm_benchmark.md`; token counts and hosted-API cost estimate still missing (Ganna). Blocks 2 and 8 marked for Ahmed to confirm. Revenue model marked as an assumption, no prices.

### 2026-12-09 — docs — Omar's SRS rows confirmed (O-13)

- `docs/srs/SRS.md`: M01-05, M06-01, M06-03, M06-04, M07-02, M07-03 and M07-04 confirmed (no *Draft*). M06-01 adds the Linux cron/sudo rule; M06-03 matches the schema (explanation checked when sent); M07-02 defines the gate (source allowlist 10.10.30.0/24 + target Tier 3/4 + confidence >= 0.80, only self-expiring `block_ip` is automatic); M07-03 names the never-block hosts; M07-04 names the Y-06 dependency.

### 2026-12-10 — chore — Local merge drivers for CHANGELOG and generated PM files

- `.gitattributes`: `CHANGELOG.md` merges with `union` (keeps both sides); `pm/PROGRESS.md`, `pm/TASKS.md`, `pm/backlog.csv`, `docs/REQUIREMENTS.md` and `pm/team/*.md` keep the current branch's version (`ours`). Run `git config merge.ours.driver true` once per clone, and `python scripts/pm/generate.py` after every merge.

### 2026-12-10 — docs — Ahmed's SRS rows confirmed (A-13)

- `docs/srs/SRS.md`: M01-01, M08-02..M08-04, M09-01, M09-03, M09-04, M10-01..M10-04, M11-01, M11-03, M12-01..M12-04 and E03-01 confirmed (no *Draft*); M01-01 names the firewalls, proxy, `owner_role` and the identity side (H-03), M08-02 adds indexing in the standards KB (G-06), M09-01 adds rationale and evidence per link, M10-04 ties residual risk to the incident's `residual_status`; OQ-04 confirmed. Shared rows M01-02, M01-04 and M09-02 stay *Draft* for Ganna.

### 2026-12-10 — feature — HorusMart asset register with schema and BIA tests (A-01)

- `data/horusmart/assets.yaml`: 8 assets tied to lab machines (shop, mobile API, chatbot, WAF proxy, DC01, LNX-APP01, OPNsense, FortiGate), each with hostname and `owner_role`. LNX-APP01 is Tier 3 (MTD 24 h). Open: `ip_or_url` of the Docker targets, VM hostnames of the firewalls, WS01.
- `services/grc/tests/test_assets_register.py`: schema, tier vs MTD, BIA rules 1 and 2, dependencies, and that contract examples use register asset_ids.

### 2026-12-10 — feature — BIA validator, resumption-site recommender and SLA audit (A-07)

- `services/grc/grc/bia/validator.py`: rule 1 RTO + WRT <= MTD and rule 2 backup interval <= RPO, reported separately; bad input rejected with a clear message (SRS M12-01).
- `services/grc/grc/bia/sites.py`: cheapest resumption site (cold, shared, warm, hot, mirrored) that meets the RTO; over-budget cases go to the CISO. Recovery times are a team assumption (SRS M12-02).
- `services/grc/grc/bia/sla_audit.py` + `data/horusmart/slas/`: flags vague SLA terms and missing restore times; compares Blue `mttr_sec` with the SLA (SRS M12-02).
- `pyproject.toml`: `services/grc` added to the pytest import path.

### 2026-12-09 — docs — SRS assembly started (O-11)

- `docs/srs/SRS.md`: status "in review"; review status table (removed before the Gate 1 PDF); data-flow diagram from `contracts/openapi.json` (`docs/srs/dataflow.dot`, `dataflow.svg`); assumption A-05 (lab network, bridge still open); Gate 1 risk: contracts not frozen (Y-02); Y-08 status refreshed.

### 2026-12-07 — docs — Hamza's SRS rows confirmed (H-12)

- `docs/srs/SRS.md`: M01-06, M05-01..M05-04, M07-01 and E04-01 confirmed (no *Draft*); M05-01 names the syslog ports and the FortiGate KVM build, M05-04 the `labels` rule (DEP-02), M07-01 maps Block IP / Isolate Host / Disable User to drivers; OQ-03 confirmed. E08-01 stays *Draft* (shared with Ganna and Yassin).
- `docs/lab/LAB_SETUP.md` section 6: auditd rules for systemd unit changes and outbound IPv4/IPv6 `connect` calls (SRS M05-03).

### 2026-12-07 — infra — DC01 verified, Windows event fixtures, clean baseline (H-03, Windows part by Omar)

- DC01 scripts 02, 03, 04 run; `06_verify.ps1` 4 × PASS (TicketEncryptionType 0x12). Evidence: `docs/evidence/lab/H-03/2026-12-07_dc01-scripts_omar-laptop.md` + screenshot.
- `tests/fixtures/windows/`: 335 Security + 18 Sysmon events from DC01 (`07_export_events.ps1 -Label h03-verify`) for parsers (H-06) and the dataset (G-03). No NTLM 4625/4776 sample yet.
- `02_dc_populate.ps1`: a rejected password no longer leaves a broken account that a re-run skips. README: traps for this, DC01-only client actions, and copying exports out of DC01 via `qemu-nbd`.

### 2026-12-06 — infra — Windows AD kit + EVE-NG host and DC01 progress (H-03, Windows part by Omar)

- `lab/windows/`: seven PowerShell scripts + README that build `horusmart.lab` (DC01, optional WS01). Script 01 tested on EVE; 02–07 not run yet.
- EVE-NG CE 6.2.0-4 running on Omar's laptop; Windows Server 2022 image in EVE; DC01 promoted. Steps and problems in `docs/evidence/infra/2026-12-06_h03-eve-dc01_omar-laptop.md`.

### 2026-12-06 — decision — Team decisions on the open SRS points (D-024) and draft SRS rows

- Dr. Hataba will not give more information, so the team decided the four open points and recorded the reasons in `docs/PLAN.md` section 10.5: Gate 1 pack (SRS, Canvas, frozen contracts) ready by Sun 13 Dec, then Gate 2 = end W3, Gate 3 = end W4, Gate 4 = W5; keep OpenAPI 3.1; all five ISRM methods (two in full, three lighter); one shared team SRS with a section per course.
- `docs/srs/SRS.md`: every feature row (M01-M12, E01-E08) now has a *Draft* design written from our tasks and contracts; Gate 1 target, OpenAPI 3.1 reason (DEP-01) and the format line added.
- New review tasks (1 h each, due Sat 12 Dec): Y-16, O-13, H-12, G-15, A-13 — each owner checks, corrects and owns their SRS rows. O-11 now depends on them and drops from 6 h to 5 h. Y-01 no longer waits for instructor answers. Planned hours 393 h -> 397 h.
- `AI_CONTEXT.md`: task ID ranges, blockers, timeline and next steps updated.

### 2026-12-06 â€” plan â€” Plan aligned with the instructor's Enterprise SRS v2.0 (D-023, proposed)

- The instructor sent `CNC_418_411_419_Enterprise_SRS.docx` (feature IDs M01â€“M12, E01â€“E08, Gates 0â€“4). Same scope as the handout, plus Gate 1 paperwork, exact field names and a few named features.
- `docs/requirements.yaml`: 73 SRS IDs added (course "SRS"); 163 requirement IDs, 0 uncovered (3 stretch-only). `scripts/pm/generate.py`: "SRS" group in REQUIREMENTS.md; milestones M2â€“M5 now name Gates 1â€“4.
- New tasks: O-11 team SRS (Gate 1), O-12 Business Model Canvas, H-11 shared console (role workspaces, audit log, Red Operator and Admin pages), G-13 Gate 2 smoke test, G-14 LLM metering / token budgets / fallback (FinOps), Y-15 Red check against SRS M02â€“M04.
- Changed tasks: Y-01, Y-02, Y-09, Y-10, Y-13, O-03, O-04, O-05 (tiered autonomy by asset tier), O-08, O-10, H-03, H-05, H-06, H-07, G-03, G-04, G-06, A-01, A-02, A-03, A-04, A-05 (five ISRM methods; reverses the "two plug-ins" part of D-022), A-07, A-08, A-09, A-10, A-11; SRS IDs linked to all tasks. No status changed.
- Planned P0+P1 hours: 358 h â†’ 393 h (Yassin 94, Ahmed 77, Hamza 75, Ganna 74, Omar 73).
- New: `docs/srs/SRS.md` (team SRS skeleton, proposed answers to DEP-01/02 and OQ-01..04 for owners to confirm), `docs/srs/BUSINESS_CANVAS.md` (empty Canvas). `docs/PLAN.md` section 10 (SRS alignment, gate mapping, questions for Dr. Hataba, D-023). `AI_CONTEXT.md` updated.
- Contracts draft v0.2 (hostname, chain_steps, normalized_event, OpenAPI) are in the separate `contract-change` PR #18 (Y-02).
- Defaults taken (team can still object in review): all five ISRM methods; `hostname` required now; Omar leads the SRS and Canvas; gates mapped to W2 / end W3 / end W4 / W5 until Dr. Hataba confirms the dates.

### 2026-12-06 — feature — GRC knowledge base: ISO, PCI and Egypt PDPL clause files (D-015)

- `data/standards/iso27001.yaml`: 20 Annex A IDs and titles verified against ISO/IEC 27001:2022 (A.5.34 title corrected). Team summaries only.
- `data/standards/iso42001.yaml`: 6 main clauses (titles verified from the official preview's contents page) and 3 Annex A controls (unverified). Team summaries only.
- `data/standards/pci_dss.yaml`: standard renamed to `PCI_DSS_4_0_1`; 12 requirement titles verified against PCI DSS v4.0.1. Team summaries only.
- `data/standards/eg_pdpl.yaml`: Law 151/2020, all 7 issuing-law and 49 law articles (116 paragraph-level records). Arabic text (`text_ar`) is the source; English is our own unofficial translation.

### 2026-12-06 — feature — Red session hijacking check, verified live (Y-06)

- `red/verify/oracles/session_hijack.py` (`SessionHijackOracle`) + `session.run_hijack()`: closes the session-hijacking gap carried forward from the 2026-12-04 Y-06 PR2 evidence. The victim logs in for real and the live token their own login issues is captured, then replayed from a second, independent client that never logs in. Verified only when that second client does not already see the victim's data with no token (baseline) but does the moment it replays the captured token — reuses `session_fixation.has_access` rather than duplicating it.
- `test_web_lab.py`: `test_header_and_session_checks_on_the_lab` now also asserts `run_hijack()` verifies on Juice Shop. Confirmed live: a captured login JWT is fully reusable from a second client, with no client binding on the server side.
- Evidence: `docs/evidence/red/2026-12-06_y06-session-hijack-live_EXR-20261205-6CF9C1.txt`.

### 2026-12-05 — feature — Red business-logic & API attack engines (Y-07)

- `red/domains/web/{bola,param_tampering,workflow_bypass}.py` + matching `red/verify/oracles/`: BOLA on Juice Shop's basket endpoint (cross-account read, owner-marker oracle), unvalidated negative basket quantity (subtotal-mismatch oracle), checkout that completes with the address/payment step skipped (before/after basket-state oracle).
- `red/domains/web/token_checks.py` + `red/verify/oracles/token_checks.py`: three checks against crAPI — `alg: none` JWT forgery, token accepted from a URL query string, and an ordinary (non-admin) account reading the workshop management endpoint (BFLA). `run()` returns whichever the oracles verify.
- All four verified live against the running lab (`services/red/tests/test_y07_lab.py`, `TRIAD_LAB=1`): BOLA, parameter tampering and workflow bypass on Juice Shop; weak JWT and the exposed management endpoint on crAPI. Token-in-URL correctly does not verify there (crAPI never falls back to a query-string token) — reported as a negative control, not a gap.
- Unit tests only used mocked transports; the live run caught two real gaps the mocks could not: crAPI requires a unique phone number per signup, and its dashboard endpoint refuses an unauthenticated request with 404, not 401/403 (the two token-check oracles now judge the baseline by whether its body leaked the real claim, not by status code).
- Evidence: `docs/evidence/red/2026-12-05_y07-bola_unit.txt`, `docs/evidence/red/2026-12-05_y07-live-lab_EXR-20261205.txt`.

### 2026-12-05 — infra — EVE-NG image folders and upload steps (H-03, in progress)

- `docs/lab/EVE_IMAGES.md`: EVE folder and disk names for OPNsense, Ubuntu, Kali, Windows Server and FortiGate (KVM build), upload from Omar's laptop, install-from-ISO and `qemu-img commit` steps.
- `lab/eve/add_images.sh`: run on EVE as root; creates the empty install disks and runs `fixpermissions`.

### 2026-12-05 — contract — Incident schema 0.2.0-draft from the Blue review (O-01, input to Y-02)

- `incident.schema.json`: non-empty explanation arrays, UTC `Z` timestamps, approval needs approver + time, optional `approval.decision_id`, `gate`, `related_technique_ids`, and the `false_positive` status. All additions are optional (D-010).
- Five new invalid examples; review notes and open questions in `docs/integration/reviews/O-01_blue_review.md`.

### 2026-12-05 — feature — Mock peer services for standalone team runs (G-02)

- `tests/mocks/mock_grc.py`: FastAPI mock of the GRC API. Serves the example asset profile; validates findings and incidents against `contracts/schemas` (envelope or bare payload), answers 202 accepted / 202 duplicate / 422 rejected, keeps a dead-letter list and logs every decision.
- `tests/mocks/mock_red.py`, `mock_blue.py` (shared `emitter.py`): CLIs with `--scenario normal|duplicate|malformed|late` (+ `chain` for Red); the exit code says if the receiver answered as the contract says.
- `docker-compose.yml`: `mock-grc` (profile `mocks`) builds from `tests/mocks` with `contracts/` as an extra context; port binds to `PLATFORM_BIND_IP`.
- Open question: the `late` scenario (event_time 15 min old, must be accepted) is not defined in the contracts yet (Y-02).

### 2026-12-04 — infra — Services host base stack and preflight isolation check (H-02)

- `docker-compose.yml`: new `base` profile (Postgres 16 + pgvector alone); Redis removed (D-022); platform ports bind to `PLATFORM_BIND_IP` (127.0.0.1 by default, lab-mgmt 10.10.99.10 for integrated runs).
- `lab/postgres-init/02_roles.sh`: login roles `red_svc`, `blue_svc`, `grc_svc`, each limited to its own schema plus `common` (D-004). New `.env` settings: `*_DB_PASSWORD`, `*_DATABASE_URL`, `PLATFORM_BIND_IP`, `PREFLIGHT_BLOCKED_HOSTS`; `REDIS_URL` removed.
- `scripts/preflight.py` (`make preflight`): PASS/FAIL/SKIP checks for internal networks, container egress, port bindings, SOAR hosts in lab ranges, `.env` not tracked, DB roles and pgvector; `--exercise` proves the host is offline. Unit tests in `tests/infra/`.
- `.gitattributes`: `.sh`, `.sql` and `.conf` keep LF so container scripts work after a Windows checkout.
- Evidence from the services host: `docs/evidence/infra/2026-12-04_h02-hardware_hamza-laptop.txt` and `docs/evidence/infra/2026-12-04_h02-preflight_services-host.txt` (10 passed, 0 failed).

### 2026-12-04 — infra — GitHub setup: CI active, labels, milestones, board (H-01)

- CI workflows moved to `.github/workflows/`; `ci.yml` runs on every PR. The gitleaks job now has `pull-requests: read` (it failed with 403 without it). `pm-generate.yml` is manual only because `main` will be protected.
- 22 labels from `scripts/github/labels.json`; milestones M0–M5 with end-of-week due dates from `docs/PLAN.md`.
- Board "TRIAD" (https://github.com/users/33hamza33/projects/1): Status Backlog/Ready/In Progress/In Review/Blocked/Done; fields Priority, Week, Course, Effort (h).
- Still open: branch protection on `main` (needs the repo owner).

### 2026-12-04 — feature — Red CORS, clickjacking and session-fixation checks, PR2 (Y-06)

- New oracles: `CorsOracle` (verified only if our origin is reflected AND `Allow-Credentials: true` — a bare `*` is not enough), `FramingOracle` (CSP `frame-ancestors` overrides `X-Frame-Options` when present; `Content-Security-Policy-Report-Only` never protects), `SessionFixationOracle` (proof is access: the pre-login cookie value must gain access at login, not just stay unchanged).
- `red/domains/web/{cors,clickjacking,session}.py`: thin engines over those oracles, targeting Juice Shop by default. `session.run()` takes a session factory so the victim and each replay attempt use separate cookie jars.
- Decision (option A): Juice Shop is kept as the live negative control for all three — none of them should verify there, and the tests prove that. crAPI's front page (no `X-Frame-Options`, no CSP) is the live positive for clickjacking; CORS and session fixation have no live positive target in the current lab, so their positive path is unit-tested only.
- Gap carried forward: this covers session **fixation** only, not session **hijacking** (reusing another user's live token) — Y-06 stays `In Progress`.
- Tests: `test_cors.py`, `test_clickjacking.py`, `test_session.py` (unit, mock servers); extended `test_web_lab.py` with a live case against Juice Shop + crAPI. Full suite: 171 unit tests pass, lint clean, live lab run confirms the expected verdicts (evidence: `docs/evidence/red/2026-12-04_y06-pr2-attacks_EXR-20261204-EF324F.txt`).

### 2026-12-04 — feature — Red web attacks with verifiers, PR1 (Y-06)

- `red/verify/`: oracle core (`Candidate`, `Proof`, `Verdict`, `Oracle`) and an export gate that keeps a finding only on a `VERIFIED` verdict — a fabricated or LLM-claimed finding never exports.
- Oracles: OOB callback (shared by SSRF and XSS), boolean-difference and timing (SQLi).
- `red/domains/web/`: blind SQLi on login (boolean primary, timing only corroborates), SSRF via profile-image URL (OOB), reflected XSS in search (OOB, proven by execution). `juice_auth.py` registers + logs in a throwaway lab account so the SSRF engine can set the authenticated profile image. `lab.py`: `OOB_LISTENER_INTERNAL` for target-reachable callbacks.
- `adapters/browser.py`: `BrowserTool.visit(..., wait_ms=)` keeps the page open after the document settles, so a single-page app can render injected content before we leave (the reflected-XSS payload needs this).
- Tests: unit oracles + the acceptance test (a fake finding is rejected); live lab test confirms SQLi, SSRF and reflected XSS all verify on Juice Shop. PR2 will add CORS, clickjacking and session checks.

### 2026-12-04 — feature — Red lab targets (Y-04)

- `docker-compose.yml`: Juice Shop, crAPI, vulnerable chatbot with its own Ollama, OOB listener and a ModSecurity proxy, all with fixed IPs on the internal 172.30.0.0/24 network; ports on 127.0.0.1 only.
- `scripts/lab/targets.py` (`up | down | reset | status | pull-model`). Usage and IP table: `docs/lab/LAB_SETUP.md` section 4.1.

### 2026-12-04 — feature — Red scope guard (Y-03)

- Hard-coded target allowlist with scoped httpx transports and a scoped Playwright browser; every request carries `X-Exercise-Run-ID`.
- Browser limits: WebSockets are blocked; redirects of sub-requests and of non-GET 307/308 navigations are not followed.

### 2026-12-04 — plan — Final 5-week plan loaded (D-022)

- Replaced the 8-week / 77-task registry with the final plan: 58 tasks + 5 team-wide items (T-01..T-05), 5 weeks (W1 = 6–12 Dec 2026), milestones M0..M5. Planned P0+P1 hours: Yassin 86, Ahmed 72, Hamza 68, Ganna 68, Omar 64.
- Strict roles: Yassin Red; Omar and Hamza Blue; Ganna AI/ML, Data & QA + GRC support; Ahmed GRC.
- Simplified design (no Redis/outbox, two risk plug-ins, no trace ledger) and a fixed hardware plan with no hardware upgrades.
- New: `docs/PLAN.md` (roles, timeline, hardware, installs, D-022 and the old→new task ID map). Rewritten: ROADMAP, FIRST_WEEK, LEADER_PLAN, PROGRESS (manual part), member files, README, AI_CONTEXT, RISKS, LAB_SETUP. `scripts/pm/generate.py`: milestones M0..M5.
- Not yet updated (still describe the old plan; `docs/PLAN.md` wins where they differ): `docs/ARCHITECTURE.md`, `docs/TESTING.md`, `docs/DECISIONS.md` (D-020, D-021), `docs/ANALYSIS.md`, `docs/DEFENSE_QA.md`, service READMEs, `docker-compose.yml` (still has Redis), `scripts/github/setup_milestones.sh` comment, issue template examples.
- Generated files (TASKS, PROGRESS tables, member task lists, REQUIREMENTS matrix, backlog.csv) are placeholders until `python scripts/pm/generate.py` is run (or the PM generate workflow after the workflows are moved to `.github/workflows/`).
- **PR #1 (G-01, LLM benchmark):** keep Ganna's code (`libs/triad_common/llm.py`, `tests/llm_bench/*`, `docs/evidence/llm_benchmark.md`). For conflicts in generated files, take main's side and re-run the generator. G-01's task entry already has `pr: "#1"`.

### 2026-12-04 — feature — Shared LLM client and model benchmark (AI-01, D-005, D-006)

- Added `libs/triad_common/llm.py`: one OpenAI-compatible client (Ollama default) with timeout, retries, JSON-schema validation, a `max_tokens` loop guard and the D-005 provider rule.
- Added `tests/llm_bench/` (synthetic Red/Blue/GRC/embedding sets + `bench.py`); results and D-006 recommendation in `docs/evidence/llm_benchmark.md`.

### 2026-11-29 — decision — Project name fixed as TRIAD (D-001 approved)

- Renamed every reference from the working name to TRIAD: docs, repo name, `libs/triad_common`, `X-TRIAD-Key` header, contract `$id` URLs, Compose project name.

### 2026-11-29 — plan — Initial project management package (v1.0-draft)

- Added requirements analysis and proposal critique (`docs/ANALYSIS.md`).
- Proposed architecture and 21 decisions (`docs/ARCHITECTURE.md`, `docs/DECISIONS.md`) — pending kick-off approval (D-001 since approved).
- Added 77 tasks with owners, steps and acceptance criteria (`pm/tasks/*.yaml`) and generated `pm/TASKS.md`, `pm/PROGRESS.md`, member files and `pm/backlog.csv`.
- Added requirements traceability matrix (`docs/requirements.yaml` → `docs/REQUIREMENTS.md`).
- Added draft shared contracts v0.1.0 (`contracts/schemas/`) with valid/invalid examples and a validator.
- Added GitHub setup: CI workflow, PR/issue templates, CODEOWNERS (placeholders), labels, milestones and issue-creation script.
- Changes vs. proposal: EVE-NG and Wazuh optional (D-003, D-007); Fortinet/Cisco raised from optional (D-008); Evidence Court as a module (D-012); own planner and RAG instead of LangGraph/LlamaIndex (D-011, D-013); Streamlit instead of Next.js (D-014); licence-safe standards (D-015); virtual-patch validation added (BLU-09); instrumented proxy so Blue sees Red's web attacks (INF-09); workload re-balanced.

## Template

```markdown

### YYYY-MM-DD — <type> — <short title>
- What changed and why (task IDs, decision IDs, PR links).
```
