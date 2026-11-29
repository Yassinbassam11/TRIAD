# LEADER_PLAN.md — Team Leader Management Plan (Yassin)

> Your job is to keep five people building **one** platform that passes **three** rubrics plus the bonus. You have ~23 h of management in the plan (≈ 3 h/week). Protect your Red work by keeping management routine and short.

## 1. Before development starts (this week)

- [ ] Read `docs/ANALYSIS.md`, `docs/ARCHITECTURE.md`, `docs/DECISIONS.md`, `pm/ROADMAP.md`.
- [ ] Decide which decisions you are willing to change at the kick-off (mark them for discussion).
- [ ] Share the package 24 h before the kick-off with one instruction: "Read your file in `pm/team/` and the architecture."
- [ ] Prepare the kick-off agenda (PM-01) and the instructor email (PM-02).
- [ ] Confirm Phase 0 submission (PM-00) and store the evidence.
- [ ] Ask each member for weekly hours available and exam dates (to plan around them).

## 2. Assigning and communicating tasks

- Assign from the member files — they already contain owner, steps, acceptance criteria and learning links.
- When assigning, say three things: **what "done" looks like** (acceptance criteria), **who waits for it** (the "Teammates waiting for my work" section), and **when** (week).
- Use the GitHub issue as the single conversation place for a task. WhatsApp for quick pings only — copy decisions into the issue.
- Never give a task without an acceptance criterion. If one is missing, add it to the YAML first.

**Message template:**

> Hi <name>, your next task is **<ID — title>** (issue #<n>). Done = <acceptance criteria>. <Person> is waiting for it for <their task>. Target: end of <week>. Start with step 1 in your file. Tell me by <day> if anything blocks you.

## 3. Managing the GitHub repository

- Branch protection on `main`; no direct pushes, including yours.
- You chair every `contract-change` PR.
- Review at least two PRs per week outside Red (keeps you aware of the whole system for the defense).
- Tag a release at each milestone (`m1-foundations`, `m2-skeleton`, …).
- Keep the board columns honest: anything in "In Progress" for more than a week without a commit gets asked about.

## 4. Monitoring progress

1. Monday: open the board and `pm/PROGRESS.md`. For each task that moved, update its YAML status/evidence and run `python scripts/pm/generate.py`.
2. Read the "⚠️ Tasks that other members are waiting for" table first — that is the critical path.
3. Update the manual parts of PROGRESS.md: last updated, phase, achievements, blockers, next actions.
4. Compare with the roadmap week grid. If a workstream is more than one week late, act (section 9).

**Progress method:** only Completed tasks with evidence count. Never estimate percentages by feel.

## 5. Productive meetings

| Meeting | When | Length | Agenda |
|---|---|---|---|
| Weekly sync | Wednesday | 45 min | 5 min per member (done / next / blockers) → 10 min decisions → 5 min action items |
| Integration check | Friday | 20 min (or async) | Does `main` pass the skeleton/e2e test? Who broke what? |
| Teach-back | End W4, W7 | 90 min | Each member presents 15 min; others ask questions |
| Rehearsal | W7, W8 | 2 h | Full timed demos + surprise inject |

Rules: start on time, rotating note-taker, decisions and action items written in `MEETINGS.md` before the meeting ends, technical deep-dives moved to a separate call with only the people involved.

## 6. Reviewing and approving deliverables

A task is **Completed** only when:

1. The PR is merged and CI is green.
2. Every acceptance criterion is checked by someone other than the author (reviewer or you).
3. Evidence is recorded in the YAML (`evidence:` — PR link, test output, screenshot path).

For reports and videos: use the deliverables checklists in `docs/REQUIREMENTS.md` §3. A non-owner reviews each report (Ahmed → 418, Yassin → 411, Omar → 419).

## 7. Managing dependencies

- The generator lists blockers automatically. Look at it every Monday.
- If someone waits for a dependency: first ask whether a **mock** or **fixture** can unblock them (contracts make this possible). Ganna owns mocks.
- Freeze interfaces early, change them rarely, and only through `contract-change` PRs.

## 8. Resolving blockers

| Blocker type | First action | If not solved in 48 h |
|---|---|---|
| Technical (bug, tool won't work) | Pair the owner with the supporter listed on the task for 1 hour | Simplify scope or use the documented fallback; record a decision |
| Waiting on another member | Ask for a partial delivery or a mock | Re-order work so both can continue; raise in sync |
| Hardware/licence | Use the fallback in DECISIONS (D-003, D-005, D-008) | Ask the instructor |
| Unclear requirement | Check `docs/REQUIREMENTS.md`; ask the team | Ask the instructor (contract §5) |

## 9. Handling missed tasks (team contract §6–§7)

1. **First miss / unexcused absence:** verbal reminder; record in `MEETINGS.md` warning log; agree a new date.
2. **Second in the same phase:** formal written warning; reassign or add work; record.
3. **Third or major quality failure:** team meeting + written improvement plan; instructor informed if unresolved.
4. **Continued:** formal report to the instructor with evidence (commits, board, minutes).

- Genuine emergencies communicated promptly are **not** penalized (contract §8).
- If a teammate finishes someone else's task, record it and the compensation (coffee / breakfast / 500 EGP) in the compensation log.
- Be consistent: apply the same steps to everyone, including yourself.

## 10. Keeping the workload balanced

- `pm/PROGRESS.md` shows planned and completed hours per member.
- At W2, W4, W6 (PM-04): compare with merged PRs per author. If someone is > 20% above or below the average, move a task (prefer moving tasks with few dependencies, e.g., evaluation scripts, console pages, report sections).
- Watch for "silent overload": a member who keeps saying "almost done". Ask to see the branch.

## 11. Maintaining documentation

| File | Update when | Who |
|---|---|---|
| `pm/tasks/*.yaml` → generated files | Any status/owner change | Owner (status), leader (Completed) |
| `pm/PROGRESS.md` (manual parts) | Weekly | Leader |
| `pm/MEETINGS.md` | Every meeting | Note-taker |
| `pm/RISKS.md` | Weekly | Leader |
| `docs/DECISIONS.md` | Any significant decision | Decision owner |
| `CHANGELOG.md` | Milestones, contract versions, big changes | PR author |
| `AI_CONTEXT.md` "Current state" | Weekly | Leader |

## 12. Keeping components compatible

- Contracts in CI (`scripts/validate_contracts.py`); producers validate before sending.
- Walking skeleton test stays green; the Purple runner replaces it in W5–W6.
- Friday integration check: run the e2e test on `main`; whoever broke it fixes it first thing Monday.
- One `.env.example`, one `docker-compose.yml` — no private forks of infrastructure.

## 13. Making sure the rubrics are satisfied

- Every task links to requirement IDs. `docs/REQUIREMENTS.md` shows coverage automatically — check "Not covered" is zero.
- At M3 and M5, walk through each rubric dimension with its owner and ask: "What will we show the grader for this line?"
- Keep the confusion matrix, flagged conflict, BIA table, chain SARIF and allowlist demo as **named evidence files** early — they are the most-graded artifacts.

## 14. Preparing for the final demonstration and oral defense

- W4 teach-back: everyone explains their module.
- W6: freeze features (only fixes after M4).
- W7: rehearsal 1 + mock defense with rotated questioners; record times.
- W8: rehearsal 2 with a surprise inject chosen by a non-owner; final mock defense 2 days before; backup recordings ready.
- Every member must be able to explain: contracts, one full trace, allowlist, policy gate, risk update rules, one ML/LLM limitation.

## 15. Weekly management routine (≈ 3 h/week)

| Day | Time | Do |
|---|---|---|
| Monday | 45 min | Board review → update YAML statuses → `python scripts/pm/generate.py` → read critical-path table → update PROGRESS.md manual parts → message anyone blocked |
| Wednesday | 45 min | Weekly sync; write decisions/actions in MEETINGS.md |
| Thursday | 30 min | Review 2 PRs outside Red; check risks; update RISKS.md |
| Friday | 20 min | Integration check on `main`; update AI_CONTEXT.md "Current state"; commit PM updates |
| Milestone weeks | +1 h | Milestone review, workload audit (PM-04), tag release, CHANGELOG entry |
