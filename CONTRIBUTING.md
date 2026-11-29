# CONTRIBUTING.md — How We Work

Short version: **one task → one branch → one PR → reviewed by someone from another subsystem → CI green → merge → update the task YAML.**

```mermaid
flowchart LR
  A["Pick task in<br/>pm/team/&lt;Name&gt;.md"] --> B["Issue → In Progress<br/>YAML status: In Progress"]
  B --> C["Branch<br/>feature/&lt;area&gt;-&lt;topic&gt;"]
  C --> D["Commits<br/>(Conventional)"]
  D --> E["Pull request<br/>+ template + evidence"]
  E --> F{"CI green?<br/>lint · contracts · pm-check · secrets · tests"}
  F -- no --> D
  F -- yes --> G{"Review by member<br/>of another subsystem"}
  G -- changes --> D
  G -- approved --> H["Merge to main"]
  H --> I["YAML: Completed + evidence<br/>python scripts/pm/generate.py"]
  I --> J["Leader verifies<br/>in Monday review"]
```

## 1. Before you start a task

1. Open your file `pm/team/<Name>.md` and read the task card (objective, steps, acceptance criteria).
2. Check "What I am waiting for". If a dependency is not ready, ask for a mock (Ganna) or tell the leader.
3. Move the GitHub issue to **In Progress** and set the YAML status to `In Progress`.

## 2. Branches

`feature/<area>-<topic>` · `fix/<topic>` · `docs/<topic>` · `chore/<topic>`
Areas: `418`, `411`, `419`, `int`, `infra`, `ui`, `pm`. Example: `feature/411-asa-parser`.

## 3. Commits — Conventional Commits

```
<type>(<scope>): <summary in present tense>

feat(red): verify blind SQLi with repeated timing tests
fix(blue): handle ASA messages without destination port
test(grc): add BIA RPO violation case
docs(int): explain pending_correlation state
chore(ci): cache pip downloads
```

Types: `feat`, `fix`, `test`, `docs`, `refactor`, `chore`, `perf`. Scopes: `red`, `blue`, `grc`, `int`, `ui`, `infra`, `pm`, `contracts`.

## 4. Pull requests

- Title: `<TASK-ID>: <summary>`. Body: fill the template; include `Closes #<issue>`.
- Keep PRs small (aim for < 400 changed lines).
- Required: CI green + **1 approval from a member who works on a different subsystem**. CODEOWNERS adds the owner.
- `contract-change` PRs: approvals from the Red, Blue and GRC owners.
- Do not merge your own PR without approval. Do not push to `main`.

## 5. Definition of Done

- [ ] All acceptance criteria in the task card are met.
- [ ] Tests exist (including at least one failure case) and pass.
- [ ] Contracts still validate; payloads you produce validate.
- [ ] Docs/README updated where behaviour or setup changed.
- [ ] Evidence recorded in the task YAML; `python scripts/pm/generate.py` run.
- [ ] You can explain every line, including AI-assisted code.

## 6. Code standards

- Python 3.11+; type hints on public functions; `ruff check .` clean.
- One responsibility per module; no hard-coded secrets, IPs or paths outside config/`.env` — **except the Red allowlist, which must be hard-coded**.
- Validate all external input with Pydantic models from `triad_common`.
- LLM calls only through the shared client (`triad_common.llm`) with a JSON schema.
- Log decisions with reasons (planner choices, gate decisions, risk changes) — they are defense evidence.
- Tests: `tests/` for integration; `services/<x>/tests/` for unit tests. Use pytest markers (`unit`, `contract`, `integration`, `lab`, `e2e`, `eval`).

## 7. Security and data rules

- Secrets only in `.env`. If you leak one: rotate it immediately and tell the leader.
- Synthetic data only. No real personal data anywhere; nothing sensitive to hosted LLMs.
- No copyrighted standard text (ISO, PCI) in the repo (D-015).
- Lab addresses only in Red targets and SOAR configs. Run `make preflight` before lab work.

## 8. AI assistance

Allowed and encouraged — with responsibility. Review, test and understand everything an assistant writes. Note AI help in the PR template. Use `AI_CONTEXT.md` to brief the assistant.

## 9. Communication

- WhatsApp: quick pings. GitHub issues: task discussion and decisions. Meetings: Teams/Discord.
- Reply within a reasonable time; raise blockers early (contract §4, §6).
- Decisions are final only when written in `pm/MEETINGS.md` or `docs/DECISIONS.md`.
