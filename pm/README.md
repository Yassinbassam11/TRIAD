# pm/ — Project Management System

| File | Purpose | Edited by |
|---|---|---|
| `tasks/*.yaml` | **Source data** for every task (owner, status, steps, acceptance, evidence) | Owners (status), leader (Completed) |
| `TASKS.md` | Master task registry (generated) | Generator |
| `PROGRESS.md` | Leader's dashboard (manual top + generated stats) | Leader + generator |
| `team/<Name>.md` | Each member's personal file (manual top + generated tasks) | Member/leader + generator |
| `backlog.csv` | GitHub-ready backlog (generated) | Generator |
| `ROADMAP.md` | 5-week timeline, milestones, what to drop if short | Leader |
| `RISKS.md` | Risk register | Leader |
| `MEETINGS.md` | Minutes, decisions, action items, contract warning log | Note-taker |
| `LEADER_PLAN.md` | Leader's management guide and weekly routine | Leader |
| `FIRST_WEEK.md` | Week-1 action plan | Leader |
| `github_users.yaml` | Member → GitHub username (for issue assignment) | Hamza |

## Update workflow (2 minutes)

```bash
# 1. edit the task: status, issue, pr, evidence, or tick steps with "[x] "
nano pm/tasks/10_yassin_red.yaml
# 2. regenerate everything
python scripts/pm/generate.py
# 3. commit both the YAML and the generated files
git add pm docs/REQUIREMENTS.md && git commit -m "chore(pm): Y-03 in review"
```

The generator refuses: unknown owners/statuses, missing fields, broken dependencies, dependency cycles, and **Completed tasks without evidence**.

## Status example

```yaml
- id: Y-03
  status: Completed
  issue: "14"
  pr: "#31"
  evidence: "PR #31 merged; tests/red/test_scope.py 9/9 pass; docs/evidence/red/allowlist_block.png"
  steps:
    - "[x] Write the allowlist as a constant ..."
```

## Adding a task

Copy an existing task block, give it a new unique ID in the right file, fill **every** field (the generator lists missing ones), link requirement IDs from `docs/requirements.yaml`, then regenerate. Create the GitHub issue with `python scripts/pm/create_github_issues.py --only NEW-ID`.
