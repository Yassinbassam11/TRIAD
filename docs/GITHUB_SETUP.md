# GITHUB_SETUP.md — Step-by-Step Repository Setup

> Owner: Hamza (INF-01, INF-02) with Yassin. Time: about 2 hours. Do this **after** the kick-off approves the structure.

## 0. Prerequisites (each member)

1. GitHub account with 2-factor authentication enabled (Settings → Password and authentication).
2. Git installed. Set identity once:
   ```bash
   git config --global user.name "Your Name"
   git config --global user.email "you@example.com"
   ```
3. GitHub CLI installed (https://cli.github.com/) and logged in: `gh auth login`.
4. Python 3.11+ with `pip install pyyaml jsonschema referencing ruff pytest pre-commit`.
5. Send your GitHub username to Hamza; it goes into `pm/github_users.yaml`.

## 1. Repository

The repository already exists: **https://github.com/Yassinbassam11/TRIAD** (private, owner Yassin). The planning package was uploaded on 2026-11-29.

Each member clones it:

```bash
git clone https://github.com/Yassinbassam11/TRIAD.git triad
cd triad
```

Add members: GitHub → Settings → Collaborators → add the four other usernames with **Write** access.

### One-time step: activate the two GitHub Actions workflows (Yassin, 2 minutes)

The upload tool could not write into `.github/workflows/` (GitHub requires an extra "workflow" permission for that folder). The two workflow files are therefore stored in `setup/workflows/`. Move them once:

- **On GitHub (no tools needed):** open `setup/workflows/ci.yml` → pencil icon (Edit) → in the file-name box change the path to `.github/workflows/ci.yml` → Commit. Repeat for `setup/workflows/pm-generate.yml` → `.github/workflows/pm-generate.yml`.
- **Or locally:** `git mv setup/workflows/*.yml .github/workflows/ && git commit -m "ci: activate workflows" && git push`.

Then open the **Actions** tab → "PM generate" → **Run workflow**. It runs `scripts/pm/generate.py` and commits the generated content into `pm/TASKS.md`, `pm/PROGRESS.md`, `pm/team/*.md`, `pm/backlog.csv` and `docs/REQUIREMENTS.md`. Until then those files show only their manual parts (the task tables are still readable in `pm/tasks/*.yaml`).

After that, `pm-generate.yml` runs automatically on every push to `main` that changes task data and commits only when something changed. You can also run the generator locally. If you enable branch protection, allow GitHub Actions to push or change this workflow to open a PR instead.

## 2. Labels and milestones

```bash
bash scripts/github/setup_labels.sh        # creates labels from scripts/github/labels.json
bash scripts/github/setup_milestones.sh    # creates M1..M6
```

Label groups:

| Group | Labels |
|---|---|
| Course/module | `course:418-red`, `course:411-blue`, `course:419-grc`, `module:infra`, `module:integration`, `module:ai-ml`, `module:qa`, `module:ui`, `module:docs`, `module:pm` |
| Priority | `priority:P0`, `priority:P1`, `priority:P2` |
| Type | `type:task`, `type:bug`, `type:decision`, `type:research`, `type:evidence` |
| Status helpers | `status:blocked`, `needs-review`, `contract-change`, `good-first-task` |

## 3. Create issues from the backlog

```bash
python scripts/pm/create_github_issues.py --dry-run     # check the output first
python scripts/pm/create_github_issues.py               # creates one issue per task
```

The script reads `pm/tasks/*.yaml`, assigns owners from `pm/github_users.yaml`, adds labels and milestones, and prints `TASK-ID -> #number`. It also writes the numbers back into the YAML `issue:` fields. Then run `python scripts/pm/generate.py` and commit.

## 4. GitHub Project board

1. Repo → Projects → New project → **Board** → name "TRIAD".
2. Columns (Status field): **Backlog**, **Ready**, **In Progress**, **In Review**, **Blocked**, **Done**. These map 1:1 to task statuses (Backlog/Ready = Not Started).
3. Add custom fields: `Priority` (P0/P1/P2), `Week` (W1–W8), `Effort (h)` (number), `Course` (418/411/419/Bonus).
4. Add all issues: in the project, "Add items" → search `repo:<you>/triad is:issue`.
5. Create views: "By member" (group by Assignees), "This week" (filter Week), "Blocked".
6. Workflows (project settings): item closed → Done; PR merged → Done.

## 5. Branch protection (after the first push)

**First** replace the placeholders (`@YASSIN_GH`, `@OMAR_GH`, …) in `.github/CODEOWNERS` with real usernames from `pm/github_users.yaml` and merge that change. Otherwise "Require review from Code Owners" will block every PR.

Settings → Branches → Add rule for `main`:

- ✅ Require a pull request before merging — 1 approval; dismiss stale approvals.
- ✅ Require review from Code Owners (uses `.github/CODEOWNERS`).
- ✅ Require status checks to pass — select the CI jobs after they first run: `lint`, `contracts`, `pm-check`, `secrets`, `tests`.
- ✅ Require conversation resolution.
- ✅ Do not allow bypassing (include administrators).
- ❌ Allow force pushes / deletions.

Also: Settings → Code security → enable **Secret scanning** and **Dependabot alerts** (available for private repos depending on plan; enable what is offered).

## 6. Branching and commits

- Branches: `feature/<course>-<topic>` (e.g., `feature/418-scope-guard`), `fix/<topic>`, `docs/<topic>`, `chore/<topic>`. Course values: `418`, `411`, `419`, `int`, `infra`.
- Commits: Conventional Commits — `feat(red): add DNS re-resolution to scope guard`, `fix(blue): parse ASA %ASA-6-302013`, `docs(grc): explain OCTAVE plug-in`, `test(int): add duplicate event test`, `chore(ci): add gitleaks`.
- Reference tasks in PR titles: `RED-01: scope guard with DNS re-check`; put `Closes #12` in the PR body.
- Small PRs (< 400 lines changed) merge faster and review better.

## 7. Pull request rules

1. Open a draft PR early; mark "Ready for review" when the task's acceptance criteria pass locally.
2. Fill the PR template (what, why, how tested, evidence, AI assistance used).
3. At least **one approval from a member of a different subsystem** (contract §5). CODEOWNERS adds the right owner automatically.
4. `contract-change` PRs need approval from the Red, Blue and GRC owners.
5. CI must be green. No self-merge without approval.
6. After merge: update the task YAML (status → In Review or Completed with evidence) in the same or next PR.

## 8. Code review checklist (reviewer)

- [ ] Does it meet the task's acceptance criteria? Is there evidence?
- [ ] Are there tests? Do they test failure cases?
- [ ] Contracts respected (schema-valid payloads)?
- [ ] No secrets, no real personal data, no public IPs/domains in targets or SOAR configs.
- [ ] AI-generated code: does the author understand it? Ask them to explain one tricky part.
- [ ] Readable names, comments where logic is non-obvious, no dead code.

## 9. CI

`.github/workflows/ci.yml` (after the one-time move in section 1) runs on every PR and push to main:

| Job | Command | Purpose |
|---|---|---|
| lint | `ruff check .` | Style and common bugs |
| contracts | `python scripts/validate_contracts.py` | Schemas + examples |
| pm-check | `python scripts/pm/generate.py --check` | PM files in sync with task YAML |
| secrets | gitleaks | Leaked keys/passwords |
| tests | `pytest -m "unit or contract"` | Fast tests |

Run the same locally with `make check`. Optional: `pre-commit install` to run ruff + gitleaks before each commit.

## 10. Secrets management

- Real values only in `.env` (git-ignored). Names and descriptions in `.env.example`.
- Lab-only credentials; rotate before the final demo.
- CI needs no secrets for now. If one is needed later, use GitHub → Settings → Secrets and variables → Actions.
- If a secret is committed: rotate it **immediately**, then remove it from history (`git filter-repo`) and tell the leader. Rotation matters more than history cleanup.

## 11. Releases

- Tag each milestone: `git tag -a m2-walking-skeleton -m "M2" && git push --tags`.
- Final: `v1.0.0` at code freeze (DOC-06). Attach the three PDFs and the evidence pack to the GitHub release.
