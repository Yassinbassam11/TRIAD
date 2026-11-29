#!/usr/bin/env python3
"""Create one GitHub issue per task in pm/tasks/*.yaml using the gh CLI.

Usage:
  python scripts/pm/create_github_issues.py --dry-run          # print what would be created
  python scripts/pm/create_github_issues.py                    # create all tasks without an issue number
  python scripts/pm/create_github_issues.py --only RED-01 GRC-02

Requirements: gh CLI logged in (gh auth login), labels and milestones created
(scripts/github/setup_labels.sh, setup_milestones.sh), pm/github_users.yaml filled.
Issue numbers are written back into the YAML 'issue:' field. Then run scripts/pm/generate.py.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import generate as g  # noqa: E402

MILESTONE_TITLES = {k: f"{k} - {v}" for k, v in g.MILESTONES.items()}
MODULE_LABEL = {
    "PM": "module:pm", "INFRA": "module:infra", "INTEGRATION": "module:integration",
    "RED": "course:418-red", "BLUE": "course:411-blue", "GRC": "course:419-grc",
    "AI-ML": "module:ai-ml", "QA": "module:qa", "UI": "module:ui", "DOCS": "module:docs",
}


def gh_users() -> dict[str, str]:
    data = yaml.safe_load(g.GH_USERS_FILE.read_text(encoding="utf-8")) if g.GH_USERS_FILE.exists() else {}
    return {k: v for k, v in (data or {}).items() if v}


def write_issue_number(task: dict, number: str) -> None:
    path = g.TASK_DIR / task["_file"]
    text = path.read_text(encoding="utf-8")
    pattern = re.compile(rf"(- id: {re.escape(task['id'])}\n(?:.*\n)*?  issue: )\"[^\"]*\"")
    new, n = pattern.subn(rf'\g<1>"{number}"', text, count=1)
    if n:
        path.write_text(new, encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--only", nargs="*", default=None)
    args = ap.parse_args()

    tasks = g.load_tasks()
    errors = g.validate(tasks)
    if errors:
        print("Fix task registry errors first:", *errors, sep="\n  ")
        return 2
    by_id = {t["id"]: t for t in tasks}
    users = gh_users()
    todo = [t for t in tasks if (args.only is None or t["id"] in args.only) and not str(t.get("issue") or "").strip()]
    if not todo:
        print("Nothing to create.")
        return 0
    for t in sorted(todo, key=lambda x: x["id"]):
        title = f"{t['id']}: {t['title']}"
        body = (
            f"> Source of truth: `pm/tasks/{t['_file']}` — keep the YAML and this issue consistent.\n\n"
            + g.task_card(t, by_id, heading="##", link_prefix="../blob/main/pm/TASKS.md")
        )
        labels = [f"priority:{t['priority']}", MODULE_LABEL[t["module"]], "type:task"]
        cmd = ["gh", "issue", "create", "--title", title, "--body", body,
               "--milestone", MILESTONE_TITLES[t["milestone"]]]
        for lb in labels:
            cmd += ["--label", lb]
        if t["owner"] in users:
            cmd += ["--assignee", users[t["owner"]]]
        if args.dry_run:
            print(f"[dry-run] {title}  labels={labels}  milestone={MILESTONE_TITLES[t['milestone']]}  "
                  f"assignee={users.get(t['owner'], '(none - fill pm/github_users.yaml)')}")
            continue
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            print(f"FAILED {t['id']}: {res.stderr.strip()}")
            continue
        url = res.stdout.strip().splitlines()[-1]
        number = url.rstrip("/").split("/")[-1]
        write_issue_number(t, number)
        print(f"{t['id']} -> #{number}  {url}")
    if not args.dry_run:
        print("\nNow run: python scripts/pm/generate.py && git commit -am 'chore(pm): link GitHub issues'")
    return 0


if __name__ == "__main__":
    sys.exit(main())
