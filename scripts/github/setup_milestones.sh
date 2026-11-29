#!/usr/bin/env bash
# Create milestones M0..M6 (titles must match scripts/pm/generate.py MILESTONES). Run from repo root.
set -euo pipefail
python3 - <<'PY'
import subprocess, sys
sys.path.insert(0, "scripts/pm")
import generate as g
repo = subprocess.run(["gh", "repo", "view", "--json", "nameWithOwner", "-q", ".nameWithOwner"],
                      capture_output=True, text=True, check=True).stdout.strip()
existing = subprocess.run(["gh", "api", f"repos/{repo}/milestones?state=all&per_page=100", "-q", ".[].title"],
                          capture_output=True, text=True, check=True).stdout.splitlines()
for key, desc in g.MILESTONES.items():
    title = f"{key} - {desc}"
    if title in existing:
        print("exists:", title); continue
    subprocess.run(["gh", "api", f"repos/{repo}/milestones", "-f", f"title={title}",
                    "-f", f"description={desc}. Add the real due date when known."], check=True, capture_output=True)
    print("created:", title)
PY
