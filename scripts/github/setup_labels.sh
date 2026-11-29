#!/usr/bin/env bash
# Create or update repository labels from labels.json. Run from the repo root after `gh auth login`.
set -euo pipefail
python3 - <<'PY'
import json, subprocess
for l in json.load(open("scripts/github/labels.json")):
    subprocess.run(["gh", "label", "create", l["name"], "--color", l["color"],
                    "--description", l["description"], "--force"], check=True)
    print("label:", l["name"])
PY
