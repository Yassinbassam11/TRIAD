"""Data for the Red Operator and Admin pages, without Streamlit so it can be unit-tested (H-11).

- Red findings: Y-10 writes verified findings as JSON and SARIF 2.1.0. Until Y-10 has an endpoint, the console reads
  the files from RED_REPORTS_DIR. Every finding is checked against contracts/schemas/finding.schema.json: a file
  that fails is listed as a problem and its findings are not shown (only verified, valid findings are displayed).
- Assets: GRC API-01 GET /api/v1/assets/profile.
- LLM routing: the LLM_* settings that triad_common.llm reads (D-005, D-006).
"""

import json
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from jsonschema import Draft202012Validator

LLM_ROLES = {"planner": ("Red", "LLM_MODEL_PLANNER"), "triage": ("Blue", "LLM_MODEL_TRIAGE"),
             "grc": ("GRC", "LLM_MODEL_GRC")}
ASSET_COLUMNS = ("asset_id", "hostname", "ip_or_url", "criticality_tier", "protected", "business_service",
                 "mtd_minutes", "rto_minutes", "rpo_minutes")


def find_schema(name: str) -> Path:
    """contracts/ is next to services/ in the repo and at /app/contracts in the image."""
    for folder in Path(__file__).resolve().parents:
        candidate = folder / "contracts" / "schemas" / name
        if candidate.exists():
            return candidate
    raise FileNotFoundError(f"contracts/schemas/{name}")


FINDING = Draft202012Validator(json.loads(find_schema("finding.schema.json").read_text(encoding="utf-8")))


def load_findings(folder: Path) -> tuple[list[dict], list[str], list[Path]]:
    """Returns (valid findings, problems, SARIF files). A missing folder is not an error: Y-10 may not have run."""
    findings: list[dict] = []
    problems: list[str] = []
    if not folder.is_dir():
        return findings, [f"{folder} does not exist yet (no Red run so far)"], []
    for path in sorted(folder.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            problems.append(f"{path.name}: not readable JSON ({error})")
            continue
        items = data if isinstance(data, list) else [data]
        errors = [f"{path.name}: {e.message}" for item in items for e in FINDING.iter_errors(item)]
        if errors:
            problems.extend(errors[:5])
            continue
        findings.extend(items)
    return findings, problems, sorted(folder.glob("*.sarif")) + sorted(folder.glob("*.sarif.json"))


def finding_rows(findings: list[dict]) -> list[dict]:
    return [{"finding": f["finding_id"], "run": f["exercise_run_id"], "target": f["target_asset"],
             "title": f.get("title", ""), "CWE": f["cwe_id"], "ATT&CK": f["mitre_technique_id"],
             "severity": f.get("severity", ""), "status": f["exploit_status"], "chain": bool(f.get("chain"))}
            for f in findings]


def fetch_assets(base_url: str, transport: httpx.BaseTransport | None = None) -> tuple[list[dict], dict]:
    """(rows for the table, response metadata: profile_version, valid_until)."""
    with httpx.Client(base_url=base_url, timeout=5, transport=transport) as client:
        response = client.get("/api/v1/assets/profile")
        response.raise_for_status()
        data = response.json()
    rows = [{column: profile.get(column) for column in ASSET_COLUMNS} for profile in data["profiles"]]
    return rows, {"profile_version": data.get("profile_version"), "valid_until": data.get("valid_until")}


def llm_routing(env: dict) -> list[dict]:
    provider = env.get("LLM_PROVIDER", "ollama")
    host = urlsplit(env.get("LLM_BASE_URL", "")).hostname or "-"
    return [{"role": role, "team": team, "model": env.get(key) or "(not set)", "provider": provider, "host": host,
             "local": provider != "hosted"} for role, (team, key) in LLM_ROLES.items()]
