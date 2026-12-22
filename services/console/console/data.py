"""Data for the Red Operator and Admin pages, without Streamlit so it can be unit-tested (H-11).

- Red findings: Y-10 writes verified findings as JSON and SARIF 2.1.0. Until Y-10 has an endpoint, the console reads
  the files from RED_REPORTS_DIR. Every finding is checked against contracts/schemas/finding.schema.json: a file
  that fails is listed as a problem and its findings are not shown (only verified, valid findings are displayed).
- Assets: GRC API-01 GET /api/v1/assets/profile.
- LLM routing: the LLM_* settings that triad_common.llm reads (D-005, D-006).
- LLM usage (G-14): every service writes its own JSON-lines file into the shared llm-usage volume; the console
  reads all of them from the folder of its own LLM_USAGE_LOG. Counts and IDs only, never prompt or answer text.
"""

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from jsonschema import Draft202012Validator

from triad_common.llm_report import cost, load_records, percentile, tokens

LLM_ROLES = {"planner": ("Red", "LLM_MODEL_PLANNER"), "triage": ("Blue", "LLM_MODEL_TRIAGE"),
             "grc": ("GRC", "LLM_MODEL_GRC")}
_LABEL = re.compile(r"[A-Za-z0-9._:-]{1,64}")  # same rule as llm_report: anything else is not shown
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


def label(value: object) -> str:
    return "-" if value is None else value if isinstance(value, str) and _LABEL.fullmatch(value) else "?"


def usage_files(env: dict) -> list[Path]:
    """All usage logs next to this service's own LLM_USAGE_LOG (one file per service in the llm-usage volume)."""
    own = env.get("LLM_USAGE_LOG", "").strip()
    folder = Path(own).parent if own else None
    return sorted(folder.glob("*.jsonl")) if folder and folder.is_dir() else []


def usage_rows(files: list[Path], price: dict) -> tuple[list[dict], int]:
    """(one row per service file and role, unreadable lines). Budget stops never reached a model."""
    rows, bad = [], 0
    for path in files:
        records, skipped = load_records(path)
        bad += skipped
        by_role: dict[str, list[dict]] = {}
        for record in records:
            by_role.setdefault(label(record.get("role")), []).append(record)
        for role, group in sorted(by_role.items()):
            sent = [r for r in group if r["outcome"] != "budget_exceeded"]
            latency = [r["latency_s"] for r in sent]
            money = cost(sent, price)
            rows.append({
                "service": label(path.stem), "role": role,
                "model": ", ".join(sorted({label(r.get("model")) for r in sent})) or "-",
                "calls": len(sent), "errors": sum(r["outcome"] != "ok" for r in sent),
                "prompt tokens": tokens(sent, "prompt_tokens"), "output tokens": tokens(sent, "output_tokens"),
                "latency p50 s": round(percentile(latency, 50), 2), "latency p95 s": round(percentile(latency, 95), 2),
                "budget stops": len(group) - len(sent),
                "est. API cost USD": None if money is None else round(money, 6),
            })
    return rows, bad


def budget_rows(files: list[Path], env: dict) -> list[dict]:
    """Per role: the token budget per run (LLM_BUDGET_<ROLE>, empty = unlimited) and the largest run so far."""
    used: dict[tuple[str, str], int] = {}
    stops: dict[str, int] = {}
    for path in files:
        for record in load_records(path)[0]:
            role = label(record.get("role"))
            if record["outcome"] == "budget_exceeded":
                stops[role] = stops.get(role, 0) + 1
                continue
            key = (role, label(record.get("run_id")))
            used[key] = used.get(key, 0) + (record.get("prompt_tokens") or 0) + (record.get("output_tokens") or 0)
    rows = []
    for role, (team, _) in LLM_ROLES.items():
        budget = env.get(f"LLM_BUDGET_{role.upper()}", "").strip()
        runs = {run: n for (r, run), n in used.items() if r == role}
        top = max(runs.items(), key=lambda item: item[1]) if runs else None
        rows.append({"role": role, "team": team, "budget per run": int(budget) if budget.isdigit() else "unlimited",
                     "largest run": top[0] if top else "-", "tokens in that run": top[1] if top else 0,
                     "budget stops": stops.get(role, 0)})
    return rows
