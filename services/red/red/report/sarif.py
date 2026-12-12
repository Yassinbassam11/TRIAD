"""SARIF 2.1.0 export (Y-10): one `runs[0].results[]` entry per finding; chains as `codeFlows`.

`contracts/openapi.json`'s own `SarifLog` component schema is deliberately loose
("full validation uses the official OASIS SARIF 2.1.0 schema in the Red reporter tests").
This module does **not** bundle that official schema (see
docs/evidence/red/2026-12-10_autonomous-session-log.md, 16:51, for why: no verified internet
access this session, and a third-party standard's schema file should not be added to the repo
without checking its licence first, in the spirit of D-015). `validate_sarif_shape()` below is
our own structural check instead: the required top-level fields, one result per finding, and a
`codeFlows` entry with one `threadFlow` per chain finding.
"""

from typing import Any

TOOL_NAME = "TRIAD-Red"
TOOL_VERSION = "0.1.0"

_SEVERITY_TO_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def _code_flow(finding: dict[str, Any]) -> dict[str, Any] | None:
    """One `codeFlows[0].threadFlows[0].locations[]` entry per chain step.

    `state` carries every chain_step field the finding contract requires that the location
    itself does not (step_index, domain, oracle, verdict; `action` is the location message),
    so a consumer such as GRC can rebuild a valid `chain_steps` list from SARIF alone.
    """
    steps = finding.get("chain_steps")
    if not steps:
        return None
    return {
        "message": {"text": finding.get("chain", {}).get("goal", "")},
        "threadFlows": [{
            "locations": [
                {
                    "location": {
                        "message": {"text": step["action"]},
                        "physicalLocation": {
                            "artifactLocation": {"uri": step.get("target_asset") or finding["target_asset"]},
                        },
                    },
                    "state": {
                        "step_index": {"kind": "integer", "value": str(step["step_index"])},
                        "domain": {"kind": "string", "value": step["domain"]},
                        "oracle": {"kind": "string", "value": step["oracle"]},
                        "verdict": {"kind": "string", "value": step["verdict"]},
                    },
                }
                for step in steps
            ],
        }],
    }


def _result(finding: dict[str, Any]) -> dict[str, Any]:
    poc = finding.get("verified_poc") or {}
    result: dict[str, Any] = {
        "ruleId": finding["cwe_id"],
        "level": _SEVERITY_TO_LEVEL.get(finding.get("severity", "medium"), "warning"),
        "message": {"text": finding["title"]},
        "locations": [
            {"physicalLocation": {"artifactLocation": {"uri": finding["target_asset"]}}},
        ],
        "properties": {
            "finding_id": finding["finding_id"],
            "exercise_run_id": finding.get("exercise_run_id"),
            "stride_category": finding.get("stride_category"),
            "mitre_technique_id": finding.get("mitre_technique_id"),
            "cvss_vector": finding.get("cvss_vector"),
            "exploit_status": finding.get("exploit_status"),
            "oracle": poc.get("oracle") if isinstance(poc, dict) else None,
        },
    }
    code_flow = _code_flow(finding)
    if code_flow is not None:
        result["codeFlows"] = [code_flow]
    return result


def build_sarif(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """One SARIF 2.1.0 log, one run, one result per finding (chains carry a `codeFlows` entry)."""
    return {
        "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/cs01/schemas/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": TOOL_NAME, "version": TOOL_VERSION, "rules": []}},
                "results": [_result(f) for f in findings],
            },
        ],
    }


def validate_sarif_shape(doc: dict[str, Any]) -> list[str]:
    """Our own structural check (see module docstring). Returns a list of problems; empty = ok."""
    problems: list[str] = []
    if doc.get("version") != "2.1.0":
        problems.append("version must be the string '2.1.0'")
    runs = doc.get("runs")
    if not isinstance(runs, list) or not runs:
        problems.append("runs must be a non-empty array")
        return problems
    for i, run in enumerate(runs):
        driver = (run.get("tool") or {}).get("driver") or {}
        if not driver.get("name"):
            problems.append(f"runs[{i}].tool.driver.name is required")
        results = run.get("results")
        if not isinstance(results, list):
            problems.append(f"runs[{i}].results must be an array")
            continue
        for j, result in enumerate(results):
            for field in ("ruleId", "level", "message", "locations"):
                if field not in result:
                    problems.append(f"runs[{i}].results[{j}].{field} is required")
            if "message" in result and "text" not in result.get("message", {}):
                problems.append(f"runs[{i}].results[{j}].message.text is required")
            code_flows = result.get("codeFlows")
            if code_flows is not None:
                if not isinstance(code_flows, list) or not code_flows:
                    problems.append(f"runs[{i}].results[{j}].codeFlows must be a non-empty array when present")
                else:
                    for k, flow in enumerate(code_flows):
                        if not flow.get("threadFlows"):
                            problems.append(f"runs[{i}].results[{j}].codeFlows[{k}].threadFlows is required")
    return problems
