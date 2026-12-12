"""Convert a SARIF 2.1.0 log into TRIAD findings (A-02, SRS M01-04).

One finding per result (contracts/openapi.json, POST /api/v1/findings). The mapping follows what Red writes in
services/red/red/report/sarif.py (Y-10):

    result.ruleId                                    -> cwe_id
    result.message.text                              -> title
    result.locations[0]...artifactLocation.uri       -> target_asset
    result.properties.<field>                        -> finding_id, exercise_run_id, stride_category,
                                                        mitre_technique_id, cvss_vector, exploit_status
    result.properties.verified_poc (or .oracle)      -> verified_poc
    codeFlows[0].threadFlows[0].locations[]          -> chain_steps (one per step)

We do not invent data. A field that is missing stays missing, so the normal finding checks reject it with 422.
"""
from __future__ import annotations

PROPERTY_FIELDS = ("finding_id", "exercise_run_id", "stride_category", "mitre_technique_id", "cvss_vector",
                   "exploit_status")


class SarifError(ValueError):
    """The document is not a SARIF 2.1.0 log we can read."""


def _uri(location: dict) -> str | None:
    return location.get("physicalLocation", {}).get("artifactLocation", {}).get("uri")


def _state(location: dict, key: str) -> str | None:
    return location.get("state", {}).get(key, {}).get("value")


def _chain_steps(result: dict) -> list[dict] | None:
    flows = result.get("codeFlows") or []
    if not flows:
        return None
    steps = []
    for loc in flows[0]["threadFlows"][0]["locations"]:
        location = loc.get("location", {})
        step = {
            "step_index": int(_state(loc, "step_index") or 0),
            "domain": _state(loc, "domain"),
            "action": location.get("message", {}).get("text"),
            "target_asset": _uri(location),
            "oracle": _state(loc, "oracle"),
            "verdict": _state(loc, "verdict"),
        }
        steps.append({k: v for k, v in step.items() if v is not None})  # missing stays missing
    return steps


def result_to_finding(result: dict) -> dict:
    props = result.get("properties", {})
    finding = {field: props.get(field) for field in PROPERTY_FIELDS}
    finding["cwe_id"] = result.get("ruleId")
    finding["title"] = result.get("message", {}).get("text")
    finding["target_asset"] = _uri(result.get("locations", [{}])[0])
    if props.get("verified_poc"):
        finding["verified_poc"] = props["verified_poc"]
    elif props.get("oracle"):
        finding["verified_poc"] = f"Verified by oracle '{props['oracle']}' (SARIF summary; full PoC in Red's JSON)"
    steps = _chain_steps(result)
    if steps is not None:
        finding["chain_steps"] = steps
    return {k: v for k, v in finding.items() if v is not None}


def sarif_to_findings(log: object) -> list[dict]:
    """Return one finding per SARIF result, in order. Raise SarifError if the log itself is unusable."""
    if not isinstance(log, dict) or log.get("version") != "2.1.0":
        raise SarifError("<root>: not a SARIF 2.1.0 log (version must be '2.1.0')")
    runs = log.get("runs")
    if not isinstance(runs, list) or not runs:
        raise SarifError("runs: must be a non-empty array")
    findings = [result_to_finding(r) for run in runs for r in run.get("results", [])]
    if not findings:
        raise SarifError("runs: no results to import")
    return findings
