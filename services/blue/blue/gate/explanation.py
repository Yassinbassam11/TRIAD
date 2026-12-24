"""Explanation object for every detection and response (O-05, SRS M06-03).

The shape is the `explanation` property of contracts/schemas/incident.schema.json. A bare score is not an
explanation: the schema needs a summary, at least one evidence event ID and at least one of rule_id, features
(SHAP top features from G-04) or indicators. This module builds the object and checks it against the contract.
"""

import json
from functools import cache
from pathlib import Path

from jsonschema import Draft202012Validator


class BadExplanation(ValueError):
    """The explanation does not meet the contract, so the gate cannot use it."""


def find_incident_schema() -> Path:
    """contracts/ is next to services/ in the repo and at /app/contracts in the image (same rule as the normalizer)."""
    for folder in Path(__file__).resolve().parents:
        candidate = folder / "contracts" / "schemas" / "incident.schema.json"
        if candidate.exists():
            return candidate
    raise FileNotFoundError("contracts/schemas/incident.schema.json")


@cache
def validator() -> Draft202012Validator:
    schema = json.loads(find_incident_schema().read_text(encoding="utf-8"))
    return Draft202012Validator(schema["properties"]["explanation"])


def build(
    summary: str,
    evidence_event_ids: list[str],
    rule_id: str | None = None,
    features: list[dict] | None = None,
    indicators: list[str] | None = None,
    model_confidence: float | None = None,
    provenance: str = "deterministic",
) -> dict:
    """Return a contract-valid explanation dict, or raise BadExplanation with every problem found."""
    explanation: dict = {"summary": summary, "evidence_event_ids": list(evidence_event_ids), "provenance": provenance}
    if rule_id:
        explanation["rule_id"] = rule_id
    if features:
        explanation["features"] = list(features)
    if indicators:
        explanation["indicators"] = list(indicators)
    if model_confidence is not None:
        explanation["model_confidence"] = model_confidence
    check(explanation)
    return explanation


def check(explanation: dict) -> None:
    """Raise BadExplanation unless the dict matches the contract."""
    errors = sorted(validator().iter_errors(explanation), key=lambda e: list(e.path))
    if errors:
        raise BadExplanation("; ".join(error.message for error in errors))
