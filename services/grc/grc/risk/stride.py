"""STRIDE threats per asset: the LLM proposes, a human decides (A-05, SRS M10-02).

The LLM gets the facts of one asset from the register (type, service, data, what it needs and what needs it)
and proposes STRIDE threats as JSON, checked against THREATS_SCHEMA by triad_common.llm.
The code, not the LLM, decides which asset a proposal belongs to and its status. Every proposal starts as
"proposed" and only a named human can make it "accepted" or "rejected" (review()). Nothing proposed is used
as a fact until then.

Data class "lab": the register is synthetic lab data, so it goes to the local model only (D-005).
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any, Protocol

from grc.contracts import find_contracts_dir
from grc.risk.spof import dependents_map

log = logging.getLogger("grc.risk.stride")

# The six STRIDE names, read from the frozen finding contract, so GRC and Red use exactly the same words.
_FINDING = json.loads((find_contracts_dir() / "schemas" / "finding.schema.json").read_text(encoding="utf-8"))
STRIDE = tuple(_FINDING["properties"]["stride_category"]["enum"])

MAX_THREATS = 6
THREATS_SCHEMA = {
    "type": "object",
    "properties": {
        "threats": {
            "type": "array", "minItems": 1, "maxItems": MAX_THREATS,
            "items": {
                "type": "object",
                "properties": {
                    "stride_category": {"type": "string", "enum": list(STRIDE)},
                    "threat": {"type": "string", "minLength": 10, "maxLength": 300},
                    "why_this_asset": {"type": "string", "minLength": 10, "maxLength": 300},
                },
                "required": ["stride_category", "threat", "why_this_asset"],
                "additionalProperties": False,
            },
        },
    },
    "required": ["threats"],
    "additionalProperties": False,
}
SYSTEM_PROMPT = (
    "You are a security risk analyst doing STRIDE threat modelling for a fictional retailer's lab. "
    "For the one asset you are given, list the most relevant threats, each with one STRIDE category and one "
    "sentence on why it fits this asset (its data, its service, what depends on it). Answer only with JSON."
)


class LLMLike(Protocol):
    def complete_json(self, *, system: str, user: str, schema: dict[str, Any], data_class: str,
                      role: str) -> Any: ...  # returns an object with .data and .model (triad_common LLMResult)


class ReviewError(ValueError):
    """A review that is not allowed (no reviewer, or the proposal was already decided)."""


@dataclass(frozen=True)
class StrideProposal:
    asset_id: str
    stride_category: str
    threat: str
    why_this_asset: str
    proposed_by: str                 # "llm:<model name>"
    status: str = "proposed"         # proposed -> accepted | rejected (only by review())
    reviewed_by: str | None = None
    reviewed_at: str | None = None
    review_note: str | None = None


def asset_facts(asset: dict, register: dict) -> dict:
    """What the LLM sees about one asset: register facts only, plus who needs it (from the SPOF links)."""
    needed_by = dependents_map(register["assets"])
    return {
        "asset_id": asset["asset_id"],
        "asset_type": asset.get("asset_type"),
        "business_service": asset.get("business_service"),
        "criticality_tier": asset.get("criticality_tier"),
        "data_categories": asset.get("data_categories", []),
        "needs": asset.get("dependencies", []),
        "needed_by": sorted(needed_by[asset["asset_id"]]),
        "never_block": asset.get("protected", False),
    }


def propose(asset: dict, register: dict, llm: LLMLike) -> list[StrideProposal]:
    """Ask the LLM for STRIDE threats for one asset. Same category + same text twice is kept once."""
    result = llm.complete_json(system=SYSTEM_PROMPT, user=json.dumps(asset_facts(asset, register)),
                               schema=THREATS_SCHEMA, data_class="lab", role="grc")
    proposals, seen = [], set()
    for item in result.data["threats"]:
        key = (item["stride_category"], item["threat"].strip().lower())
        if key in seen:
            continue
        seen.add(key)
        proposals.append(StrideProposal(asset["asset_id"], item["stride_category"], item["threat"].strip(),
                                        item["why_this_asset"].strip(), proposed_by=f"llm:{result.model}"))
    log.info("STRIDE proposed %d threat(s) for %s (model %s), waiting for review", len(proposals),
             asset["asset_id"], result.model)
    return proposals


def review(proposal: StrideProposal, reviewer: str, accept: bool, note: str = "") -> StrideProposal:
    """The human decision. Returns a new record; the proposal itself is never changed."""
    if not reviewer.strip():
        raise ReviewError("a review needs the reviewer's name")
    if proposal.status != "proposed":
        raise ReviewError(f"{proposal.asset_id} {proposal.stride_category}: already {proposal.status}")
    decided = replace(proposal, status="accepted" if accept else "rejected", reviewed_by=reviewer.strip(),
                      reviewed_at=datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                      review_note=note.strip() or None)
    log.info("STRIDE %s by %s: %s %s", decided.status, decided.reviewed_by, proposal.asset_id,
             proposal.stride_category)
    return decided


def llm_from_env() -> LLMLike:
    """The real client (local Ollama by default). Imported here so tests and the API run without openai."""
    from triad_common.llm import LLMClient

    return LLMClient.from_env()
