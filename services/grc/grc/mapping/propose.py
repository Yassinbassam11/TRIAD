"""The LLM proposes mapping links (A-04 step 4, SRS M09-01/M09-02). It never decides: check_links() does.

One call per obligation, through triad_common.llm (role "grc", data_class "lab": local model, D-005). The model
sees the obligation and the whole control catalog (27 short controls fit in one prompt; Ganna's retrieval, G-06,
can narrow the list later). The JSON schema only allows catalog control IDs and the three relation names.
If a call fails, the obligation stays "not_reviewed" in the gap report: nothing is guessed.
"""
from __future__ import annotations

import json
import logging
from typing import Any, Protocol

from grc.mapping.controls import Control
from grc.mapping.links import MAX_RATIONALE, RELATIONS, FrameworkSpecific, Link, MappingSet, ObligationLike, check_links
from triad_common.llm import LLMError

log = logging.getLogger("grc.mapping")
MAX_LINKS = 5  # per obligation: more than this is a sign of matching on words


def links_schema(control_ids: list[str]) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "links": {
                "type": "array", "maxItems": MAX_LINKS,
                "items": {
                    "type": "object",
                    "properties": {
                        "control_id": {"type": "string", "enum": control_ids},
                        "relation": {"type": "string", "enum": list(RELATIONS)},
                        "rationale": {"type": "string", "maxLength": MAX_RATIONALE},
                        "obligation_quote": {"type": "string", "maxLength": 1500},
                        "control_quote": {"type": "string", "maxLength": 300},
                    },
                    "required": ["control_id", "relation", "rationale", "obligation_quote", "control_quote"],
                    "additionalProperties": False,
                },
            },
            "no_control_rationale": {"type": "string", "maxLength": MAX_RATIONALE},
        },
        "required": ["links", "no_control_rationale"],
        "additionalProperties": False,
    }


SYSTEM_PROMPT = (
    "You map one legal obligation to an organisation's security controls. For each control that helps meet the "
    "obligation give: control_id; relation = equivalent (meets it, same scope), overlapping (meets it, but one side "
    "covers more) or partially_overlapping (meets only part of it); rationale = why, in your own words; "
    "obligation_quote = at least three words copied exactly from the obligation; control_quote = at least three "
    "words copied exactly from the control's name or description. Do not link a control only because it shares "
    "words with the obligation. If no control helps, return no links and explain why in no_control_rationale; "
    "otherwise leave no_control_rationale empty. Answer only with JSON."
)


class LLMLike(Protocol):
    def complete_json(self, **kwargs: Any) -> Any: ...


def proposals_for(obligation: ObligationLike, answer: dict) -> list[Link | FrameworkSpecific]:
    """Turn one model answer into proposals. No links and a reason -> framework-specific."""
    links = [Link(obligation.obligation_id, item["control_id"], item["relation"], item["rationale"],
                  item["obligation_quote"], item["control_quote"], "llm") for item in answer["links"]]
    if links:
        return links
    return [FrameworkSpecific(obligation.obligation_id, answer["no_control_rationale"], "llm")]


def propose_links(obligations: list[ObligationLike], controls: list[Control], llm: LLMLike) -> MappingSet:
    schema = links_schema([c.control_id for c in controls])
    catalog = [{"control_id": c.control_id, "name": c.name, "description": c.description} for c in controls]
    proposals: list[Link | FrameworkSpecific] = []
    for obligation in obligations:
        user = json.dumps({"obligation": {"id": obligation.obligation_id, "regulation": obligation.regulation,
                                          "clause": obligation.clause_id, "text": obligation.quote},
                           "controls": catalog})
        try:
            answer = llm.complete_json(system=SYSTEM_PROMPT, user=user, schema=schema, data_class="lab", role="grc")
        except LLMError as error:  # no valid answer, or D-005 refused: leave it not_reviewed, never guess
            log.warning("no mapping for %s: model call failed (%s)", obligation.obligation_id, error)
            continue
        proposals += proposals_for(obligation, answer.data)
    result = check_links(proposals, obligations, controls)
    log.info("mapping: %d link(s), %d framework-specific, %d refused", len(result.links), len(result.specific),
             len(result.rejected))
    return result
