"""The mapping report as plain data for the console (A-04 step 4, 419-V1). Same facts as report.render(), but as
JSON-ready dicts so a page can sort and filter them. Nothing is decided here: it only arranges what the checked
links (links.py) and the gap finder (gaps.py) already concluded.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import asdict

from grc.mapping.controls import Control
from grc.mapping.gaps import GapReport
from grc.mapping.links import Link, MappingSet, ObligationLike
from grc.mapping.report import VERDICTS, not_applicable_ids, render
from grc.mapping.review import LinkDecision, review_counts

CONFLICTS_NOTE = ("Conflicts between regulations are not decided here: the Conflicts tab lists candidates that a "
                  "person reviews.")
DRAFT_NOTE = ("Draft. Links were proposed by the model and passed the deterministic checks. The CISO approves or "
              "rejects each one: a rejected link is not counted, a waiting link is still counted.")


def link_view(link: Link, control: Control, regulation: str, decision: LinkDecision | None) -> dict:
    return {"control_id": link.control_id, "control_name": control.name, "control_status": control.status,
            "control_description": control.description,
            "relation": link.relation, "rationale": link.rationale, "obligation_quote": link.obligation_quote,
            "control_quote": link.control_quote, "provenance": link.provenance, "status": link.status,
            "decided_by": decision.decided_by if decision else None,
            "decided_at": decision.decided_at if decision else None,
            "decision_reason": decision.reason if decision else None,
            "also_meets": {fw: list(clauses) for fw, clauses in control.refs.items() if fw != regulation}}


def build_view(regulation: str, obligations: list[ObligationLike], mapping: MappingSet, gaps: GapReport,
               controls: list[Control], decisions: Sequence[LinkDecision] = ()) -> dict:
    """`obligations` are the stored ones (with page numbers); `gaps.coverage` has one entry each, in order.
    `decisions` is the whole review history, oldest first: the newest one per link is shown."""
    latest = {(d.obligation_id, d.control_id): d for d in decisions}
    by_id = {c.control_id: c for c in controls}
    counts = Counter(c.verdict for c in gaps.coverage)
    rows = []
    for obligation, coverage in zip(obligations, gaps.coverage, strict=True):
        rows.append({
            "obligation_id": obligation.obligation_id, "clause_id": obligation.clause_id,
            "page_start": getattr(obligation, "page_start", None), "page_end": getattr(obligation, "page_end", None),
            "quote": obligation.quote, "verdict": coverage.verdict, "reasons": list(coverage.reasons),
            "links": [link_view(k, by_id[k.control_id], regulation, latest.get((k.obligation_id, k.control_id)))
                      for k in mapping.links if k.obligation_id == obligation.obligation_id]})
    return {
        "regulation": regulation, "note": DRAFT_NOTE, "conflicts": CONFLICTS_NOTE,
        "totals": {"obligations": len(obligations), **{v: counts[v] for v in VERDICTS},
                   "links": len(mapping.links), "framework_specific": len(mapping.specific),
                   "refused": len(mapping.rejected), **review_counts(mapping, not_applicable_ids(gaps))},
        "obligations": rows,
        "refused": [{"obligation_id": getattr(r.proposal, "obligation_id", "?"),
                     "control_id": getattr(r.proposal, "control_id", None), "reason": r.reason}
                    for r in mapping.rejected],
        "asset_gaps": [asdict(g) for g in gaps.asset_gaps],
        "control_gaps": [{"control_id": g.control_id, "cites": list(g.cites), "missing": list(g.missing)}
                         for g in gaps.control_gaps],
        "markdown": render(regulation, obligations, mapping, gaps, controls),
    }
