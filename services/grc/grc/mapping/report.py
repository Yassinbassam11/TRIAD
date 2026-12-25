"""Mapping report for one uploaded regulation (A-04 step 4, 419-V1): Markdown, for a human and for the evidence.

Shows, in this order: totals; each obligation with its verdict, links (relation, rationale, both quotes) and the
other framework clauses reached through each control (the cross-framework view, 419-C1); refused proposals with
their reasons; asset and control gaps. Each link shows the CISO's decision (review.py); conflicts are decided on
the Conflicts tab.
"""
from __future__ import annotations

from collections import Counter

from grc.mapping.controls import Control
from grc.mapping.gaps import GapReport
from grc.mapping.links import PROPOSED, Link, MappingSet, ObligationLike
from grc.mapping.review import APPROVED, REJECTED, review_counts

VERDICTS = ("met", "partly_met", "not_met", "not_reviewed", "not_applicable")
STATUS_WORDS = {PROPOSED: "waiting for the CISO", APPROVED: "approved by the CISO",
                REJECTED: "REJECTED by the CISO, not counted"}


def cell(text: str) -> str:
    """Safe inside a Markdown table cell."""
    return " ".join(text.split()).replace("|", "\\|")


def also_meets(control: Control, regulation: str) -> str:
    """The clauses this control meets in the other frameworks, e.g. 'ISO27001 A.8.5; PCI-DSS 8.4.1'."""
    parts = [f"{fw} {', '.join(clauses)}" for fw, clauses in control.refs.items() if fw != regulation]
    return "; ".join(parts) or "none"


def link_line(link: Link, control: Control, regulation: str) -> str:
    return (f"  - **{link.control_id}** {cell(control.name)}: *{link.relation}* ({control.status}). "
            f"Decision: {STATUS_WORDS[link.status]}  \n"
            f"    Why: {cell(link.rationale)}  \n"
            f"    Law: \"{cell(link.obligation_quote)}\" / Control: \"{cell(link.control_quote)}\"  \n"
            f"    Also meets: {also_meets(control, regulation)}")


def not_applicable_ids(gaps: GapReport) -> set[str]:
    return {c.obligation_id for c in gaps.coverage if c.verdict == "not_applicable"}


def render(regulation: str, obligations: list[ObligationLike], mapping: MappingSet, gaps: GapReport,
           controls: list[Control]) -> str:
    by_id = {c.control_id: c for c in controls}
    counts = Counter(c.verdict for c in gaps.coverage)
    review = review_counts(mapping, not_applicable_ids(gaps))
    lines = [f"# Mapping report: {regulation}", "",
             "Status: **draft**. Links were proposed by the model and passed the deterministic checks; the "
             "CISO approves or rejects each one. Conflicts between regulations are"
             " decided by a person on the Conflicts tab, not here.", "",
             f"Obligations: {len(obligations)}. " + ", ".join(f"{v.replace('_', ' ')}: {counts[v]}" for v in VERDICTS)
             + f". Links accepted: {len(mapping.links)}. Proposals refused: {len(mapping.rejected)}.", "",
             f"CISO review: {review['approved']} links approved, {review['rejected']} rejected, "
             f"{review['waiting']} waiting.", "",
             "## Obligations", ""]
    for obligation, coverage in zip(obligations, gaps.coverage, strict=True):
        lines.append(f"### {obligation.obligation_id} ({obligation.clause_id}): {coverage.verdict.replace('_', ' ')}")
        lines.append(f"> {cell(obligation.quote)}")
        lines.append("")
        lines += [link_line(k, by_id[k.control_id], regulation)
                  for k in mapping.links if k.obligation_id == obligation.obligation_id]
        label = "Not applicable" if coverage.verdict == "not_applicable" else "Gap"
        lines += [f"- {label}: {cell(r)}" for r in coverage.reasons]
        lines.append("")

    lines += ["## Refused proposals", ""]
    lines += [f"- {cell(getattr(r.proposal, 'obligation_id', '?'))} -> "
              f"{cell(getattr(r.proposal, 'control_id', 'framework-specific'))}: {cell(r.reason)}"
              for r in mapping.rejected] or ["None."]
    lines += ["", "## Framework gaps", "", "| Asset | Framework | Why |", "|---|---|---|"]
    lines += [f"| {g.asset_id} | {g.framework} | {cell(g.reason)} |" for g in gaps.asset_gaps] or ["| - | - | none |"]
    lines += ["", "## Controls that meet one framework but not another (419-C5)", "",
              "| Control | Cites | Missing |", "|---|---|---|"]
    lines += [f"| {g.control_id} | {', '.join(g.cites)} | {', '.join(g.missing)} |" for g in gaps.control_gaps] \
        or ["| - | - | none |"]
    return "\n".join(lines) + "\n"
