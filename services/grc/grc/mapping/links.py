"""Mapping links between regulation obligations and HorusMart controls (A-04 step 2, SRS M09-01/M09-02, 419-C1-C3).

Many-to-many: one obligation can link to several controls, and one control can meet obligations from several
regulations. Each link has a relation type, a rationale and a quote from each side, never similarity alone:
    equivalent              the control meets the obligation, same scope
    overlapping             the control meets the obligation, but one side also covers more
    partially_overlapping   the control meets only part of the obligation (the rest is a gap, step 3)
An obligation that no HorusMart control addresses is marked framework_specific, with a rationale, instead of
getting a weak link.

The AI (or a person) proposes links; check_links() decides. A proposal that breaks a rule is kept in `rejected`
with the reason, so nothing is dropped silently. Accepted links start as
"proposed" until the CISO approves or rejects them (review.py).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from grc.mapping.controls import Control

RELATIONS = ("equivalent", "overlapping", "partially_overlapping")
FRAMEWORK_SPECIFIC = "framework_specific"
PROVENANCES = ("llm", "human")
PROPOSED = "proposed"  # the first status of every accepted link
MIN_QUOTE_WORDS = 3  # a few real words, not a single term such as "encryption"
MIN_RATIONALE = 20
MAX_RATIONALE = 600


class ObligationLike(Protocol):
    """The fields the mapping needs from an A-03 obligation (grc.ingest.obligations.Obligation)."""
    obligation_id: str
    regulation: str
    clause_id: str
    quote: str


@dataclass(frozen=True)
class Link:
    obligation_id: str
    control_id: str
    relation: str           # one of RELATIONS
    rationale: str          # why the control meets the obligation, in plain words
    obligation_quote: str   # words from the obligation's quote, copied exactly
    control_quote: str      # words from the control's name or description, copied exactly
    provenance: str         # llm | human
    status: str = PROPOSED  # then human_approved | rejected, decided by the CISO (review.py)


@dataclass(frozen=True)
class FrameworkSpecific:
    obligation_id: str
    rationale: str          # why no HorusMart control addresses it
    provenance: str


@dataclass(frozen=True)
class Refused:
    proposal: Link | FrameworkSpecific
    reason: str


@dataclass
class MappingSet:
    links: list[Link] = field(default_factory=list)
    specific: list[FrameworkSpecific] = field(default_factory=list)
    rejected: list[Refused] = field(default_factory=list)


def flat(text: str) -> str:
    """Whitespace-free form for the quote check. Words and case are not changed. A-03 already checked the
    obligation's quote against the regulation, with its own typography fixes, so spaces are all that is left."""
    return " ".join(text.split())


def quote_found(quote: str, source: str) -> bool:
    """True when the quote has at least MIN_QUOTE_WORDS words and appears exactly in the source."""
    return len(quote.split()) >= MIN_QUOTE_WORDS and flat(quote) in flat(source)


def rationale_problem(rationale: str, quotes: list[str]) -> str | None:
    text = flat(rationale)
    if not MIN_RATIONALE <= len(text) <= MAX_RATIONALE:
        return f"rationale must be {MIN_RATIONALE}-{MAX_RATIONALE} characters (has {len(text)})"
    if any(text == flat(q) for q in quotes):
        return "rationale only repeats a quote: say why the control meets the obligation"
    return None


def link_problem(link: Link, obligations: dict[str, ObligationLike], controls: dict[str, Control]) -> str | None:
    """The first rule this link breaks, or None when it may be accepted."""
    obligation, control = obligations.get(link.obligation_id), controls.get(link.control_id)
    if obligation is None:
        return f"unknown obligation {link.obligation_id}"
    if control is None:
        return f"unknown control {link.control_id}"
    if link.relation not in RELATIONS:
        return f"relation {link.relation!r} must be one of {', '.join(RELATIONS)}"
    if link.provenance not in PROVENANCES:
        return f"provenance {link.provenance!r} must be llm or human"
    if not quote_found(link.obligation_quote, obligation.quote):
        return f"obligation_quote is not copied word for word from {link.obligation_id} (min {MIN_QUOTE_WORDS} words)"
    control_text = flat(f"{control.name}. {control.description}")
    if not quote_found(link.control_quote, control_text):
        return f"control_quote is not copied word for word from {link.control_id} (min {MIN_QUOTE_WORDS} words)"
    return rationale_problem(link.rationale, [link.obligation_quote, link.control_quote])


def check_links(proposals: list[Link | FrameworkSpecific], obligations: list[ObligationLike],
                controls: list[Control]) -> MappingSet:
    """Accept or refuse each proposal. Rules across proposals: the same obligation-control pair only once, and an
    obligation is either linked or framework-specific, never both (the first accepted proposal wins)."""
    by_obligation = {o.obligation_id: o for o in obligations}
    by_control = {c.control_id: c for c in controls}
    result = MappingSet()
    linked: set[str] = set()

    for proposal in proposals:
        if isinstance(proposal, FrameworkSpecific):
            if proposal.obligation_id not in by_obligation:
                reason = f"unknown obligation {proposal.obligation_id}"
            elif proposal.provenance not in PROVENANCES:
                reason = f"provenance {proposal.provenance!r} must be llm or human"
            elif proposal.obligation_id in linked:
                reason = f"{proposal.obligation_id} already has a link or is already framework-specific"
            else:
                quote = by_obligation[proposal.obligation_id].quote
                reason = rationale_problem(proposal.rationale, [quote])
            if reason is None:
                result.specific.append(proposal)
                linked.add(proposal.obligation_id)
            else:
                result.rejected.append(Refused(proposal, reason))
            continue

        reason = link_problem(proposal, by_obligation, by_control)
        pair = (proposal.obligation_id, proposal.control_id)
        if reason is None and any((k.obligation_id, k.control_id) == pair for k in result.links):
            reason = f"{proposal.obligation_id} -> {proposal.control_id} is already linked"
        if reason is None and proposal.obligation_id in {s.obligation_id for s in result.specific}:
            reason = f"{proposal.obligation_id} is already marked framework-specific"
        if reason is None:
            result.links.append(proposal)
            linked.add(proposal.obligation_id)
        else:
            result.rejected.append(Refused(proposal, reason))
    return result
