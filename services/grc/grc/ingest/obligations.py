"""Obligations from regulation clauses: the LLM proposes, the quote check decides (A-03, SRS M08-02).

For each clause (or each part of a long clause) the LLM returns obligations as JSON, each with a quote copied from
the text. The code keeps an obligation ONLY if its quote appears word for word in the text the LLM was given.
Everything else is rejected with a reason and logged, never silently dropped: a quote the source does not contain
is the LLM inventing a rule.

"Word for word" ignores typography only: spacing and line breaks, soft hyphens, a word split over a line end after
a hyphen ("decision-<newline>making"), and curly vs straight quote marks. Words and letter case must match.

A part the model cannot answer in the right form (invalid JSON, or an answer cut at the length limit because the model
looped) is SKIPPED, not fatal: it goes in `Extraction.skipped` with its clause and the reason, so the analyst sees
which text was not read. If every part fails, or the model cannot be reached at all, the run fails as before: that is
a broken model, not one bad clause.

Data class "lab" (local model only, D-005): an upload may be an internal policy, not a public law.
"""
from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Protocol

from grc.ingest.clauses import Clause

log = logging.getLogger("grc.ingest.obligations")

MAX_CHARS = 6000        # text per LLM call; longer clauses are sent in parts (GDPR's Preamble is ~178,000 chars)
MAX_OBLIGATIONS = 12
MIN_QUOTE = 20          # shorter "quotes" (e.g. "shall") would match almost any text
REGULATION_CODE = re.compile(r"^[A-Z0-9]{2,12}$")  # goes into every obligation ID
OBLIGATIONS_SCHEMA = {
    "type": "object",
    "properties": {
        "obligations": {
            "type": "array", "maxItems": MAX_OBLIGATIONS,  # an empty list is a valid answer: no obligation here
            "items": {
                "type": "object",
                "properties": {
                    "quote": {"type": "string", "minLength": MIN_QUOTE, "maxLength": 1500},
                    "obligation": {"type": "string", "minLength": 10, "maxLength": 300},
                    "actor": {"type": "string", "minLength": 2, "maxLength": 100},
                },
                "required": ["quote", "obligation", "actor"],
                "additionalProperties": False,
            },
        },
    },
    "required": ["obligations"],
    "additionalProperties": False,
}
SYSTEM_PROMPT = (
    "You extract obligations from a regulation. An obligation is a rule that someone must or must not do something. "
    "For each one give: quote = the exact words from the text, copied character for character, never shortened or "
    "reworded; obligation = the rule in one plain sentence; actor = who must follow it. If the text has no "
    "obligation, return an empty list. Answer only with JSON."
)


class LLMLike(Protocol):
    def complete_json(self, *, system: str, user: str, schema: dict[str, Any], data_class: str,
                      role: str) -> Any: ...  # returns an object with .data and .model (triad_common LLMResult)


@dataclass(frozen=True)
class Obligation:
    obligation_id: str   # OBL-<REG>-<nnnn>, numbered in document order
    regulation: str      # short code of the uploaded regulation, e.g. "GDPR"
    clause_id: str       # e.g. "Article 5"
    page_start: int
    page_end: int
    quote: str           # checked: appears word for word in the clause
    obligation: str      # the LLM's plain restatement (not checked; the quote is the evidence)
    actor: str
    extracted_by: str    # "llm:<model>"


@dataclass(frozen=True)
class Rejected:
    clause_id: str
    quote: str
    reason: str


@dataclass(frozen=True)
class Skipped:
    clause_id: str
    part: int          # 1-based part of the clause (long clauses are sent in parts)
    chars: int         # size of the text that was not read
    reason: str


@dataclass
class Extraction:
    obligations: list[Obligation] = field(default_factory=list)
    rejected: list[Rejected] = field(default_factory=list)
    skipped: list[Skipped] = field(default_factory=list)   # text the model could not answer: NOT read


def normalize(text: str) -> str:
    """Typography-free form used for the quote check (see module docstring). Words and case are not changed."""
    text = text.replace("\u00ad", "")                                   # soft hyphen
    text = re.sub(r"-\s*\n\s*", "-", text)                              # "decision-\n  making" -> "decision-making"
    text = text.translate(str.maketrans({"’": "'", "‘": "'", "“": '"', "”": '"'}))
    return re.sub(r"\s+", " ", text).strip()


def quote_found(quote: str, text: str) -> bool:
    return normalize(quote) in normalize(text)


def parts(text: str, limit: int = MAX_CHARS) -> list[str]:
    """Split long text at paragraph breaks (blank lines), then at line breaks, into pieces of at most `limit`."""
    pieces: list[str] = []
    current = ""
    for para in re.split(r"\n\s*\n", text):
        lines = [para] if len(para) <= limit else para.splitlines()
        for chunk in lines:
            if current and len(current) + len(chunk) + 2 > limit:
                pieces.append(current)
                current = ""
            current = f"{current}\n\n{chunk}" if current else chunk
    if current.strip():
        pieces.append(current)
    return pieces


def bad_output(error: Exception) -> bool:
    """True if the model answered but not in the required form (LLMOutputError, also a timeout). Imported here so the
    module loads without the openai package; a connection or policy error is not this and stops the run."""
    from triad_common.llm import LLMOutputError

    return isinstance(error, LLMOutputError)


def extract(clauses: list[Clause], regulation: str, llm: LLMLike) -> Extraction:
    """Ask the LLM for obligations clause by clause; keep only those whose quote is in the text it was given."""
    if not REGULATION_CODE.match(regulation):
        raise ValueError(f"regulation code must be 2-12 capital letters or digits, got {regulation!r}")
    result = Extraction()
    seen: set[tuple[str, str]] = set()
    answered, last_error = 0, None
    for clause in clauses:
        for number, text in enumerate(parts(clause.text), start=1):
            if len(text.strip()) < MIN_QUOTE:
                continue  # a title only (e.g. "Chapter II / Principles"): nothing to extract
            try:
                answer = llm.complete_json(system=SYSTEM_PROMPT,
                                           user=json.dumps({"clause": clause.clause_id, "text": text}),
                                           schema=OBLIGATIONS_SCHEMA, data_class="lab", role="grc")
            except Exception as error:  # noqa: BLE001 - only a bad answer is skipped, anything else is re-raised
                if not bad_output(error):
                    raise
                last_error = error
                result.skipped.append(Skipped(clause.clause_id, number, len(text), str(error)))
                log.warning("clause skipped: %s part %d not read: %s", clause.clause_id, number, error)
                continue
            answered += 1
            for item in answer.data["obligations"]:
                quote = item["quote"].strip()
                key = (clause.clause_id, normalize(quote))
                if not quote_found(quote, text):
                    result.rejected.append(Rejected(clause.clause_id, quote, "quote not found word for word"))
                    log.warning("obligation rejected: %s quote not in source: %.80r", clause.clause_id, quote)
                    continue
                if key in seen:
                    continue
                seen.add(key)
                number = len(result.obligations) + 1
                result.obligations.append(Obligation(
                    f"OBL-{regulation}-{number:04d}", regulation, clause.clause_id, clause.page_start,
                    clause.page_end, quote, item["obligation"].strip(), item["actor"].strip(), f"llm:{answer.model}"))
    if result.skipped and not answered:
        raise last_error  # no part was answered: the model is not working, so this is not "some bad clauses"
    log.info("%s: %d obligation(s) kept, %d rejected by the quote check, %d part(s) skipped", regulation,
             len(result.obligations), len(result.rejected), len(result.skipped))
    return result
