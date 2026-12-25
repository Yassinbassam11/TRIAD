"""Whose duty is an obligation? (A-04). Deterministic: a word rule and an article list, no LLM.

A law also gives duties to public bodies ("The Commission shall publish ..."). They are not HorusMart's, so the gap
finder must not call them met. An obligation is out of scope when:
    1. its subject (the words before the first shall/should/must/may) is a public body, or
    2. its article is in the list of articles that only address public bodies.
Marking a real HorusMart duty as out of scope would hide a gap, so every doubt keeps the obligation in scope:
    - it starts with a company term ("The controller shall ...")
    - rule 1 only: a company term is anywhere in the subject, or the body receives the action ("The supervisory
      authority shall be informed ..." may be a company's duty)
The names and articles come from data/horusmart/regulation_scope.yaml, written by a person for each law.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from grc.assets import default_register_path
from grc.mapping.links import ObligationLike

MODAL = re.compile(r"\b(?:shall|should|must|may)\b", re.IGNORECASE)
DETERMINER = r"(?:(?:the|a|an|each|every|any|all|those|that|such|competent|lead) )*"
PASSIVE = re.compile(r"\bbe (?:\w+ly )?(?:\w+ed|given|made|sent|shown|told)\b", re.IGNORECASE)
ARTICLES = re.compile(r"^(\d{1,3})(?:-(\d{1,3}))?$")
KEYS = {"public_bodies", "articles", "company_terms"}


class ScopeError(ValueError):
    """regulation_scope.yaml breaks a rule."""


@dataclass(frozen=True)
class Scope:
    public_bodies: tuple[str, ...]
    articles: frozenset[int]
    company_terms: tuple[str, ...]


def names(terms: tuple[str, ...]) -> str:
    return "(?:" + "|".join(re.escape(t) for t in sorted(terms, key=len, reverse=True)) + r")\b"


def starts_with(text: str, terms: tuple[str, ...]) -> bool:
    return re.match(DETERMINER + names(terms), text, re.IGNORECASE) is not None


def subject_is_public_body(quote: str, scope: Scope) -> bool:
    text = " ".join(quote.split())
    modal = MODAL.search(text)
    if modal is None:
        return False
    subject, action = text[:modal.start()].strip(" ,"), text[modal.end():]
    if re.search(r"\b" + names(scope.company_terms), subject, re.IGNORECASE) or PASSIVE.search(action):
        return False
    body = DETERMINER + names(scope.public_bodies)
    # The body alone or joined only to other bodies; "of/in/which ..." may describe it. Not "Commission decisions".
    described = r"(?:$| (?:of|in|which|that|concerned)\b(?!.* (?:and|or) ))"
    whole = re.compile(rf"{body}(?: (?:and|or) {body})*{described}", re.IGNORECASE)
    parts = subject.split(", ")  # first: "The Board, where needed, shall"; last: "Where needed, the Board shall"
    return any(whole.match(part) for part in (parts[0], parts[-1]))


def out_of_scope(obligation: ObligationLike, scopes: dict[str, Scope]) -> str | None:
    """Why this obligation is not HorusMart's duty, or None when it is (or may be)."""
    scope = scopes.get(obligation.regulation)
    if scope is None or starts_with(" ".join(obligation.quote.split()), scope.company_terms):
        return None
    if subject_is_public_body(obligation.quote, scope):
        return "the obligation tells a public body what to do, not a company"
    article = re.match(r"^Article (\d+)\b", obligation.clause_id)
    if article and int(article.group(1)) in scope.articles:
        return f"Article {article.group(1)} only addresses public bodies (regulation_scope.yaml)"
    return None


def article_numbers(entries: list, code: str) -> frozenset[int]:
    numbers: set[int] = set()
    for entry in entries:
        match = ARTICLES.match(str(entry))
        first, last = (int(match.group(1)), int(match.group(2) or match.group(1))) if match else (1, 0)
        if first > last:
            raise ScopeError(f"{code}: article entry {entry!r} must be a number or a range such as 51-76")
        numbers.update(range(first, last + 1))
    return frozenset(numbers)


def load_scopes(path: Path | None = None) -> dict[str, Scope]:
    path = path or default_register_path().parent / "regulation_scope.yaml"
    scopes = {}
    for code, raw in yaml.safe_load(path.read_text(encoding="utf-8"))["regulations"].items():
        if set(raw) != KEYS:
            raise ScopeError(f"{code}: needs exactly {', '.join(sorted(KEYS))}")
        if not raw["public_bodies"] or not raw["company_terms"]:
            raise ScopeError(f"{code}: public_bodies and company_terms must not be empty")
        scopes[code] = Scope(tuple(raw["public_bodies"]), article_numbers(raw["articles"], code),
                             tuple(raw["company_terms"]))
    return scopes
