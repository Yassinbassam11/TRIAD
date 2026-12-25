"""Tests for the scope rule (A-04): is an obligation HorusMart's duty or a public body's?"""
from __future__ import annotations

from dataclasses import dataclass

import pytest
from grc.mapping.scope import ScopeError, load_scopes, out_of_scope

pytestmark = pytest.mark.unit
SCOPES = load_scopes()


@dataclass(frozen=True)
class Obl:
    quote: str
    clause_id: str = "Article 40"  # not in the article list, so only the words decide
    regulation: str = "GDPR"
    obligation_id: str = "O1"


@pytest.mark.parametrize("quote", [
    "The Commission shall publish the list",
    "Each Member State shall notify its rules",
    "the Commission and supervisory authorities shall take steps",
    "The Board shall, where appropriate, consult interested parties",
    "The Board, where appropriate, shall consult interested parties",
    "On urgent grounds, the Commission shall adopt an act",
    "The competent supervisory\nauthority shall approve the rules",
    "the supervisory authority which received the complaint shall handle it",
])
def test_a_public_body_as_subject_is_not_our_duty(quote):
    assert out_of_scope(Obl(quote), SCOPES) == "the obligation tells a public body what to do, not a company"


@pytest.mark.parametrize("quote", [
    "The controller shall cooperate with the supervisory authority",
    "Where the Commission has decided, the controller shall stop the transfer",
    "The supervisory authority and the controller shall agree on a date",
    "Supervisory authorities or any other person shall keep the data secret",
    "The supervisory authority shall be informed without undue delay",      # by whom? maybe by us
    "The supervisory authority shall be promptly notified of the breach",
    "The supervisory authority of the place where the controller works shall act",
    "The supervisory authority of the State and the certificate holder shall agree on a date",
    "Commission decisions shall be respected",
    "Where asked by the Board, personal data shall stay in the Union",
    "Personal data shall be accurate",
    "to cooperate with the supervisory authority",                         # no shall/should/must/may
])
def test_every_doubt_keeps_the_obligation_in_scope(quote):
    assert out_of_scope(Obl(quote), SCOPES) is None


@pytest.mark.parametrize("clause,expected", [
    ("Article 50", True), ("Article 51", True), ("Article 76", True), ("Article 98", True),
    ("Article 49", False), ("Article 77", False), ("Article 5", False), ("Preamble", False)])
def test_article_list_catches_sentences_without_a_clear_subject(clause, expected):
    reason = out_of_scope(Obl("The report shall be made public", clause), SCOPES)
    assert (reason == f"{clause} only addresses public bodies (regulation_scope.yaml)") is expected


def test_a_company_duty_in_a_listed_article_stays():
    assert out_of_scope(Obl("Each controller shall answer the request", "Article 58"), SCOPES) is None


def test_an_unlisted_law_is_never_out_of_scope():
    assert out_of_scope(Obl("The Commission shall publish the list", "Article 60", "EG-PDPL"), SCOPES) is None


@pytest.mark.parametrize("body,message", [
    ("{public_bodies: [Board], articles: [9-5], company_terms: [controller]}", "must be a number or a range"),
    ("{public_bodies: [Board], articles: [x], company_terms: [controller]}", "must be a number or a range"),
    ("{public_bodies: [Board], articles: []}", "needs exactly"),
    ("{public_bodies: [], articles: [], company_terms: [controller]}", "must not be empty"),
    ("{public_bodies: [Board], articles: [], company_terms: []}", "must not be empty"),
])
def test_a_bad_scope_file_is_refused(tmp_path, body, message):
    path = tmp_path / "scope.yaml"
    path.write_text(f"regulations:\n  LAW: {body}\n", encoding="utf-8")
    with pytest.raises(ScopeError, match=message):
        load_scopes(path)
