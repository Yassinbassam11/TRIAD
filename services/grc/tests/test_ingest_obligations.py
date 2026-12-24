"""Tests for obligation extraction (A-03, SRS M08-02): the LLM proposes, the quote check decides. Fake LLM;
the regulation text is team-written."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import pytest
from grc.ingest.clauses import Clause
from grc.ingest.obligations import (
    MAX_CHARS,
    OBLIGATIONS_SCHEMA,
    extract,
    normalize,
    parts,
    quote_found,
)

ART5 = Clause("Article 5", None, 3, 4,
              "1. The shop shall keep a record of every card pay-\n   ment for five years.\n\n"
              "2. The shop shall not store the card’s security code after the payment.")


@dataclass
class FakeResult:
    data: dict
    model: str = "fake-model"


class FakeLLM:
    def __init__(self, *answers: list[dict]):
        self.answers, self.calls = list(answers), []

    def complete_json(self, **kwargs: Any) -> FakeResult:
        self.calls.append(kwargs)
        return FakeResult({"obligations": self.answers.pop(0) if self.answers else []})


def ob(quote: str, actor: str = "the shop") -> dict:
    return {"quote": quote, "obligation": "Plain restatement of the rule.", "actor": actor}


@pytest.mark.unit
def test_exact_quote_is_kept_with_its_citation():
    result = extract([ART5], "SHOP", FakeLLM([ob("The shop shall not store the card's security code")]))
    [o] = result.obligations
    assert (o.obligation_id, o.regulation, o.clause_id, o.page_start, o.page_end) == (
        "OBL-SHOP-0001", "SHOP", "Article 5", 3, 4)
    assert o.extracted_by == "llm:fake-model" and result.rejected == []


@pytest.mark.unit
@pytest.mark.parametrize("quote", [
    "The shop shall keep a record of every card payment for ten years.",   # one word changed
    "The shop must not store the card's security code",                   # reworded
    "the shop shall not store the card's security code",                  # case differs
    "The shop shall delete all customer data every night.",               # invented
])
def test_quote_not_in_the_text_is_rejected_with_a_reason(quote):
    result = extract([ART5], "SHOP", FakeLLM([ob(quote)]))
    assert result.obligations == []
    assert [(r.clause_id, r.quote, r.reason) for r in result.rejected] == [
        ("Article 5", quote, "quote not found word for word")]


@pytest.mark.unit
def test_typography_is_ignored_but_words_are_not():
    # soft hyphen, word split after a hyphen at a line end, curly quote, extra spaces
    assert quote_found("every card pay-ment for five years", ART5.text)
    assert quote_found("the card's security code", ART5.text)
    assert quote_found("the security code after", "the secu\u00adrity   code\n after")
    assert normalize("data\u00adbase   and\n  more") == "database and more"
    assert not quote_found("every card payment for five years", ART5.text)  # the hyphen is a real character


@pytest.mark.unit
def test_same_obligation_twice_is_kept_once_and_ids_follow_document_order():
    art6 = Clause("Article 6", None, 4, 4, "The shop shall train its staff on card security every year.")
    llm = FakeLLM([ob("The shop shall not store the card's security code")] * 2,
                  [ob("The shop shall train its staff on card security every year.")])
    ids = [(o.obligation_id, o.clause_id) for o in extract([ART5, art6], "SHOP", llm).obligations]
    assert ids == [("OBL-SHOP-0001", "Article 5"), ("OBL-SHOP-0002", "Article 6")]


@pytest.mark.unit
def test_call_uses_schema_local_data_class_and_grc_role():
    llm = FakeLLM([])
    extract([ART5], "SHOP", llm)
    [call] = llm.calls
    assert (call["schema"], call["data_class"], call["role"]) == (OBLIGATIONS_SCHEMA, "lab", "grc")
    assert '"clause": "Article 5"' in call["user"]


@pytest.mark.unit
def test_title_only_clause_is_not_sent_to_the_llm():
    llm = FakeLLM()
    extract([Clause("Chapter II", None, 2, 2, "Principles")], "SHOP", llm)
    assert llm.calls == []


@pytest.mark.unit
def test_long_clause_is_sent_in_parts_and_each_quote_is_checked_against_its_own_part():
    paragraphs = [f"Rule {i}: the shop shall keep log number {i} for one year." + " filler" * 40 for i in range(40)]
    long_text = "\n\n".join(paragraphs)
    pieces = parts(long_text)
    assert len(pieces) > 1 and all(len(p) <= MAX_CHARS for p in pieces)
    assert normalize(" ".join(pieces)) == normalize(long_text)  # nothing lost or added
    # The quote is real, but from part 2: the LLM that saw only part 1 may not cite it.
    later = "Rule 39: the shop shall keep log number 39 for one year."
    result = extract([Clause("Preamble", None, 1, 9, long_text)], "SHOP", FakeLLM([ob(later)]))
    assert result.obligations == [] and len(result.rejected) == 1


@pytest.mark.unit
@pytest.mark.parametrize("code", ["gdpr", "G", "GDPR-2016", "TOO-LONG-CODE-X"])
def test_regulation_code_must_be_short_capitals(code):
    with pytest.raises(ValueError, match="regulation code"):
        extract([ART5], code, FakeLLM())


@pytest.mark.unit
@pytest.mark.parametrize("bad,problem", [
    ({"quote": "shall", "obligation": "x" * 10, "actor": "shop"}, "is too short"),
    ({"quote": "q" * 20, "obligation": "x" * 10, "actor": "shop", "page": 3}, "Additional properties"),
])
def test_schema_rejects_bad_llm_output(bad, problem):
    from jsonschema import Draft202012Validator

    errors = [e.message for e in Draft202012Validator(OBLIGATIONS_SCHEMA).iter_errors({"obligations": [bad]})]
    assert any(problem in e for e in errors)


# --- a part the model cannot answer is skipped and listed; a broken model still stops the run ------------------------

from grc.ingest.obligations import Skipped  # noqa: E402

from triad_common.llm import LLMOutputError, LLMPolicyError, LLMTimeoutError  # noqa: E402

ART6 = Clause("Article 6", None, 5, 5, "The shop shall answer a data request within 30 days of receiving it.")
LONG = Clause("Article 7", None, 6, 7, "\n\n".join(f"Paragraph {i}. " + "The shop shall log access. " * 100
                                                  for i in range(1, 7)))


class FlakyLLM:
    """Answers like FakeLLM, but raises the given error on the calls whose (1-based) numbers are in `fail_on`."""

    def __init__(self, fail_on: set[int], error: Exception, *answers: list[dict]):
        self.fail_on, self.error, self.answers, self.n = fail_on, error, list(answers), 0

    def complete_json(self, **_: Any) -> FakeResult:
        self.n += 1
        if self.n in self.fail_on:
            raise self.error
        return FakeResult({"obligations": self.answers.pop(0) if self.answers else []})


def cut_off() -> LLMOutputError:
    return LLMOutputError("answer too long, cut at max_tokens (possible repetition loop)", "", 2)


@pytest.mark.unit
def test_a_clause_the_model_cannot_answer_is_skipped_and_the_rest_is_kept():
    llm = FlakyLLM({1}, cut_off(), [ob("The shop shall answer a data request within 30 days")])
    result = extract([ART5, ART6], "SHOP", llm)
    assert [o.clause_id for o in result.obligations] == ["Article 6"]
    [skip] = result.skipped
    assert (skip.clause_id, skip.part, skip.chars) == ("Article 5", 1, len(ART5.text))
    assert "repetition loop" in skip.reason and llm.n == 2          # the next clause was still asked


@pytest.mark.unit
def test_only_the_failing_part_of_a_long_clause_is_skipped_and_its_number_is_kept():
    pieces = parts(LONG.text)
    assert len(pieces) >= 3                                        # the clause really is sent in parts
    llm = FlakyLLM({2}, cut_off(), [], [ob("The shop shall log access.")])
    result = extract([LONG], "SHOP", llm)
    assert [(s.clause_id, s.part) for s in result.skipped] == [("Article 7", 2)]
    assert result.skipped[0].chars == len(pieces[1]) and len(result.obligations) == 1


@pytest.mark.unit
def test_a_timeout_is_skipped_too_because_it_is_a_kind_of_bad_answer():
    llm = FlakyLLM({1}, LLMTimeoutError("no answer in time", "", 2))
    assert [s.clause_id for s in extract([ART5, ART6], "SHOP", llm).skipped] == ["Article 5"]


@pytest.mark.unit
def test_if_every_part_fails_the_run_fails_with_the_models_error():
    error = cut_off()
    with pytest.raises(LLMOutputError) as raised:
        extract([ART5, ART6], "SHOP", FlakyLLM({1, 2}, error))
    assert raised.value is error


@pytest.mark.unit
@pytest.mark.parametrize("error", [ConnectionError("model server not reachable"), LLMPolicyError("host not allowed")])
def test_an_error_that_is_not_a_bad_answer_stops_the_run_at_once(error):
    llm = FlakyLLM({1}, error)
    with pytest.raises(type(error)):
        extract([ART5, ART6], "SHOP", llm)
    assert llm.n == 1                                              # nothing after it was asked


@pytest.mark.unit
def test_a_normal_run_skips_nothing():
    assert extract([ART5], "SHOP", FakeLLM([ob("The shop shall not store the card's security code")])).skipped == []


@pytest.mark.unit
def test_skipped_is_a_plain_record_of_the_unread_text():
    assert Skipped("Article 5", 1, 10, "why").__dict__ == {"clause_id": "Article 5", "part": 1, "chars": 10,
                                                           "reason": "why"}
