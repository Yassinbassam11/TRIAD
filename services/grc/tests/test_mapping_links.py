"""Tests for mapping links (A-04 step 2): each proposal is accepted or refused with a reason, many-to-many.

The obligations use real GDPR wording (Regulation (EU) 2016/679, public text), copied from the official PDF.
"""
from __future__ import annotations

from dataclasses import dataclass, replace

import pytest
from grc.assets import load_register
from grc.mapping.controls import load_controls
from grc.mapping.links import FrameworkSpecific, Link, check_links


@dataclass(frozen=True)
class Obl:  # same fields as grc.ingest.obligations.Obligation (A-03) that the mapping reads
    obligation_id: str
    regulation: str
    clause_id: str
    quote: str


OBLIGATIONS = [
    Obl("OBL-GDPR-0001", "GDPR", "Article 32", "the controller and the processor shall implement appropriate "
        "technical and organisational measures to ensure a level of security appropriate to the risk, including "
        "inter alia as appropriate: (a) the pseudonymisation and encryption of personal data;"),
    Obl("OBL-GDPR-0002", "GDPR", "Article 33", "the controller shall without undue delay and, where feasible, not "
        "later than 72 hours after having become aware of it, notify the personal data breach to the supervisory "
        "authority competent in accordance with Article 55"),
    Obl("OBL-GDPR-0003", "GDPR", "Article 17", "The data subject shall have the right to obtain from the controller "
        "the erasure of personal data concerning him or her without undue delay"),
]
CONTROLS = load_controls(register=load_register())

ENCRYPT = Link("OBL-GDPR-0001", "CTL-CRY-01", "partially_overlapping",
               "TLS protects personal data in transit, but the article also asks for encryption at rest.",
               "the pseudonymisation and encryption of personal data", "All customer and admin traffic uses TLS 1.2",
               "llm")
ENCRYPT_REST = Link("OBL-GDPR-0001", "CTL-CRY-02", "partially_overlapping",
                    "Stored card numbers are encrypted, which covers part of encryption at rest for personal data.",
                    "encryption of personal data", "Stored card numbers are tokenised or encrypted", "llm")
BREACH = Link("OBL-GDPR-0002", "CTL-INC-02", "equivalent",
              "The control is the breach notification duty itself, including the legal deadline.",
              "not later than 72 hours after having become aware of it",
              "reported to the regulator and, when needed, to the people affected, within the legal deadline", "llm")


def reasons(result) -> list[str]:
    return [r.reason for r in result.rejected]


@pytest.mark.unit
def test_good_links_are_accepted_many_to_many():
    # one obligation -> two controls; CTL-INC-02 could also serve other regulations' breach duties
    result = check_links([ENCRYPT, ENCRYPT_REST, BREACH], OBLIGATIONS, CONTROLS)
    assert result.links == [ENCRYPT, ENCRYPT_REST, BREACH] and result.rejected == []
    assert {k.status for k in result.links} == {"proposed"}  # a human approves later


@pytest.mark.unit
def test_whitespace_in_quotes_does_not_matter():
    spaced = replace(ENCRYPT, obligation_quote="the  pseudonymisation and\nencryption of personal data")
    assert check_links([spaced], OBLIGATIONS, CONTROLS).links == [spaced]


@pytest.mark.unit
@pytest.mark.parametrize("change,reason", [
    ({"obligation_id": "OBL-GDPR-0999"}, "unknown obligation OBL-GDPR-0999"),
    ({"control_id": "CTL-XYZ-01"}, "unknown control CTL-XYZ-01"),
    ({"relation": "framework_specific"}, "relation 'framework_specific' must be one of"),
    ({"relation": "similar"}, "relation 'similar' must be one of"),
    ({"provenance": "embedding"}, "provenance 'embedding'"),
    ({"obligation_quote": "the encryption and pseudonymisation of personal data"}, "obligation_quote is not copied"),
    ({"obligation_quote": "encryption"}, "obligation_quote is not copied"),          # one word
    ({"obligation_quote": "personal data;"}, "obligation_quote is not copied"),      # two words
    ({"control_quote": "All customer traffic is encrypted"}, "control_quote is not copied"),
    ({"control_quote": "TLS"}, "control_quote is not copied"),
    ({"rationale": "Same thing."}, "rationale must be 20-600"),
    ({"rationale": "x" * 601}, "rationale must be 20-600"),
    ({"rationale": "the pseudonymisation and encryption of personal data"}, "rationale only repeats a quote"),
])
def test_broken_link_is_refused_with_its_reason(change, reason):
    result = check_links([replace(ENCRYPT, **change)], OBLIGATIONS, CONTROLS)
    assert result.links == [] and len(result.rejected) == 1
    assert reason in result.rejected[0].reason


@pytest.mark.unit
def test_quote_is_case_sensitive():
    assert check_links([replace(ENCRYPT, obligation_quote="The Pseudonymisation and encryption of personal data")],
                       OBLIGATIONS, CONTROLS).rejected


@pytest.mark.unit
def test_same_pair_twice_keeps_the_first():
    result = check_links([BREACH, replace(BREACH, relation="overlapping")], OBLIGATIONS, CONTROLS)
    assert result.links == [BREACH]
    assert reasons(result) == ["OBL-GDPR-0002 -> CTL-INC-02 is already linked"]


@pytest.mark.unit
def test_framework_specific_obligation():
    gap = FrameworkSpecific("OBL-GDPR-0003", "No HorusMart control lets a customer ask for erasure on request.", "llm")
    result = check_links([gap], OBLIGATIONS, CONTROLS)
    assert result.specific == [gap] and result.links == []


@pytest.mark.unit
def test_obligation_is_linked_or_framework_specific_never_both():
    gap = FrameworkSpecific("OBL-GDPR-0002", "No HorusMart control covers breach notification at all.", "llm")
    linked_first = check_links([BREACH, gap], OBLIGATIONS, CONTROLS)
    assert linked_first.links == [BREACH] and linked_first.specific == []
    assert "already has a link or is already framework-specific" in reasons(linked_first)[0]
    specific_first = check_links([gap, BREACH], OBLIGATIONS, CONTROLS)
    assert specific_first.specific == [gap] and specific_first.links == []
    assert reasons(specific_first) == ["OBL-GDPR-0002 is already marked framework-specific"]


@pytest.mark.unit
@pytest.mark.parametrize("gap,reason", [
    (FrameworkSpecific("OBL-GDPR-0999", "No control covers this obligation anywhere.", "llm"), "unknown obligation"),
    (FrameworkSpecific("OBL-GDPR-0003", "None.", "llm"), "rationale must be"),
    (FrameworkSpecific("OBL-GDPR-0003", "No control covers this obligation anywhere.", "guess"), "provenance 'guess'"),
])
def test_bad_framework_specific_is_refused(gap, reason):
    result = check_links([gap], OBLIGATIONS, CONTROLS)
    assert result.specific == [] and reason in reasons(result)[0]
