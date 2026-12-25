"""Tests for the gap finder (A-04 step 3): obligation coverage verdicts and framework gaps (419-C5)."""
from __future__ import annotations

from dataclasses import dataclass, replace

import pytest
from grc.assets import load_register
from grc.mapping.controls import load_controls
from grc.mapping.gaps import asset_gaps, control_gaps, find_gaps
from grc.mapping.links import FrameworkSpecific, Link, MappingSet

REGISTER = load_register()
CONTROLS = load_controls(register=REGISTER)


@dataclass(frozen=True)
class Obl:
    obligation_id: str
    regulation: str = "GDPR"
    clause_id: str = "Article 32"
    quote: str = "not used by the gap finder"


def link(oid: str, cid: str, relation: str = "equivalent") -> Link:
    return Link(oid, cid, relation, "rationale is checked in step 2", "q q q", "q q q", "llm")


def verdict(mapping: MappingSet, *oids: str) -> dict[str, tuple[str, tuple[str, ...]]]:
    report = find_gaps(mapping, [Obl(o) for o in oids], CONTROLS, REGISTER)
    return {c.obligation_id: (c.verdict, c.reasons) for c in report.coverage}


@pytest.mark.unit
@pytest.mark.parametrize("links,expected", [
    ([link("O1", "CTL-INC-01")], "met"),                                   # implemented, equivalent
    ([link("O1", "CTL-INC-01", "overlapping")], "met"),
    ([link("O1", "CTL-CRY-01", "partially_overlapping"), link("O1", "CTL-CRY-02")], "met"),  # one full link is enough
    ([link("O1", "CTL-CRY-01", "partially_overlapping")], "partly_met"),
    ([link("O1", "CTL-INC-02")], "partly_met"),                            # planned control
    ([link("O1", "CTL-ACC-02")], "partly_met"),                            # partial control
    ([link("O1", "CTL-GOV-01")], "partly_met"),                            # a general policy alone is not enough
    ([link("O1", "CTL-GOV-01"), link("O1", "CTL-INC-01", "partially_overlapping")], "partly_met"),
    ([link("O1", "CTL-GOV-01"), link("O1", "CTL-INC-01")], "met"),         # a specific control does the work
    ([], "not_reviewed"),
])
def test_obligation_verdicts(links, expected):
    assert verdict(MappingSet(links=links), "O1")["O1"][0] == expected


@pytest.mark.unit
def test_partly_met_says_every_reason():
    mapping = MappingSet(links=[link("O1", "CTL-INC-02", "partially_overlapping"),
                                link("O1", "CTL-DAT-01", "partially_overlapping")])
    assert verdict(mapping, "O1")["O1"] == ("partly_met", (
        "every link is partially_overlapping: part of the obligation has no control",
        "CTL-INC-02 is planned, not implemented", "CTL-DAT-01 is partial, not implemented"))


@pytest.mark.unit
def test_framework_specific_is_not_met_with_its_rationale():
    mapping = MappingSet(specific=[FrameworkSpecific("O1", "No control lets customers ask for erasure.", "llm")])
    assert verdict(mapping, "O1")["O1"] == ("not_met",
                                            ("framework-specific: No control lets customers ask for erasure.",))


@pytest.mark.unit
def test_general_policy_alone_says_why_it_is_not_enough():
    assert verdict(MappingSet(links=[link("O1", "CTL-GOV-01")]), "O1")["O1"] == ("partly_met", (
        "CTL-GOV-01 is a general policy: it cannot meet an obligation alone, a specific control must",))
    assert [c.control_id for c in CONTROLS if c.general] == ["CTL-GOV-01"]


@pytest.mark.unit
def test_a_public_bodys_duty_is_not_applicable_whatever_the_model_said():
    duty = [Obl(o, quote="The Commission shall publish the list") for o in ("O1", "O2", "O3")]
    mapping = MappingSet(links=[link("O1", "CTL-INC-01")],
                         specific=[FrameworkSpecific("O2", "No control does this at all.", "llm")])
    report = find_gaps(mapping, duty, CONTROLS, REGISTER)
    assert [c.verdict for c in report.coverage] == ["not_applicable"] * 3
    assert report.coverage[0].control_ids == ("CTL-INC-01",)  # the link stays visible
    assert report.obligation_gaps() == []                     # not a gap of ours


@pytest.mark.unit
def test_report_lists_only_the_gaps_and_keeps_regulation_and_clause():
    mapping = MappingSet(links=[link("O1", "CTL-INC-01"), link("O2", "CTL-INC-02")])
    report = find_gaps(mapping, [Obl("O1"), Obl("O2", "EG-PDPL", "Article 7"), Obl("O3")], CONTROLS, REGISTER)
    assert [(c.obligation_id, c.regulation, c.clause_id, c.verdict) for c in report.obligation_gaps()] == [
        ("O2", "EG-PDPL", "Article 7", "partly_met"), ("O3", "GDPR", "Article 32", "not_reviewed")]
    assert report.coverage[0].control_ids == ("CTL-INC-01",)


@pytest.mark.unit
def test_real_catalog_asset_gaps_are_the_missing_texts():
    # PDPL and ISO 42001 are not cited yet (no texts), so these are the honest gaps today.
    assert {(g.asset_id, g.framework) for g in asset_gaps(CONTROLS, REGISTER)} == {
        ("AST-SHOP-WEB", "EG-PDPL"), ("AST-MOBILE-API", "EG-PDPL"),
        ("AST-ASSIST-LLM", "EG-PDPL"), ("AST-ASSIST-LLM", "ISO42001")}


@pytest.mark.unit
def test_asset_gap_when_only_unimplemented_controls_cite_the_framework():
    # Make every PCI-DSS control on the WAF "planned": the WAF still needs PCI-DSS.
    planned = [replace(c, status="planned") if "AST-WAF-PROXY" in c.assets and "PCI-DSS" in c.refs else c
               for c in CONTROLS]
    gap = next(g for g in asset_gaps(planned, REGISTER) if (g.asset_id, g.framework) == ("AST-WAF-PROXY", "PCI-DSS"))
    assert gap.reason.startswith("only controls not implemented yet: CTL-ACC-01 (planned)")


@pytest.mark.unit
def test_control_meets_one_framework_but_not_another():
    gaps = {g.control_id: g for g in control_gaps(CONTROLS, REGISTER)}
    # CTL-ACC-02 protects the shop and mobile API (GDPR, EG-PDPL, ISO27001, PCI-DSS); it cites all but PDPL
    assert (gaps["CTL-ACC-02"].cites, gaps["CTL-ACC-02"].missing) == (("GDPR", "ISO27001", "PCI-DSS"), ("EG-PDPL",))
    # CTL-ACC-04 is on the DC only (ISO27001, NIST) and cites both: no gap
    assert "CTL-ACC-04" not in gaps


@pytest.mark.unit
def test_control_citing_none_of_its_assets_frameworks_is_not_a_control_gap():
    odd = replace(next(c for c in CONTROLS if c.control_id == "CTL-ACC-04"), refs={"PCI-DSS": ("8.2.1",)})
    assert control_gaps([odd], REGISTER) == []  # nothing met on its assets, so nothing to compare
