"""Tests for the policy hierarchy (A-09 part 2, SRS M08-03): three tiers, each linked to its parent, kept up to date."""
from __future__ import annotations

import copy

import pytest
import yaml
from grc.governance.policies import OUTPUT, PolicyError, build_hierarchy, load_hierarchy, main, render, repo_root, trace
from grc.mapping.controls import load_controls

CONTROLS = load_controls()
POLICY = yaml.safe_load((repo_root() / "data" / "horusmart" / "policy.yaml").read_text(encoding="utf-8"))


def build_changed(change):
    policy = copy.deepcopy(POLICY)
    change(policy)
    return build_hierarchy(policy, CONTROLS)


@pytest.mark.unit
def test_three_tiers_cover_every_control_once():
    h = load_hierarchy()
    assert h.policy["policy_id"] == "POL-ISMS-01" and not h.draft
    assert len(h.standards) == len({c.control_id.split("-")[1] for c in CONTROLS}) == 13
    assert sorted(s.control.control_id for s in h.sops) == sorted(c.control_id for c in CONTROLS)
    assert {s.parent for s in h.standards} == {"POL-ISMS-01"}
    standard_ids = {s.std_id for s in h.standards}
    assert all(sop.parent in standard_ids for sop in h.sops)
    for std in h.standards:  # every SOP sits under the standard of its own domain
        assert all(sop.parent == std.std_id for sop in h.sops if sop.control.control_id in std.control_ids)


@pytest.mark.unit
def test_trace_goes_from_sop_up_to_the_policy_and_down_to_clauses():
    assert trace(load_hierarchy(), "SOP-ACC-01") == [
        "SOP-ACC-01", "CTL-ACC-01", "STD-ACC", "POL-ISMS-01",
        "ISO27001 A.8.5", "ISO27001 A.5.17", "NIST-SP-800-53 IA-2(1)", "NIST-SP-800-53 IA-5", "PCI-DSS 8.4.1"]


@pytest.mark.unit
def test_sop_template_uses_only_the_control_and_flags_unfinished_ones():
    sops = {s.sop_id: s for s in load_hierarchy().sops}
    done, partial = sops["SOP-ACC-01"], sops["SOP-ACC-02"]
    assert done.steps[0] == f"IT Operations runs the control: {done.control.description}"
    assert done.steps[3].startswith("Report any failure or exception to the CISO, quoting STD-ACC")
    assert len(done.steps) == 4
    assert partial.steps[-1] == "Status is partial: finish the control before relying on this procedure."


@pytest.mark.unit
def test_document_is_draft_until_the_ciso_approves():
    draft = build_changed(lambda p: p.update(approved_by="", approved_on=""))
    assert "Status: **DRAFT, not approved yet**" in render(draft)
    approved = build_changed(lambda p: p.update(approved_by="ciso.owner", approved_on="2026-12-20"))
    assert "Status: **approved by ciso.owner on 2026-12-20**" in render(approved)


@pytest.mark.unit
@pytest.mark.parametrize("change,problem", [
    (lambda p: p["domains"].pop("HR"), "domain HR has controls but no title/principle"),
    (lambda p: p["domains"].update(PHY={"title": "Physical", "principle": "Doors are locked."}),
     "domain PHY is in policy.yaml but no control belongs to it"),
    (lambda p: p["domains"]["ACC"].update(principle=" "), "domain ACC: principle is empty"),
    (lambda p: p.update(purpose=""), "purpose is empty"),
    (lambda p: p.update(commitments=[]), "commitments is empty"),
    (lambda p: p.update(approved_on=""), "approved_by and approved_on must both be set"),
])
def test_policy_that_does_not_fit_the_catalog_is_refused(change, problem):
    with pytest.raises(PolicyError, match=problem):
        build_changed(change)


@pytest.mark.unit
def test_checked_in_document_is_up_to_date():
    # Like scripts/pm/generate.py --check: edit policy.yaml or controls.yaml, then run python -m grc.governance.policies
    assert (repo_root() / OUTPUT).read_text(encoding="utf-8") == render(load_hierarchy())
    assert main(["--check"]) == 0
