"""Tests for the HorusMart control catalog (A-04): the real file loads, and each broken rule is refused."""
from __future__ import annotations

import copy

import pytest
import yaml
from grc.assets import load_register
from grc.mapping.controls import CatalogError, clause_problem, default_register_path, load_controls

REGISTER = load_register()
REAL = yaml.safe_load((default_register_path().parent / "controls.yaml").read_text(encoding="utf-8"))


def load_changed(tmp_path, change) -> list:
    data = copy.deepcopy(REAL)
    change(data["controls"][0])  # CTL-ACC-01
    path = tmp_path / "controls.yaml"
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return load_controls(path, REGISTER)


@pytest.mark.unit
def test_real_catalog_loads_and_links_frameworks_through_controls():
    controls = load_controls(register=REGISTER)
    assert len(controls) == len(REAL["controls"]) >= 20
    acc01 = next(c for c in controls if c.control_id == "CTL-ACC-01")
    assert acc01.refs["ISO27001"] == ("A.8.5", "A.5.17") and acc01.refs["PCI-DSS"] == ("8.4.1",)
    # No PDPL or ISO 42001 clause is cited until we have the texts (see the file header).
    assert not any("EG-PDPL" in c.refs or "ISO42001" in c.refs for c in controls)


@pytest.mark.unit
@pytest.mark.parametrize("framework,clause", [
    ("ISO27001", "A.8.34"), ("ISO27001", "A.5.1"), ("NIST-SP-800-53", "IA-2(1)"), ("NIST-SP-800-53", "AC-2"),
    ("PCI-DSS", "8.4.2"), ("PCI-DSS", "12.10.1"), ("GDPR", "Art. 32(1)(a)"), ("GDPR", "Art. 17"),
    ("EG-PDPL", "Art. 7"), ("ISO42001", "A.6.2.4"),
])
def test_good_clause_ids(framework, clause):
    assert clause_problem(framework, clause) is None


@pytest.mark.unit
@pytest.mark.parametrize("framework,clause,problem", [
    ("ISO27001", "A.8.35", "does not exist"), ("ISO27001", "A.6.9", "does not exist"),
    ("ISO27001", "A.9.1", "wrong format"), ("ISO27001", "8.5", "wrong format"),
    ("NIST-SP-800-53", "IA2", "wrong format"), ("PCI-DSS", "13.1", "no requirement"),
    ("PCI-DSS", "8", "wrong format"), ("GDPR", "Art. 0", "no article"), ("GDPR", "Article 32", "wrong format"),
    ("GDPR", "Art.32", "wrong format"), ("GDPR", "Art. 32a", "wrong format"),
    ("GDPR", "Art. 32(1)(a) x", "wrong format"),
])
def test_bad_clause_ids(framework, clause, problem):
    assert problem in clause_problem(framework, clause)


@pytest.mark.unit
@pytest.mark.parametrize("change,problem", [
    (lambda c: c.update(control_id="ACC-01"), "must look like CTL-ACC-01"),
    (lambda c: c.update(name=" "), "name is empty"),
    (lambda c: c.update(description="MFA."), "description must be"),
    (lambda c: c.update(description="x" * 201), "description must be"),
    (lambda c: c.update(type="deterrent"), "type 'deterrent'"),
    (lambda c: c.update(status="done"), "status 'done'"),
    (lambda c: c.update(general="yes"), "general must be true or false"),
    (lambda c: c.update(assets=[]), "assets is empty"),
    (lambda c: c.update(assets=["AST-GHOST"]), "AST-GHOST is not in the asset register"),
    (lambda c: c.update(assets=["AST-DC01", "AST-DC01"]), "listed twice"),
    (lambda c: c.update(refs={}), "refs is empty"),
    (lambda c: c["refs"].update(HIPAA=["164.312"]), "unknown framework 'HIPAA'"),
    (lambda c: c["refs"].update(GDPR=[]), "GDPR has no clauses"),
    (lambda c: c["refs"].update(ISO27001=["A.8.5", "A.8.5"]), "ISO27001: a clause is listed twice"),
    (lambda c: c["refs"].update(ISO27001=["A.8.99"]), "A.8.99 does not exist"),
])
def test_broken_control_is_refused(tmp_path, change, problem):
    with pytest.raises(CatalogError, match=problem.replace("(", r"\(").replace(")", r"\)")):
        load_changed(tmp_path, change)


@pytest.mark.unit
def test_duplicate_control_id_and_all_problems_reported_at_once(tmp_path):
    data = copy.deepcopy(REAL)
    data["controls"][1]["control_id"] = "CTL-ACC-01"
    data["controls"][2]["status"] = "done"
    path = tmp_path / "controls.yaml"
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    with pytest.raises(CatalogError) as error:
        load_controls(path, REGISTER)
    assert "CTL-ACC-01: control_id is used twice" in str(error.value)
    assert "CTL-ACC-03: status 'done'" in str(error.value)
