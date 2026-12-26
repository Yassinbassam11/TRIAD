"""scripts/full_loop.py: what Red may attack, who chooses, and that only a typed yes approves. No Docker, no traffic."""

import copy
import dataclasses
import importlib.util
import json
from contextlib import nullcontext
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("httpx")  # from services/red/requirements.txt
pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("full_loop", ROOT / "scripts" / "full_loop.py")
loop = importlib.util.module_from_spec(spec)
spec.loader.exec_module(loop)

SHOP = {"asset_id": "AST-SHOP-WEB", "hostname": "juice-shop", "ip_or_url": "http://127.0.0.1:8080",
        "criticality_tier": 1, "protected": False, "applicable_standards": ["PCI-DSS"]}


def ids(*profiles, up=lambda url: True):
    return [t.asset_id for t in loop.allowed_targets(list(profiles), up=up)]


def test_the_target_and_its_address_come_from_grc():
    target, = loop.allowed_targets([SHOP | {"ip_or_url": "http://127.0.0.1:9999"}], up=lambda url: True)
    assert (target.asset_id, target.ip_or_url) == ("AST-SHOP-WEB", "http://127.0.0.1:9999")


@pytest.mark.parametrize("change", [
    {"protected": True},
    {"ip_or_url": "http://8.8.8.8/"},                # outside Red's hard-coded allowlist
    {"ip_or_url": "10.10.20.30"},                    # a server, not a web address
])
def test_red_may_not_attack(change):
    assert ids(SHOP | change) == []


def test_missing_protected_field_counts_as_protected():
    assert ids({k: v for k, v in SHOP.items() if k != "protected"}) == []


def test_a_stopped_target_is_skipped():
    assert ids(SHOP, up=lambda url: False) == []


class Model:
    """Answers with the given actions in order, like the planner's LLM client."""

    def __init__(self, *choices):
        self.choices, self.offered = list(choices), []

    def complete_json(self, *, schema, **_):
        self.offered.append(schema["properties"]["action"]["enum"])
        choice = self.choices.pop(0)
        if isinstance(choice, Exception):
            raise choice
        target = schema["properties"]["target_id"]["enum"][0]
        return SimpleNamespace(data={"action": choice, "target_id": target, "reasoning": "test"})


def run_attacks(model, results, *more):
    actions = {name: dataclasses.replace(action, run=lambda http, url, name=name: results.get(name))
               for name, action in loop.default_actions().items()}
    targets = loop.allowed_targets([SHOP, *more], up=lambda url: True)
    http = lambda run_id: nullcontext(SimpleNamespace(headers={}))  # noqa: E731
    return loop.attacks("EXR-20261226-TEST1", targets, model, actions=actions, http_factory=http)


def test_the_ai_chooses_and_a_used_attack_is_not_offered_again():
    model = Model("check_cors", loop.SQLI)
    steps = run_attacks(model, {loop.SQLI: "proven"})
    assert [(action, found) for _, action, found in (next(steps), next(steps))] == [("check_cors", None),
                                                                                    (loop.SQLI, "proven")]
    assert "check_cors" in model.offered[0] and "check_cors" not in model.offered[1]


def test_the_next_target_gets_all_attacks_again():
    model = Model(*loop.default_actions(), loop.SQLI)
    second = SHOP | {"asset_id": "AST-SECOND", "criticality_tier": 2}
    steps = run_attacks(model, {}, second)
    assert [next(steps)[0].asset_id for _ in range(6)] == ["AST-SHOP-WEB"] * 5 + ["AST-SECOND"]
    assert len(model.offered[5]) == 5


def test_an_attack_that_is_not_in_the_list_stops_the_run():
    with pytest.raises(SystemExit):
        next(run_attacks(Model("rm_rf"), {}))


def test_ai_down_code_chooses_and_says_so(capsys):
    steps = list(run_attacks(Model(loop.LLMError("down")), {loop.SQLI: "proven"}))
    assert [(action, found) for _, action, found in steps] == [(loop.SQLI, "proven")]
    assert "NO AI" in capsys.readouterr().out


@pytest.mark.parametrize("cwe, oracle, ok", [
    ("CWE-89", "boolean_diff", True), ("CWE-89", "error_based", False), ("CWE-1021", "boolean_diff", False)])
def test_only_what_the_virtual_patch_supports_goes_to_approval(cwe, oracle, ok):
    assert loop.can_patch({"cwe_id": cwe, "verified_poc": {"oracle": oracle}}) is ok


@pytest.mark.parametrize("typed, ok", [("yes", True), (" YES ", True), ("no", False), ("", False), ("y", False)])
def test_only_a_typed_yes_approves(monkeypatch, typed, ok):
    monkeypatch.setattr("builtins.input", lambda prompt: typed)
    assert loop.approved("AST-SHOP-WEB", 1, "s.analyst") is ok


def test_no_keyboard_is_a_no(monkeypatch):
    def closed(prompt):
        raise EOFError
    monkeypatch.setattr("builtins.input", closed)
    assert loop.approved("AST-SHOP-WEB", 1, "s.analyst") is False


RUN = "EXR-20261226-TEST1"
FINDING = {"finding_id": "FND-1", "exercise_run_id": RUN}
ALERT = {"detection_id": "DET-1", "exercise_run_id": RUN}
INCIDENT = {"incident_id": "INC-1", "exercise_run_id": RUN, "related_finding_ids": ["FND-1"], "status": "contained",
            "containment_action": "virtual_patch"}
GRAPH = {"exercise_run_id": RUN,
         "nodes": [{"id": "RU-1", "kind": "risk_update"}, {"id": "RU-2", "kind": "risk_update"}],
         "links": [{"from": "CON-1", "to": "INC-1", "relation": "contains"},
                   {"from": "RU-1", "to": "FND-1", "relation": "caused_by"},
                   {"from": "RU-2", "to": "INC-1", "relation": "caused_by"}]}


def wrong(finding=FINDING, alert=ALERT, incident=INCIDENT, graph=GRAPH):
    return [record for record, _, ok in loop.same_run(RUN, finding, alert, incident, graph) if not ok]


def test_all_five_records_belong_to_the_run():
    assert wrong() == []


def test_a_record_of_another_run_is_found():
    other = {"exercise_run_id": "EXR-20261226-OTHER"}
    assert wrong(finding=FINDING | other) == ["finding"]
    assert wrong(alert=ALERT | other) == ["alert"]
    assert wrong(incident=INCIDENT | other) == ["incident"]
    assert wrong(incident=INCIDENT | {"related_finding_ids": []}) == ["incident"]
    assert wrong(incident=INCIDENT | {"status": "open"}) == ["containment"]


def test_a_risk_update_must_come_from_this_incident():
    missing, foreign = copy.deepcopy(GRAPH), copy.deepcopy(GRAPH)
    del missing["links"][2]
    foreign["links"][1]["to"] = "FND-OTHER"
    assert wrong(graph=missing) == wrong(graph=foreign) == ["risk update"]


@pytest.mark.parametrize("age, wait", [(None, 0), (10.2, 55), (64.9, 1), (65, 0), (4000, 0)])
def test_it_waits_until_blues_rule_can_fire_again(age, wait):
    assert loop.quiet_seconds(age) == wait


ASSETS = json.loads((ROOT / "contracts/examples/valid/asset_profiles.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("now, change, problem", [
    ("2026-12-15T20:59:59+00:00", {}, None),
    ("2026-12-15T21:00:00+00:00", {}, "stale"),
    ("2026-12-15T10:00:00+00:00", {"valid_until": None}, "breaks the contract"),
    ("2026-12-15T10:00:00+00:00", {"profiles": [{"asset_id": "AST-SHOP-WEB"}]}, "breaks the contract"),
])
def test_a_stale_or_broken_asset_list_is_refused(now, change, problem):
    found = loop.asset_problem(ASSETS | change, datetime.fromisoformat(now))
    assert found is None if problem is None else problem in found


def test_an_asset_list_without_valid_until_or_that_is_no_object_is_refused():
    now = datetime.fromisoformat("2026-12-15T10:00:00+00:00")
    assert loop.asset_problem({k: v for k, v in ASSETS.items() if k != "valid_until"}, now)
    assert loop.asset_problem(["not", "an", "object"], now)
