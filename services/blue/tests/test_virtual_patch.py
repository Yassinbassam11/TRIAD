"""O-07: a virtual patch from a Red finding. Rule text, refusals, the verdict, and apply / roll back with a fake
proxy. The real run against ModSecurity is in docs/evidence/blue/."""

import importlib.util
import json
from pathlib import Path

import pytest
from blue.soar.virtual_patch import CannotPatch, answer, patch_for, poc_works, problems, replay_plan
from red.adapters.http import HttpResult
from red.domains.web import sqli_blind
from red.report.finding_json import build_finding
from red.verify.export_gate import keep

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("virtual_patch_cli", ROOT / "scripts" / "lab" / "virtual_patch.py")
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)
RUN = "EXR-20261222-O07A"
WORKS, NO = "200 {authentication}", "401"
BEFORE = {"poc": [WORKS, NO], "normal": [NO, NO, "200"], "variants": [WORKS, WORKS, "200", WORKS]}
AFTER = {"poc": ["403", "403"], "normal": [NO, NO, "200"], "variants": ["403"] * 4}


def red_finding(**change) -> dict:
    """Built by Red's own code, so a change of Red's PoC format breaks this test and not the demo."""
    def reply(status, text):
        return HttpResult(status=status, headers={}, text=text, url="http://127.0.0.1:8080/", elapsed_ms=1.0)

    verdict, proof = sqli_blind.judge_login(reply(200, '{"authentication": {}}'), reply(401, "Invalid"))
    found = keep(sqli_blind._candidate("http://127.0.0.1:8080/rest/user/login"), verdict, proof)
    return build_finding(found, finding_id=f"FND-{RUN}-001", exercise_run_id=RUN, target_asset="AST-SHOP-WEB") | change


# ---- the rule
def test_the_rule_blocks_only_the_method_path_and_field_of_the_poc():
    patch = patch_for(red_finding(), "s.analyst")
    rule = patch.rule()
    assert (patch.port, patch.path, patch.field) == (8080, "/rest/user/login", "email")
    assert patch.attack == {"email": "' OR 1=1--", "password": "x"}
    assert 'REQUEST_METHOD "@streq POST"' in rule and "@rx ^/rest/user/login/*$" in rule
    assert 'ARGS:json.email|ARGS:email "@detectSQLi"' in rule and "approved by s.analyst" in rule
    # Blocking is switched on in the last condition only, so all other traffic stays in DetectionOnly.
    assert rule.count("ctl:ruleEngine=On") == 1 and rule.rstrip().endswith('ctl:ruleEngine=On"')
    assert patch.rule_id >= 9_500_000 and patch.rule_id == patch_for(red_finding(), "a.admin").rule_id


@pytest.mark.parametrize("change, why", [
    ({"exploit_status": "unverified"}, "verified"),
    ({"cwe_id": "CWE-639"}, "CWE-639 is not supported"),
    ({"target_asset": "AST-DC01"}, "no known port"),
    ({"finding_id": 'FND-1"\nSecRuleEngine Off'}, "finding_id"),
    ({"verified_poc": "curl ..."}, "boolean_diff")])
def test_findings_that_cannot_be_patched_are_refused(change, why):
    with pytest.raises(CannotPatch, match=why):
        patch_for(red_finding(**change), "s.analyst")


@pytest.mark.parametrize("change, why", [
    ({"path": '/login" "id:1,phase:1,allow'}, "plain path"), ({"path": "/login\nSecRuleEngine Off"}, "plain path"),
    ({"json": None}, "no request bodies"), ({"method": "GET"}, "POST"),
    ({"json": {'email" "id:1': "x", "password": "x"}}, "exactly one plain field")])
def test_a_poc_cannot_write_into_the_waf_configuration(change, why):
    finding = red_finding()
    for request in finding["verified_poc"]["requests"]:
        request.update(change)
    with pytest.raises(CannotPatch, match=why):
        patch_for(finding, "s.analyst")


@pytest.mark.parametrize("name", ["", "S Analyst", "x\nSecRuleEngine Off"])
def test_an_approver_is_required(name):
    with pytest.raises(CannotPatch, match="approver"):
        patch_for(red_finding(), name)


# ---- the verdict
def test_a_home_page_with_status_200_is_not_a_working_attack():
    assert answer(200, '{"authentication": {"token": "t"}}') == WORKS
    assert answer(200, "<html>shop</html>") == "200" and answer(403, "<html>403</html>") == "403"
    assert answer(200, "[1]") == "200"


def test_the_verdict():
    assert poc_works(BEFORE) and not poc_works(AFTER) and not poc_works({"poc": [NO, NO]})
    assert problems(BEFORE, AFTER, 2) == []
    assert "not blocked" in problems(BEFORE, AFTER | {"poc": [WORKS, "403"]}, 1)[0]
    assert "something else" in problems(BEFORE, AFTER, 0)[0]                # a 403, but not from this rule
    assert "normal use changed" in problems(BEFORE, AFTER | {"normal": ["403", NO, "200"]}, 2)[0]
    assert "variant" in problems(BEFORE, AFTER | {"variants": ["403", WORKS, "403", "403"]}, 2)[0]


def test_the_plan_replays_reds_requests_unchanged():
    finding = red_finding()
    plan = replay_plan(patch_for(finding, "s.analyst"))
    assert [r["json"] for r in plan["poc"]] == [r["json"] for r in finding["verified_poc"]["requests"]]
    assert {group: len(requests) for group, requests in plan.items()} == {g: len(a) for g, a in BEFORE.items()}


# ---- the flow
class Lab:
    """Fake proxy: answers depend on whether the rule file is there, like the real one after a reload."""

    def __init__(self, folder: Path, after: dict, reload_fails: bool = False, crs_blocked: bool = False):
        self.folder, self.after, self.reload_fails, self.run_id = folder, after, reload_fails, ""
        self.crs_blocked = crs_blocked

    def rules(self) -> list[Path]:
        return list(self.folder.glob("VP-*.conf"))

    def in_proxy(self, *command: str) -> str:
        if command[:2] == ("nginx", "-t") and self.reload_fails and self.rules():
            raise cli.LabError("bad rule")
        if command[0] != "tail":
            return ""
        patch = patch_for(red_finding(), "s.analyst")
        entry = {"transaction": {
            "time_stamp": "Tue Dec 22 15:00:00 2026", "client_ip": "172.30.0.1", "client_port": 5, "host_port": 8080,
            "is_interrupted": True, "request": {"method": "POST", "uri": patch.path,
                                                "headers": {"X-Exercise-Run-ID": self.run_id}},
            "messages": [{"message": "TRIAD virtual patch", "details": {"ruleId": str(patch.rule_id + 1),
                                                                        "severity": "2", "tags": ["attack-sqli"]}}]}}
        if self.crs_blocked:
            entry["transaction"]["messages"].append({"message": "Anomaly score", "details": {"ruleId": "949110"}})
        other = json.loads(json.dumps(entry).replace(self.run_id, "EXR-20261222-OTHER"))
        return "\n".join(json.dumps(e | {"n": n}) for n, e in enumerate((entry, entry, other)))

    def send_all(self, patch, run_id: str) -> dict:
        self.run_id = run_id
        return self.after if self.rules() else BEFORE


@pytest.fixture
def run(tmp_path, monkeypatch, capsys):
    folder = tmp_path / "virtual-patches"
    folder.mkdir()
    finding = tmp_path / "finding.json"
    finding.write_text(json.dumps(red_finding()), encoding="utf-8")

    def start(action="apply", **lab):
        fake = Lab(folder, **({"after": AFTER} | lab))
        monkeypatch.setattr(cli, "PATCHES", folder)
        monkeypatch.setattr(cli, "in_proxy", fake.in_proxy)
        monkeypatch.setattr(cli, "send_all", fake.send_all)
        monkeypatch.setattr(cli.time, "sleep", lambda s: None)
        code = cli.main([action, str(finding), "--approved-by", "s.analyst", "--out", str(tmp_path / "out")])
        files = list((tmp_path / "out").glob("*.json"))
        return code, fake.rules(), json.loads(files[0].read_text(encoding="utf-8")) if files else None

    return start


def test_a_valid_patch_stays_and_the_result_fits_the_incident_contract(run):
    code, rules, result = run()
    assert code == 0 and len(rules) == 1 and result["validated"] and not result["rolled_back"]
    assert result["virtual_patch_validation"] == {"finding_id": f"FND-{RUN}-001", "poc_blocked": True,
                                                  "evidence_refs": [f"VP-FND-{RUN}-001.json"]}
    assert len(result["waf_events"]) == 2                                  # the other run's block is not counted
    assert run("remove")[:2] == (0, [])


@pytest.mark.parametrize("after", [AFTER | {"poc": [WORKS, NO]}, AFTER | {"normal": ["403", NO, "200"]}])
def test_a_patch_that_fails_is_removed_and_reported(run, after):
    code, rules, result = run(after=after)
    assert code == 1 and rules == [] and result["rolled_back"] and result["problems"]


def test_a_block_by_the_rule_set_does_not_count_for_the_patch(run):
    """Found on the real proxy: a patch that only logs switched blocking on, and the CRS blocked the PoC."""
    code, rules, result = run(crs_blocked=True)
    assert code == 1 and rules == [] and "something else" in result["problems"][0]
    assert result["virtual_patch_validation"]["poc_blocked"] is False


def test_a_rule_the_proxy_refuses_is_removed(run):
    code, rules, result = run(reload_fails=True)
    assert code == 2 and rules == [] and result is None
