"""Tests for POST /internal/v1/optimizer and `python -m grc.optimizer` (G-07, PR 4).

Fixture: tests/data/safeguards_fixture.yaml.

By hand (see test_optimizer_explain.py): at a budget of 150,000 the best set is SG-01 + SG-03 + SG-05, cost 150,000,
29 points; at 100,000 it is SG-02 + SG-03 + SG-05, cost 95,000, 19 points.
"""
from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
from grc.api.app import create_app  # noqa: E402
from grc.optimizer.__main__ import main  # noqa: E402

pytestmark = pytest.mark.unit
URL = "/internal/v1/optimizer"
FIXTURE = Path(__file__).parent / "data" / "safeguards_fixture.yaml"
KEY = {"X-TRIAD-Key": "test-grc-key"}
CISO = KEY | {"X-TRIAD-User": "c.owner", "X-TRIAD-Role": "ciso"}


@pytest.fixture
def client(monkeypatch) -> TestClient:
    monkeypatch.setenv("GRC_API_KEY", "test-grc-key")
    monkeypatch.setenv("GRC_SAFEGUARDS_PATH", str(FIXTURE))
    return TestClient(create_app())


def test_only_the_console_may_call(client):
    assert client.post(URL, json={"budget_egp": 1000}).status_code == 401
    assert client.post(URL, json={"budget_egp": 1000}, headers={"X-TRIAD-Key": "test-red-key"}).status_code == 403
    assert client.post(URL, json={"budget_egp": 1000}, headers=KEY).status_code == 401   # key but no user / role


def test_plan_and_reasons_for_a_budget(client):
    body = client.post(URL, json={"budget_egp": 150_000}, headers=CISO).json()
    assert body["method"] == "iso27005_nist80030" and body["before"] == "estimate"
    assert [c["safeguard_id"] for c in body["chosen"]] == ["SG-01", "SG-03", "SG-05"]
    assert (body["total_cost_egp"], body["budget_left_egp"], body["total_reduction"]) == (150_000, 0, 29)
    assert body["points_per_100k"] == round(29 / 150_000 * 100_000, 2)
    sg1 = body["chosen"][0]
    assert (sg1["score_before"], sg1["score_after"], sg1["reduction"], sg1["points_per_100k"]) == (20, 5, 15, 18.75)
    assert len(body["reasons"]) == 6 and "sweep" not in body                # one reason per safeguard
    assert {r["safeguard_id"]: r["kind"] for r in body["reasons"]}["SG-04"] == "better_use"
    assert body["warnings"] == ["SG-06: likelihood_after 3 does not lower the estimate 3: reduction will be 0"]


def test_changing_the_budget_changes_the_set(client):
    chosen = {b: [c["safeguard_id"] for c in client.post(URL, json={"budget_egp": b}, headers=CISO).json()["chosen"]]
              for b in (0, 100_000, 150_000)}
    assert chosen == {0: [], 100_000: ["SG-02", "SG-03", "SG-05"], 150_000: ["SG-01", "SG-03", "SG-05"]}


def test_sweep_flag_adds_the_rows(client):
    body = client.post(URL, json={"budget_egp": 150_000, "sweep": True}, headers=CISO).json()
    budgets = [r["budget_egp"] for r in body["sweep"]]
    assert budgets[0] == 0 and budgets[-1] == 275_000 and len(budgets) == 14
    assert body["sweep"][0]["chosen"] == [] and body["change_budgets"]


def test_method_can_be_chosen_and_is_checked(client):
    ok = client.post(URL, json={"budget_egp": 150_000, "method": "octave_allegro"}, headers=CISO).json()
    assert ok["method"] == "octave_allegro" and ok["chosen"] == []          # Octave ignores likelihood: nothing helps
    bad = client.post(URL, json={"budget_egp": 150_000, "method": "nope"}, headers=CISO)
    assert bad.status_code == 422 and "unknown risk method" in bad.json()["detail"]


def test_before_live_uses_the_residual(client):
    # A verified Red finding would raise residual to 5; with no events yet live = estimate, so the plan is the same.
    estimate = client.post(URL, json={"budget_egp": 150_000}, headers=CISO).json()
    live = client.post(URL, json={"budget_egp": 150_000, "before": "live"}, headers=CISO).json()
    assert live["before"] == "live" and live["chosen"] == estimate["chosen"]
    state = client.app.state.live.state                                      # as if Red verified the SQL injection
    state["RSK-SHOP-WEB-001"] = replace(state["RSK-SHOP-WEB-001"], residual=5)
    raised = client.post(URL, json={"budget_egp": 150_000, "before": "live"}, headers=CISO).json()
    assert raised["chosen"][0]["score_before"] == 25 and raised["chosen"][0]["reduction"] == 20


@pytest.mark.parametrize("body", [{"budget_egp": -1}, {"budget_egp": 1.5}, {"budget_egp": "100"}, {"budget_egp": True},
                                  {}, {"budget_egp": 10, "before": "tomorrow"}])
def test_bad_body_is_422(client, body):
    assert client.post(URL, json=body, headers=CISO).status_code == 422


def test_missing_safeguards_file_is_a_clear_503(monkeypatch, tmp_path):
    monkeypatch.setenv("GRC_API_KEY", "test-grc-key")
    monkeypatch.setenv("GRC_SAFEGUARDS_PATH", str(tmp_path / "safeguards.yaml"))
    answer = TestClient(create_app()).post(URL, json={"budget_egp": 1000}, headers=CISO)
    assert answer.status_code == 503
    assert "the safeguards file is missing: safeguards.yaml" in answer.json()["detail"]
    assert str(tmp_path) not in answer.text                                  # no folder names in the answer


def test_wrong_safeguards_file_is_a_503_with_the_problems(monkeypatch, tmp_path):
    bad = tmp_path / "safeguards.yaml"
    bad.write_text("safeguards:\n  - {safeguard_id: SG-01, name: x, risk_id: RSK-NOPE-001, cost_egp: 0, "
                   "likelihood_after: 1}\n", encoding="utf-8")
    monkeypatch.setenv("GRC_API_KEY", "test-grc-key")
    monkeypatch.setenv("GRC_SAFEGUARDS_PATH", str(bad))
    answer = TestClient(create_app()).post(URL, json={"budget_egp": 1000}, headers=CISO)
    assert answer.status_code == 503 and "is not in risks.yaml" in answer.json()["detail"]


def test_cli_text_output(capsys):
    assert main(["--budget", "150000", "--safeguards", str(FIXTURE)]) == 0
    out = capsys.readouterr().out
    assert "budget 150,000 EGP" in out and "Chosen (3):" in out and "SG-01" in out
    assert "Total cost 150,000 EGP | budget left 0 EGP | total reduction 29 points" in out
    assert "SG-04: Not chosen: a better use of the budget exists." in out and "Sweep" not in out


def test_cli_json_output_matches_the_api(client, capsys):
    assert main(["--budget", "150000", "--safeguards", str(FIXTURE), "--sweep", "--json"]) == 0
    cli = json.loads(capsys.readouterr().out)
    api = client.post(URL, json={"budget_egp": 150_000, "sweep": True}, headers=CISO).json()
    assert cli == api


def test_cli_sweep_table(capsys):
    assert main(["--budget", "0", "--safeguards", str(FIXTURE), "--sweep"]) == 0
    out = capsys.readouterr().out
    assert "(nothing fits the budget)" in out and "The chosen set changes at: " in out


@pytest.mark.parametrize("args,message", [
    (["--budget", "-5"], "budget must be 0 or more"),
    (["--budget", "100", "--method", "nope"], "unknown risk method"),
    (["--budget", "100", "--safeguards", "no-such-file.yaml"], "the safeguards file is missing: no-such-file.yaml"),
    (["--budget", "100", "--before", "live"], "--before live needs GRC_DATABASE_URL"),
])
def test_cli_bad_input_exits_with_2(monkeypatch, capsys, args, message):
    monkeypatch.delenv("GRC_DATABASE_URL", raising=False)
    monkeypatch.setenv("GRC_SAFEGUARDS_PATH", str(FIXTURE))
    assert main(args) == 2
    assert message in capsys.readouterr().err


def test_cli_not_a_number_exits_with_2(capsys):
    with pytest.raises(SystemExit) as stop:
        main(["--budget", "lots"])
    assert stop.value.code == 2
