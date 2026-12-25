"""Tests for the AI model governance register (A-09, SRS M08-04): completeness rules and drift from the config."""
from __future__ import annotations

import copy

import pytest
import yaml
from grc.governance.ai_register import AiRegisterError, drift, load_ai_register, read_env_file, repo_root

PATH = repo_root() / "data" / "grc" / "ai_register.yaml"
REAL = yaml.safe_load(PATH.read_text(encoding="utf-8"))
SETTINGS = read_env_file(repo_root() / ".env.example")


def load_changed(tmp_path, change, index: int = 0) -> list[dict]:
    data = copy.deepcopy(REAL)
    change(data["entries"][index])  # 0 = AI-RED-PLANNER
    path = tmp_path / "ai_register.yaml"
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return load_ai_register(path)


@pytest.mark.unit
def test_real_register_loads_and_matches_the_configuration():
    entries = load_ai_register()
    assert {e["ai_id"] for e in entries} >= {"AI-RED-PLANNER", "AI-BLUE-TRIAGE", "AI-GRC-ANALYST", "AI-GRC-STRIDE",
                                             "AI-BLUE-ANOMALY", "AI-SHARED-EMBEDDINGS", "AI-HM-ASSISTANT"}
    assert drift(entries, SETTINGS) == []   # every role and the embedding model, same names as .env.example


@pytest.mark.unit
def test_every_entry_answers_the_m08_04_questions():
    for e in load_ai_register():
        assert e["purpose"] and e["data"]["minimization"] and e["autonomy"] and e["privilege_limits"]
        assert e["privacy"]["gdpr"] and e["privacy"]["eg_pdpl"]


@pytest.mark.unit
def test_horusmart_chatbot_is_registered_with_its_known_weaknesses():
    bot = next(e for e in load_ai_register() if e["ai_id"] == "AI-HM-ASSISTANT")
    assert bot["system_of"] == "HorusMart" and bot["injection_controls"][0].startswith("None")
    assert any("Y-08" in issue for issue in bot["open_issues"])


@pytest.mark.unit
@pytest.mark.parametrize("change,problem", [
    (lambda e: e.update(ai_id="RED-PLANNER"), "must look like AI-RED-PLANNER"),
    (lambda e: e.update(purpose=" "), "purpose is empty"),
    (lambda e: e.update(system_of="Vendor"), "system_of 'Vendor'"),
    (lambda e: e.update(kind="agent"), "kind 'agent'"),
    (lambda e: e.update(status="live"), "status 'live'"),
    (lambda e: e.update(autonomy="full"), "autonomy 'full'"),
    (lambda e: e.update(llm_role="attacker"), "llm_role 'attacker'"),
    (lambda e: e.update(llm_role=""), "needs its llm_role"),
    (lambda e: e["data"].update(personal_data="no"), "personal_data must be true or false"),
    (lambda e: e["data"].update(minimization=""), "data.minimization is empty"),
    (lambda e: e["privacy"].update(eg_pdpl=""), "privacy.eg_pdpl is empty"),
    (lambda e: e.update(injection_controls=[]), "at least one injection_controls"),
    (lambda e: e.update(output_checks=[]), "output_checks is empty"),
    (lambda e: e.update(model_cards="docs/model_cards/x.md"), "model_cards must be a list"),
    (lambda e: e.pop("model_cards"), "model_cards must be a list"),
    (lambda e: e.update(model_cards=["https://example.com/x.md"]), "must look like docs/model_cards/name.md"),
    (lambda e: e.update(injection_controls=["None yet."], open_issues=[]), "must be listed in open_issues"),
])
def test_incomplete_entry_is_refused(tmp_path, change, problem):
    with pytest.raises(AiRegisterError, match=problem.replace("(", r"\(")):
        load_changed(tmp_path, change)


@pytest.mark.unit
def test_embedding_model_must_not_decide(tmp_path):
    with pytest.raises(AiRegisterError, match="autonomy must be none"):
        load_changed(tmp_path, lambda e: e.update(autonomy="proposes_only"), index=4)  # AI-SHARED-EMBEDDINGS


@pytest.mark.unit
def test_duplicate_id_and_one_role_with_two_models_are_refused(tmp_path):
    with pytest.raises(AiRegisterError) as error:
        load_changed(tmp_path, lambda e: e.update(ai_id="AI-GRC-ANALYST", llm_role="grc", model="gemma4:e4b-it-qat"))
    assert "AI-GRC-ANALYST: ai_id is used twice" in str(error.value)
    assert "llm_role grc is registered with different models: gemma4:e4b-it-qat, qwen3.5:4b" in str(error.value)


@pytest.mark.unit
@pytest.mark.parametrize("settings,problem", [
    ({**SETTINGS, "LLM_MODEL_TRIAGE": "llama3:8b"},
     "AI-BLUE-TRIAGE: register says qwen3.5:4b, LLM_MODEL_TRIAGE says llama3:8b"),
    ({**SETTINGS, "EMBEDDING_MODEL": "bge-m3"}, "EMBEDDING_MODEL=bge-m3 has no embedding entry with that model"),
])
def test_changed_configuration_is_reported_as_drift(settings, problem):
    assert drift(load_ai_register(), settings) == [problem]


@pytest.mark.unit
def test_a_changed_model_is_reported_for_every_entry_that_uses_the_role():
    problems = drift(load_ai_register(), {**SETTINGS, "LLM_MODEL_GRC": "llama3:8b"})
    assert [p.split(":")[0] for p in problems] == ["AI-GRC-ANALYST", "AI-GRC-STRIDE"]


@pytest.mark.unit
def test_every_model_card_exists():
    if not (repo_root() / "docs" / "model_cards").is_dir():
        pytest.skip("the model cards come with PR #214 (G-10)")
    cards = [c for e in load_ai_register() for c in e["model_cards"]]
    assert cards and [c for c in cards if not (repo_root() / c).is_file()] == []


@pytest.mark.unit
def test_role_missing_from_the_register_is_drift():
    entries = [e for e in load_ai_register() if e.get("llm_role") != "planner"]
    assert drift(entries, SETTINGS) == ["role planner (LLM_MODEL_PLANNER) has no register entry"]


@pytest.mark.unit
def test_read_env_file_skips_comments(tmp_path):
    env = tmp_path / ".env"
    env.write_text("# comment\n# LLM_MODEL_GRC=old-model\nA=1\n\nB = x=y\n", encoding="utf-8")  # commented-out setting
    assert read_env_file(env) == {"A": "1", "B": "x=y"}
