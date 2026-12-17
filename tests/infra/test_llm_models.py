"""Unit tests for scripts/lab/llm_models.py and the compose llm service (H-14, D-031). No Docker needed."""

import importlib.util
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("llm_models", ROOT / "scripts" / "lab" / "llm_models.py")
llm_models = importlib.util.module_from_spec(spec)
sys.modules["llm_models"] = llm_models
spec.loader.exec_module(llm_models)

pytestmark = pytest.mark.unit
COMPOSE = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))


def test_models_come_from_the_settings_once_each():
    env = {"LLM_MODEL_PLANNER": "gemma4:e4b-it-qat", "LLM_MODEL_TRIAGE": "qwen3.5:4b", "LLM_MODEL_GRC": "qwen3.5:4b",
           "EMBEDDING_MODEL": "nomic-embed-text"}
    assert llm_models.models_from(env, ["qwen3-embedding:0.6b"]) == [
        "gemma4:e4b-it-qat", "qwen3.5:4b", "nomic-embed-text", "qwen3-embedding:0.6b"]


def test_env_example_names_every_model_setting():
    env = llm_models.read_env_file(ROOT / ".env.example")
    assert all(env.get(key) for key in llm_models.MODEL_SETTINGS)
    assert llm_models.models_from(env, [])


@pytest.mark.parametrize("bad", ["qwen; rm -rf /", "$(whoami)", "Qwen 3.5"])
def test_a_name_that_is_not_a_model_is_refused(bad):
    with pytest.raises(ValueError):
        llm_models.models_from({}, [bad])


def test_llm_service_is_on_the_platform_network_only():
    llm = COMPOSE["services"]["llm"]
    assert llm["networks"] == ["platform"]                  # never on lab_targets: targets must not reach it
    assert set(llm["profiles"]) == {"llm", "all"}
    assert llm["healthcheck"]["test"] == ["CMD", "ollama", "list"]
    assert llm["volumes"] == ["${OLLAMA_MODELS_DIR:-llm-models}:/root/.ollama"]
    assert "llm-models" in COMPOSE["volumes"]


def test_targets_model_server_stays_separate_from_the_platform_llm():
    target = COMPOSE["services"]["ollama"]
    assert "platform" not in target["networks"]


def test_only_pulls_just_the_named_models(monkeypatch):
    calls = []
    monkeypatch.setattr(llm_models.subprocess, "run",
                        lambda command, **_: calls.append(command) or type("Done", (), {"returncode": 0})())
    assert llm_models.main(["--only", "nomic-embed-text"]) == 0
    assert [c[-1] for c in calls] == ["nomic-embed-text"]           # not the GB-sized chat models from .env
