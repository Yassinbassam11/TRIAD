"""AI-01 acceptance: Red, Blue and GRC can each call triad_common.llm with a JSON schema and get validated output.

Needs a running Ollama with the D-006 models pulled; skipped otherwise. Synthetic input only.
Run:  pytest -m integration tests/integration/test_llm_roles.py -v
"""

from __future__ import annotations

import os
import urllib.request

import pytest

from triad_common.llm import LLMClient, LLMSettings

pytestmark = pytest.mark.integration

# D-006 defaults, used only when the env var is not set.
D006_DEFAULTS = {
    "LLM_BASE_URL": "http://localhost:11434/v1",
    "LLM_MODEL_PLANNER": "gemma4:e4b-it-qat",
    "LLM_MODEL_TRIAGE": "qwen3.5:4b",
    "LLM_MODEL_GRC": "qwen3.5:4b",
    "EMBEDDING_MODEL": "nomic-embed-text",
    "LLM_REASONING_EFFORT": "none",
}


@pytest.fixture(scope="module")
def client() -> LLMClient:
    for key, value in D006_DEFAULTS.items():
        os.environ.setdefault(key, value)
    settings = LLMSettings.from_env()
    if settings.provider != "ollama":
        pytest.skip("integration test runs against local Ollama only")
    try:
        urllib.request.urlopen(settings.base_url.removesuffix("/v1") + "/api/version", timeout=3)
    except OSError:
        pytest.skip(f"Ollama not reachable at {settings.base_url}")
    return LLMClient(settings)


def test_red_planner_gets_validated_action(client: LLMClient) -> None:
    actions = ["port_scan", "web_crawl", "stop"]  # in RED-03 this list comes from the precondition check
    schema = {
        "type": "object",
        "properties": {
            "action": {"type": "string", "enum": actions},
            "target": {"type": "string", "maxLength": 100},
            "reason": {"type": "string", "maxLength": 300},
        },
        "required": ["action", "target", "reason"],
        "additionalProperties": False,
    }
    result = client.complete_json(
        role="planner",
        system="You plan the next step of an authorized lab red-team agent. Answer only with JSON.",
        user="Known host: web-01 10.10.10.20. Completed actions: none. Findings: none.",
        schema=schema,
        data_class="lab",
    )
    assert result.data["action"] in actions
    assert result.model == os.environ["LLM_MODEL_PLANNER"]


def test_blue_triage_gets_validated_verdict(client: LLMClient) -> None:
    schema = {
        "type": "object",
        "properties": {
            "verdict": {"type": "string", "enum": ["benign", "malicious"]},
            "evidence_ids": {"type": "array", "items": {"type": "string"}, "minItems": 1},
        },
        "required": ["verdict", "evidence_ids"],
        "additionalProperties": False,
    }
    result = client.complete_json(
        role="triage",
        system="You are a SOC analyst. Cite the event IDs you used. Answer only with JSON.",
        user="E1 40 failed logins for svc_backup from 10.10.20.5 in 60 s; E2 then a successful login.",
        schema=schema,
        data_class="lab",
    )
    assert result.data["verdict"] in ("benign", "malicious")
    assert result.model == os.environ["LLM_MODEL_TRIAGE"]


def test_grc_gets_validated_obligations(client: LLMClient) -> None:
    schema = {
        "type": "object",
        "properties": {
            "obligations": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "modality": {"type": "string", "enum": ["must", "must_not", "should", "may"]},
                        "quote": {"type": "string", "maxLength": 300},
                    },
                    "required": ["modality", "quote"],
                    "additionalProperties": False,
                },
            }
        },
        "required": ["obligations"],
        "additionalProperties": False,
    }
    result = client.complete_json(
        role="grc",
        system="Extract obligations from the clause. Quote word for word. Answer only with JSON.",
        user="Art. 2(1) Staff must lock their screens when they leave their desk.",
        schema=schema,
        data_class="synthetic",
    )
    assert isinstance(result.data["obligations"], list)
    assert result.model == os.environ["LLM_MODEL_GRC"]


def test_grc_embeddings(client: LLMClient) -> None:
    vectors = client.embed(["Staff must lock their screens."], data_class="synthetic")
    assert len(vectors) == 1 and len(vectors[0]) > 0
