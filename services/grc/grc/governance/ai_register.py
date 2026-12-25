"""AI model governance register (A-09, SRS M08-04): load data/grc/ai_register.yaml and refuse a bad one.

Two kinds of check, both deterministic:
1. Each entry is complete: purpose, data minimization, autonomy, privilege limits, prompt-injection controls,
   GDPR and PDPL status. A weakness written as "None ..." must be listed in open_issues, so it is tracked.
2. Drift: every LLM role in triad_common.llm and the embedding model must be registered with the same model name
   as the configuration (.env.example). A new role or a changed model then fails the tests until GRC updates
   the register.
"""
from __future__ import annotations

import re
from pathlib import Path

import yaml

from grc.contracts import find_contracts_dir
from triad_common.llm import _ROLE_ENV  # the role -> env variable map is the one source of truth for roles

MODEL_CARD = re.compile(r"^docs/model_cards/[a-z0-9_]+\.md$")
AI_ID = re.compile(r"^AI-[A-Z0-9]+(-[A-Z0-9]+)+$")
SYSTEMS = ("TRIAD", "HorusMart")
KINDS = ("llm", "embedding", "ml_model")
STATUSES = ("active", "in_development", "planned")
AUTONOMY = ("none", "proposes_only", "acts_within_limits", "acts_after_approval")
TEXT_FIELDS = ("name", "owner", "model", "host", "source", "purpose", "human_oversight", "privilege_limits")
EMBEDDING_ENV = "EMBEDDING_MODEL"


class AiRegisterError(ValueError):
    """The AI register breaks a rule; the message lists every problem."""


def repo_root() -> Path:
    return find_contracts_dir().parent


def text(value: object) -> str:
    return str(value or "").strip()


def check_entry(entry: dict) -> list[str]:
    aid = entry.get("ai_id", "?")
    problems = []
    if not AI_ID.match(str(aid)):
        problems.append(f"ai_id {aid!r} must look like AI-RED-PLANNER")
    problems += [f"{key} is empty" for key in TEXT_FIELDS if not text(entry.get(key))]
    for key, allowed in (("system_of", SYSTEMS), ("kind", KINDS), ("status", STATUSES), ("autonomy", AUTONOMY)):
        if entry.get(key) not in allowed:
            problems.append(f"{key} {entry.get(key)!r} must be one of {', '.join(allowed)}")
    role = text(entry.get("llm_role"))
    if role and role not in _ROLE_ENV:
        problems.append(f"llm_role {role!r} must be one of {', '.join(_ROLE_ENV)} or empty")
    if entry.get("kind") == "llm" and entry.get("system_of") == "TRIAD" and not role:
        problems.append("a TRIAD LLM needs its llm_role (the triad_common.llm role it calls)")
    if entry.get("kind") == "embedding" and entry.get("autonomy") != "none":
        problems.append("an embedding model decides nothing: autonomy must be none")

    cards = entry.get("model_cards")
    if not isinstance(cards, list):
        problems.append("model_cards must be a list ([] when there is no card yet)")
    else:
        problems += [f"model card {c!r} must look like docs/model_cards/name.md" for c in cards
                     if not MODEL_CARD.match(str(c))]

    data = entry.get("data") or {}
    if not isinstance(data.get("personal_data"), bool):
        problems.append("data.personal_data must be true or false")
    problems += [f"data.{key} is empty" for key in ("inputs", "minimization") if not text(data.get(key))]
    privacy = entry.get("privacy") or {}
    problems += [f"privacy.{key} is empty" for key in ("gdpr", "eg_pdpl") if not text(privacy.get(key))]

    controls = [text(c) for c in entry.get("injection_controls") or []]
    checks = [text(c) for c in entry.get("output_checks") or []]
    if entry.get("kind") == "llm" and not controls:
        problems.append("an LLM needs at least one injection_controls line (write 'None ...' if it has none)")
    if not checks:
        problems.append("output_checks is empty (write 'None ...' if there are none)")
    admits_none = any(line.lower().startswith("none") for line in controls + checks)
    if admits_none and not entry.get("open_issues"):
        problems.append("a control written as 'None ...' must be listed in open_issues")
    return [f"{aid}: {p}" for p in problems]


def load_ai_register(path: Path | None = None) -> list[dict]:
    path = path or repo_root() / "data" / "grc" / "ai_register.yaml"
    entries = yaml.safe_load(path.read_text(encoding="utf-8"))["entries"]
    problems = [p for e in entries for p in check_entry(e)]
    ids = [e.get("ai_id") for e in entries]
    problems += [f"{i}: ai_id is used twice" for i in sorted({i for i in ids if ids.count(i) > 1})]
    for role in _ROLE_ENV:  # one role = one configured model, even when two jobs share it
        models = sorted({text(e.get("model")) for e in entries if text(e.get("llm_role")) == role})
        if len(models) > 1:
            problems.append(f"llm_role {role} is registered with different models: {', '.join(models)}")
    if problems:
        raise AiRegisterError("; ".join(problems))
    return entries


def read_env_file(path: Path) -> dict[str, str]:
    """KEY=VALUE lines of an env file; comments and blank lines are skipped."""
    pairs = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, value = line.split("=", 1)
            pairs[key.strip()] = value.strip()
    return pairs


def drift(entries: list[dict], settings: dict[str, str]) -> list[str]:
    """Differences between the register and the configured models. Empty list = no drift."""
    problems = []
    for role, env_name in _ROLE_ENV.items():
        using = [e for e in entries if text(e.get("llm_role")) == role]
        configured = settings.get(env_name, "")
        if not using:
            problems.append(f"role {role} ({env_name}) has no register entry")
        problems += [f"{e['ai_id']}: register says {e['model']}, {env_name} says {configured}"
                     for e in using if configured and e["model"] != configured]
    embedding = settings.get(EMBEDDING_ENV, "")
    if embedding and not any(e["kind"] == "embedding" and e["model"] == embedding for e in entries):
        problems.append(f"{EMBEDDING_ENV}={embedding} has no embedding entry with that model")
    return problems
