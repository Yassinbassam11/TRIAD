"""Unit tests for scripts/lab/make_env.py (H-09). No Docker needed."""

import importlib.util
import itertools
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("make_env", ROOT / "scripts" / "lab" / "make_env.py")
make_env = importlib.util.module_from_spec(spec)
spec.loader.exec_module(make_env)

pytestmark = pytest.mark.unit

EXAMPLE = """# comment with change-me stays
POSTGRES_PASSWORD=change-me
RED_DB_PASSWORD=change-me-red
DATABASE_URL=postgresql://triad:change-me@postgres:5432/triad
RED_DATABASE_URL=postgresql://red_svc:change-me-red@postgres:5432/triad
RED_API_KEY=
BLUE_API_KEY=
GRC_API_KEY=
LLM_PROVIDER=ollama
"""


def counter():
    numbers = itertools.count(1)
    return lambda: f"secret{next(numbers)}"


def parsed(text: str) -> dict[str, str]:
    return dict(line.split("=", 1) for line in text.splitlines() if "=" in line and not line.startswith("#"))


def test_password_and_its_url_get_the_same_value():
    text, _ = make_env.fill(EXAMPLE, counter())
    env = parsed(text)
    assert env["DATABASE_URL"] == f"postgresql://triad:{env['POSTGRES_PASSWORD']}@postgres:5432/triad"
    assert env["RED_DATABASE_URL"] == f"postgresql://red_svc:{env['RED_DB_PASSWORD']}@postgres:5432/triad"
    assert env["POSTGRES_PASSWORD"] != env["RED_DB_PASSWORD"]


def test_only_placeholders_and_api_keys_change():
    text, filled = make_env.fill(EXAMPLE, counter())
    env = parsed(text)
    assert "change-me" not in "".join(env.values())
    assert env["RED_API_KEY"] and env["BLUE_API_KEY"] and env["RED_API_KEY"] != env["BLUE_API_KEY"]
    assert env["GRC_API_KEY"] and len({env["RED_API_KEY"], env["BLUE_API_KEY"], env["GRC_API_KEY"]}) == 3
    assert env["LLM_PROVIDER"] == "ollama"   # not a secret
    assert "# comment with change-me stays" in text
    assert filled == ["POSTGRES_PASSWORD", "RED_DB_PASSWORD", "DATABASE_URL", "RED_DATABASE_URL",
                      "RED_API_KEY", "BLUE_API_KEY", "GRC_API_KEY"]


def test_real_example_has_no_placeholder_left_and_values_are_url_safe():
    text, _ = make_env.fill((ROOT / ".env.example").read_text(encoding="utf-8"))
    env = parsed(text)
    assert not any("change-me" in v for v in env.values())
    assert set(env["POSTGRES_PASSWORD"]) <= set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")


def test_set_value_replaces_or_adds():
    assert make_env.set_value("A=1\nCONSOLE_PORT=8501\n", "CONSOLE_PORT", "8650") == "A=1\nCONSOLE_PORT=8650\n"
    assert make_env.set_value("A=1\n", "B", "2") == "A=1\nB=2\n"


def test_main_writes_once_and_never_prints_values(tmp_path, capsys):
    shutil.copy(ROOT / ".env.example", tmp_path / ".env.example")
    assert make_env.main(["--root", str(tmp_path), "--console-port", "8650"]) == 0
    env = parsed((tmp_path / ".env").read_text(encoding="utf-8"))
    out = capsys.readouterr().out
    assert env["CONSOLE_PORT"] == "8650"
    assert env["POSTGRES_PASSWORD"] not in out and env["RED_API_KEY"] not in out
    assert make_env.main(["--root", str(tmp_path)]) == 1          # an existing .env is never overwritten
