"""The sahm console (scripts/sahm.py): command parsing and the commands that need no lab.
No network, no lab -- mirrors tests/test_demo_menu.py's approach of loading the script as a module."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "sahm.py"
spec = importlib.util.spec_from_file_location("sahm", SCRIPT)
sahm = importlib.util.module_from_spec(spec)
sys.modules["sahm"] = sahm
spec.loader.exec_module(sahm)


@pytest.fixture
def state():
    return sahm.State()


def test_help_lists_every_documented_command(capsys):
    assert sahm.dispatch("help", sahm.State()) is True
    out = capsys.readouterr().out
    for cmd in ("banner", "status", "targets", "allow", "check", "list", "run", "model", "mode", "brain", "evade"):
        assert cmd in out


def test_exit_and_quit_stop_the_repl(state):
    assert sahm.dispatch("exit", state) is False
    assert sahm.dispatch("quit", state) is False


def test_blank_line_does_nothing(state):
    assert sahm.dispatch("", state) is True
    assert sahm.dispatch("   ", state) is True


def test_unknown_command_does_not_crash(state, capsys):
    assert sahm.dispatch("not-a-command", state) is True
    assert "not a command" in capsys.readouterr().out


def test_unbalanced_quotes_do_not_crash(state, capsys):
    assert sahm.dispatch('check "unterminated', state) is True
    assert "cannot parse" in capsys.readouterr().out


def test_banner_names_the_console_and_the_allowlist_file(capsys):
    text = sahm.banner()
    assert "sahm" in text
    assert "lab-only" in text and "allowlist-enforced" in text and "verify-before-report" in text
    assert "scope.py" in text


def test_menu_combines_demo_menu_and_the_extra_juice_shop_variants():
    combined = sahm.menu()
    assert set(combined) == (set(sahm.demo_menu.MENU) - {sahm.demo_menu.RUN_ALL}) | set(sahm.EXTRA_MENU)


def test_build_all_checks_has_one_entry_per_menu_number():
    assert set(sahm.build_all_checks()) == set(sahm.menu())


def test_families_cover_every_menu_number_exactly_once():
    numbers = [n for _family, numbers in sahm.FAMILIES for n in numbers]
    assert len(numbers) == len(set(numbers)) == len(sahm.menu())
    assert set(numbers) == set(sahm.menu())


def test_list_with_no_argument_shows_only_the_families(capsys):
    sahm.dispatch("list", sahm.State())
    out = capsys.readouterr().out
    for family, numbers in sahm.FAMILIES:
        assert family in out
        assert f"({len(numbers)} attack" in out
    # none of the individual entry names leaked into the bare family listing
    assert "SQLi (blind)" not in out


def test_list_all_groups_entries_under_their_family_headings(capsys):
    sahm.dispatch("list all", sahm.State())
    out = capsys.readouterr().out
    for family, _numbers in sahm.FAMILIES:
        assert family in out
    # a family heading appears before every one of its own entries
    for family, numbers in sahm.FAMILIES:
        family_pos = out.index(family)
        for number in numbers:
            assert out.index(f"{number:>2})", family_pos) > family_pos


def test_list_drills_down_into_one_family_by_index_or_name(capsys):
    sahm.dispatch("list 1", sahm.State())
    by_index = capsys.readouterr().out
    assert "SQL Injection (SQLi)" in by_index
    assert "Cross-Site Scripting" not in by_index

    sahm.dispatch("list sqli", sahm.State())
    by_name = capsys.readouterr().out
    assert by_index == by_name  # family 1 is SQLi, so both ways land on the same listing


def test_list_with_an_unknown_family_says_so(capsys):
    sahm.dispatch("list not-a-real-family", sahm.State())
    assert "no family matches" in capsys.readouterr().out


def test_model_shows_then_sets_then_shows_again(state, capsys, monkeypatch):
    monkeypatch.delenv("LLM_MODEL_PLANNER", raising=False)
    sahm.dispatch("model", state)
    assert "(not set)" in capsys.readouterr().out
    sahm.dispatch("model qwen2.5:1.5b", state)
    assert "qwen2.5:1.5b" in capsys.readouterr().out
    sahm.dispatch("model", state)
    assert "qwen2.5:1.5b" in capsys.readouterr().out


def test_mode_defaults_to_standalone_and_only_accepts_the_two_names(state, capsys):
    sahm.dispatch("mode", state)
    assert "standalone" in capsys.readouterr().out
    assert state.mode == "standalone"

    sahm.dispatch("mode bogus", state)
    assert state.mode == "standalone"  # rejected, unchanged
    assert "usage" in capsys.readouterr().out

    sahm.dispatch("mode integrated", state)
    assert state.mode == "integrated"
    assert "integrated" in capsys.readouterr().out


def test_brain_reports_unsupported_and_never_changes_state(state, capsys):
    sahm.dispatch("brain llm", state)
    out = capsys.readouterr().out
    assert "not supported" in out
    assert not hasattr(state, "brain")  # no state was ever introduced for it


def test_evade_reports_built_but_not_wired(state, capsys):
    sahm.dispatch("evade on", state)
    out = capsys.readouterr().out
    assert state.evade is True
    assert "built" in out and "not wired" in out and "no effect" in out

    sahm.dispatch("evade off", state)
    assert state.evade is False


def test_check_rejects_a_malformed_url_without_crashing(state, capsys):
    sahm.dispatch("check not a url", state)
    assert "BLOCKED" in capsys.readouterr().out


def test_check_with_no_argument_prints_usage(state, capsys):
    sahm.dispatch("check", state)
    assert "usage" in capsys.readouterr().out


def test_run_with_an_unknown_number_prints_usage_and_does_not_run(state, capsys):
    sahm.dispatch("run 999", state)
    assert "usage" in capsys.readouterr().out
    assert state.last_results == []


def test_list_all_shows_every_menu_number(capsys):
    sahm.dispatch("list all", sahm.State())
    out = capsys.readouterr().out
    for number in sahm.menu():
        assert f"{number})" in out
