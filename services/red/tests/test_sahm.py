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


# ---------------------------------------------------------------- DVWA reachability pre-check (entries 18-23)

def test_dvwa_reachable_connects_to_the_address_the_attack_modules_already_import(monkeypatch):
    """No new/hardcoded address -- dvwa_reachable() must probe exactly sqli_error_based.DVWA_INTERNAL."""
    from red.domains.web.sqli_error_based import DVWA_INTERNAL

    seen = {}

    class FakeSocket:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def fake_create_connection(address, timeout):
        seen["address"] = address
        seen["timeout"] = timeout
        return FakeSocket()

    monkeypatch.setattr(sahm.socket, "create_connection", fake_create_connection)
    assert sahm.dvwa_reachable(timeout=1.0) is True
    from urllib.parse import urlsplit
    parsed = urlsplit(DVWA_INTERNAL)
    assert seen["address"] == (parsed.hostname, parsed.port or 80)
    assert seen["timeout"] == 1.0


def test_dvwa_reachable_is_false_on_any_connection_error(monkeypatch):
    def boom(address, timeout):
        raise OSError("no route to host")

    monkeypatch.setattr(sahm.socket, "create_connection", boom)
    assert sahm.dvwa_reachable() is False


@pytest.mark.parametrize("choice", sorted(sahm.DVWA_GATED_CHOICES))
def test_each_dvwa_entry_is_skipped_fast_when_unreachable(choice, state, monkeypatch):
    monkeypatch.setattr(sahm, "dvwa_reachable", lambda timeout=1.0: False)
    sahm.dispatch(f"run {choice}", state)
    assert len(state.last_results) == 1
    (result,) = state.last_results
    assert result.verdict == "SKIPPED"
    assert "container-only" in result.reason
    assert "docs/red/DEMO_MENU.md" in result.reason


def test_dvwa_skip_prints_one_clear_line_not_a_ten_second_wait(state, capsys, monkeypatch):
    monkeypatch.setattr(sahm, "dvwa_reachable", lambda timeout=1.0: False)
    sahm.dispatch("run 18", state)
    out = capsys.readouterr().out
    assert "SKIPPED" in out
    assert "DVWA is container-only" in out
    assert "ERROR" not in out


def test_a_reachable_dvwa_runs_the_real_check_not_skipped(state, monkeypatch):
    """When DVWA IS reachable (e.g. from inside the lab container), the attack runs normally --
    run_check, not the skip path -- and nothing here changes demo_menu.run_check's own behaviour."""
    monkeypatch.setattr(sahm, "dvwa_reachable", lambda timeout=1.0: True)
    fake_result = sahm.demo_menu.Result("x", False, "VERIFIED", "ran for real", 2.5)
    monkeypatch.setattr(sahm.demo_menu, "run_check", lambda check, lab, gate: fake_result)
    sahm.dispatch("run 18", state)
    assert state.last_results == [fake_result]


def test_run_all_skips_dvwa_entries_but_keeps_running_the_rest(state, monkeypatch):
    monkeypatch.setattr(sahm, "dvwa_reachable", lambda timeout=1.0: False)
    monkeypatch.setattr(sahm.demo_menu, "run_check",
                         lambda check, lab, gate: sahm.demo_menu.Result(check.name, check.control,
                                                                          "VERIFIED", "ok", 0.1))
    sahm.dispatch("run all", state)
    verdicts = {r.verdict for r in state.last_results}
    assert "SKIPPED" in verdicts
    skipped = [r for r in state.last_results if r.verdict == "SKIPPED"]
    assert len(skipped) == len(sahm.DVWA_GATED_CHOICES)


# ---------------------------------------------------------------- _table: SKIPPED counts neither pass nor fail

def test_table_excludes_skipped_from_the_pass_fail_count():
    rows = [
        sahm.demo_menu.Result("a", False, "VERIFIED", "", 1.0),
        sahm.demo_menu.Result("b", True, "REJECTED", "", 1.0),
        sahm.demo_menu.Result("c", False, "SKIPPED", "dvwa down", 1.0),
        sahm.demo_menu.Result("d", False, "SKIPPED", "dvwa down", 1.0),
    ]
    text = sahm._table(rows)
    assert "2 of 2 as expected." in text
    assert "2 skipped" in text


def test_table_with_no_skips_matches_demo_menu_table_exactly():
    rows = [sahm.demo_menu.Result("a", False, "VERIFIED", "", 1.0),
            sahm.demo_menu.Result("b", True, "REJECTED", "", 1.0)]
    assert sahm._table(rows) == sahm.demo_menu.table(rows)
