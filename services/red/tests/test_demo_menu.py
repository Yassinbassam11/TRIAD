"""The demo menu (scripts/demo_menu.py): verdict and reason come from the oracle, errors are never a verdict.
No lab and no network."""
from __future__ import annotations

import importlib.util
import logging
import sys
from pathlib import Path

import pytest
from red.verify.export_gate import keep
from red.verify.oracle import Candidate, Proof, Verdict

pytestmark = pytest.mark.unit

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "demo_menu.py"
spec = importlib.util.spec_from_file_location("demo_menu", SCRIPT)
demo = importlib.util.module_from_spec(spec)
sys.modules["demo_menu"] = demo
spec.loader.exec_module(demo)

CANDIDATE = Candidate("web_session", "t", "CWE-1", "Tampering", "T1190", "http://127.0.0.1:8080")


def check(fn):
    return demo.Check("x", False, fn)


@pytest.fixture
def gate():
    handler = demo.GateLog()
    logger = logging.getLogger(demo.GATE_LOGGER)
    old = logger.level
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    yield handler
    logger.removeHandler(handler)
    logger.setLevel(old)


@pytest.mark.parametrize("verdict", [Verdict.VERIFIED, Verdict.REJECTED, Verdict.INCONCLUSIVE])
def test_the_verdict_and_reason_are_the_oracles(gate, verdict):
    result = demo.run_check(check(lambda lab: keep(CANDIDATE, verdict, Proof("o", "e", "seen\nthis"))), None, gate)
    assert (result.verdict, result.reason) == (verdict.value.upper(), "seen this")


def test_an_old_dropped_verdict_is_not_reused(gate):
    keep(CANDIDATE, Verdict.REJECTED, Proof("o", "e", "old"))
    result = demo.run_check(check(lambda lab: None), None, gate)
    assert result.verdict == "INCONCLUSIVE" and "old" not in result.reason


def test_an_exception_is_an_error_not_a_verdict(gate):
    def boom(lab):
        raise ConnectionError("lab is down")

    result = demo.run_check(check(boom), None, gate)
    assert (result.verdict, result.reason) == ("ERROR", "ConnectionError: lab is down")


def test_every_menu_number_has_its_checks():
    assert set(demo.build_checks()) == set(demo.MENU) - {demo.RUN_ALL}


def test_the_table_counts_controls_the_other_way_round():
    rows = [demo.Result("a", False, "VERIFIED", "", 1.0), demo.Result("b", True, "REJECTED", "", 1.0),
            demo.Result("c", True, "VERIFIED", "", 1.0), demo.Result("d", True, "ERROR", "", 1.0)]
    assert "2 of 4 as expected." in demo.table(rows)


def test_a_dead_child_is_reported_as_an_error(monkeypatch):
    monkeypatch.setattr(demo.subprocess, "run",
                        lambda *a, **k: demo.subprocess.CompletedProcess(a, 1, "", "Traceback\nImportError: nope"))
    (result,) = demo.run_choice("1")
    assert (result.verdict, result.reason) == ("ERROR", "ImportError: nope")


def test_a_listener_hit_is_shown_as_one_readable_line():
    raw = '{"client": "172.30.0.10", "method": "GET", "path": "/xss/abc", "headers": {}}'
    assert demo.one_line(raw) == "listener hit: GET /xss/abc from 172.30.0.10"
    assert demo.one_line('{"other": 1}') == '{"other": 1}'
