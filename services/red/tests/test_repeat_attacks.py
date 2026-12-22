"""Y-13: the table logic of scripts/repeat_attacks.py (no lab, no network)."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import repeat_attacks as ra  # noqa: E402

pytestmark = pytest.mark.unit


def _ids():
    n = iter(range(1000))
    return lambda: f"EXR-20261218-{next(n):06d}"


def test_counts_verified_not_verified_and_errors_separately():
    results = iter([True, False, RuntimeError("boom"), True])

    def run(_run_id):
        r = next(results)
        if isinstance(r, Exception):
            raise r
        return r

    t = ra.run_cases([ra.Case("x", "d", True, run)], 4, _ids())[0]
    assert (t.verified, t.not_verified, len(t.errors), t.runs) == (2, 1, 1, 4)
    assert t.errors == ["RuntimeError: boom"]


def test_each_run_gets_a_new_run_id():
    seen = []
    ra.run_cases([ra.Case("x", "d", True, lambda rid: seen.append(rid) or True)], 3, _ids())
    assert len(set(seen)) == 3


def test_as_expected_for_positive_and_negative_cases():
    pos = ra.run_cases([ra.Case("p", "d", True, lambda _: True)], 2, _ids())[0]
    neg = ra.run_cases([ra.Case("n", "d", False, lambda _: True)], 2, _ids())[0]
    assert pos.as_expected == 2
    assert neg.as_expected == 0  # a negative control that verified is a false positive


def test_render_reports_false_positives_and_false_negatives():
    tallies = ra.run_cases(
        [ra.Case("p", "web", True, lambda _: False), ra.Case("n", "web", False, lambda _: True)], 2, _ids()
    )
    text = ra.render(tallies, 2, "now")
    assert "| p | web | positive | 2 | 0 | 2 | 0 | 0/2 |" in text
    assert "| n | web | negative control | 2 | 2 | 0 | 0 | 0/2 |" in text
    assert "Positives: 0 verified, 2 not verified (false negatives)" in text
    assert "2 verified (false positives)" in text


def test_the_live_case_list_builds_without_the_lab():
    cases = ra.build_cases()
    assert len(cases) == 16
    assert sum(not c.expect_verified for c in cases) == 4
    assert len({c.name for c in cases}) == 16
