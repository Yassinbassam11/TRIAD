import json

import pytest
from red.report.run_control import RunController
from red.report.usage import UsageLog

pytestmark = pytest.mark.unit


def test_start_run_is_idempotent():
    controller = RunController("EXR-20261215-001")
    assert controller.start_run() == "EXR-20261215-001"
    assert controller.start_run() == "EXR-20261215-001"


def test_record_and_list_verified():
    controller = RunController("EXR-20261215-001")
    controller.record({"finding_id": "FND-1"})
    controller.record({"finding_id": "FND-2"})
    assert [f["finding_id"] for f in controller.list_verified()] == ["FND-1", "FND-2"]


def test_finding_id_follows_the_convention_and_counts_up():
    controller = RunController("EXR-20261215-001")
    assert controller.finding_id_for("CHAIN-1") == "FND-EXR-20261215-001-001"
    assert controller.finding_id_for("AST-1|CWE-89|SQLi in login") == "FND-EXR-20261215-001-002"


def test_same_key_gets_the_same_finding_id():
    controller = RunController("EXR-20261215-001")
    first = controller.finding_id_for("CHAIN-1")
    controller.finding_id_for("CHAIN-2")
    assert controller.finding_id_for("CHAIN-1") == first


def test_empty_key_is_refused():
    with pytest.raises(ValueError):
        RunController("EXR-20261215-001").finding_id_for("")


def test_same_finding_id_is_recorded_once():
    controller = RunController("EXR-20261215-001")
    assert controller.record({"finding_id": "FND-1", "title": "first"}) is True
    assert controller.record({"finding_id": "FND-1", "title": "second"}) is False
    assert controller.list_verified() == [{"finding_id": "FND-1", "title": "first"}]


def test_list_verified_returns_a_copy():
    controller = RunController("EXR-20261215-001")
    controller.record({"finding_id": "FND-1"})
    listed = controller.list_verified()
    listed.append({"finding_id": "FND-2"})
    assert len(controller.list_verified()) == 1


def test_sarif_bytes_is_valid_json_with_one_result_per_recorded_finding():
    controller = RunController("EXR-20261215-001")
    controller.record({
        "finding_id": "FND-1", "target_asset": "AST-1", "title": "x", "cwe_id": "CWE-1",
        "severity": "high", "verified_poc": {"oracle": "o"},
    })
    doc = json.loads(controller.sarif_bytes())
    assert doc["version"] == "2.1.0"
    assert len(doc["runs"][0]["results"]) == 1


def test_usage_log_totals():
    log = UsageLog("EXR-20261215-001")
    result1 = type("R", (), {"model": "qwen2.5:1.5b", "latency_s": 0.4, "attempts": 1})()
    result2 = type("R", (), {"model": "qwen2.5:1.5b", "latency_s": 0.6, "attempts": 2})()
    log.record(result1, role="planner")
    log.record(result2, role="planner")
    totals = log.totals()
    assert totals["calls"] == 2
    assert totals["total_latency_s"] == pytest.approx(1.0)
    assert totals["total_attempts"] == 3
