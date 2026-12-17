"""Decision buckets and drift (G-05). Synthetic rows only: no lab data."""

import csv

import pytest
from ml.build_dataset import write_csv
from ml.drift import (
    AUTO_ACTION_NOTE,
    blind_spot,
    bucket,
    bucket_table,
    count_buckets,
    drift_report,
    drift_summary,
    drift_table,
    psi,
)
from ml.evaluate import evaluate, read_predictions
from ml.features import FEATURE_COLUMNS
from test_ml_evaluate import make, sample, write

pytestmark = pytest.mark.unit


@pytest.mark.parametrize(("score", "anomalous", "expected"), [
    (0.95, False, "alert"),             # high score alone
    (0.6, True, "alert"),               # both agree
    (0.6, False, "analyst review"),     # supervised says attack, Isolation Forest does not
    (0.1, True, "analyst review"),      # the other way round
    (0.4, False, "analyst review"),     # uncertain band
    (0.05, False, "ignore"),
])
def test_bucket_rules(score, anomalous, expected):
    assert bucket(score, anomalous) == expected


def test_bad_limits_are_refused():
    with pytest.raises(ValueError, match="thresholds"):
        bucket(0.5, True, high=0.4)


def test_known_bucket_counts_and_review_is_not_an_alert():
    rows = [make("V1", True, 0.95, False), make("V1", True, 0.6, True), make("V1", True, 0.6, False),
            make("V1", True, 0.4, False), make("V1", True, 0.05, False), make("V2", False, 0.1, True)]
    counts = count_buckets([r for r in rows if r["malicious"]])
    assert counts == {"alert": 2, "analyst review": 2, "ignore": 1}
    table = {(r["group"], r["bucket"]): r for r in bucket_table(rows)}
    assert table["attack", "alert"]["windows"] == 2            # the two review windows are not in here
    assert table["attack", "analyst review"]["windows"] == 2 and table["attack", "analyst review"]["share"] == 0.4
    assert table["benign", "analyst review"]["windows"] == 1 and table["benign", "alert"]["windows"] == 0
    assert table["attack", "alert"]["runs"] == 1 and table["benign", "alert"]["runs"] == 1


def test_blind_spot_is_said_plainly():
    assert "BLIND SPOT" in blind_spot({"alert": 1, "analyst review": 1, "ignore": 8})
    assert "BLIND SPOT" not in blind_spot({"alert": 8, "analyst review": 1, "ignore": 1})
    assert "nothing to say" in blind_spot({"alert": 0, "analyst review": 0, "ignore": 0})


def test_report_has_variant_buckets_and_never_mixes_them_into_the_headline(tmp_path):
    rows = [*sample(), *(make("V2", True, 0.05, False, technique="T1110.003", variant=True) for _ in range(5))]
    write(tmp_path / "p.csv", rows)
    report = evaluate(read_predictions(tmp_path / "p.csv"), tmp_path / "out").read_text(encoding="utf-8")
    assert "BLIND SPOT" in report and AUTO_ACTION_NOTE in report and "never auto-actioned" in report
    with (tmp_path / "out" / "headline.csv").open(encoding="utf-8") as handle:
        assert {int(r["windows"]) for r in csv.DictReader(handle)} == {7, 8}      # variants not counted
    with (tmp_path / "out" / "buckets_variant.csv").open(encoding="utf-8") as handle:
        attack = {r["bucket"]: int(r["windows"]) for r in csv.DictReader(handle) if r["group"] == "attack"}
    assert attack == {"alert": 1, "analyst review": 0, "ignore": 5}


def test_no_variant_windows_gives_a_message_not_a_crash(tmp_path):
    write(tmp_path / "p.csv", [r for r in sample() if not r["variant"]])
    report = evaluate(read_predictions(tmp_path / "p.csv"), tmp_path / "out").read_text(encoding="utf-8")
    assert "No variant windows" in report


def test_psi_is_zero_for_the_same_distribution_and_large_for_a_shift():
    values = [float(n % 10) for n in range(200)]
    assert psi(values, values) == pytest.approx(0, abs=1e-9)
    assert psi(values, [v + 20 for v in values]) > 1
    assert psi(values, [v + 1 for v in values]) < psi(values, [v + 5 for v in values])


def test_psi_refuses_empty_input():
    with pytest.raises(ValueError, match="both sides"):
        psi([], [1.0])


def test_drift_table_ranks_the_shifted_feature_and_warns_on_small_samples():
    width = len(FEATURE_COLUMNS)
    train = [[float(n % 10)] * width for n in range(100)]
    variant = [[float(n % 10)] + [float(n % 10) + 30] * (width - 1) for n in range(10)]
    table = drift_table(train, [True] * 100, variant, [True] * 10)
    assert table[0]["psi"] > 1 and table[0]["feature"] != FEATURE_COLUMNS[0]
    assert next(r for r in table if r["feature"] == FEATURE_COLUMNS[0])["psi"] < 0.25
    summary = drift_summary(table)
    assert "rule of thumb" in summary and "SMALL SAMPLE" in summary
    assert drift_table(train, [True] * 100, [], []) == []                  # no variant windows: no numbers
    assert "no variant windows" in drift_summary([])


def test_drift_report_from_feature_files(tmp_path):
    width = len(FEATURE_COLUMNS)
    head = ["row", "run_id", "scenario", "variant", "entity", "window_start_utc", "malicious", "stage", "technique",
            "label_reason"]
    write_csv(tmp_path / "train_features.csv", FEATURE_COLUMNS, [[float(n % 5)] * width for n in range(40)])
    write_csv(tmp_path / "train_labels.csv", head, [(n, "R", "ad", 0, "e", "t", n % 2, "", "", "") for n in range(40)])
    write_csv(tmp_path / "test_features.csv", FEATURE_COLUMNS, [[float(n % 5) + 9] * width for n in range(8)])
    write_csv(tmp_path / "test_labels.csv", head, [(n, "V", "ad", 1, "e", "t", n % 2, "", "", "") for n in range(8)])
    text = drift_report(tmp_path, tmp_path / "out").read_text(encoding="utf-8")
    assert "Variant windows: 8" in text and "SMALL SAMPLE" in text and "Above 0.25" in text
    write_csv(tmp_path / "test_features.csv", FEATURE_COLUMNS, [])
    write_csv(tmp_path / "test_labels.csv", head, [])
    with pytest.raises(ValueError, match="empty"):
        drift_report(tmp_path, tmp_path / "out2")
