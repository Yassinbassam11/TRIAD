"""Evaluation (G-05). Synthetic predictions only: no lab data."""

import csv
import os

import pytest
from ml.evaluate import (
    NOT_MEASURABLE,
    budget_threshold,
    confusion,
    evaluate,
    headline,
    leak_free,
    read_predictions,
    sweep,
)

pytestmark = pytest.mark.unit

COLUMNS = ("row", "run_id", "scenario", "variant", "malicious", "technique", "label_reason", "score", "anomalous")


def make(run, malicious, score, anomalous=None, reason=None, technique="", variant=False, scenario="ad") -> dict:
    return {"run_id": run, "scenario": scenario, "variant": variant, "malicious": malicious, "score": score,
            "anomalous": malicious if anomalous is None else anomalous, "technique": technique,
            "label_reason": reason if reason is not None else ("ip" if malicious else "")}


def sample() -> list[dict]:
    """Supervised at 0.5: TP=3 (2 ip + 1 hint), FN=1, FP=1, TN=3. Isolation Forest flags 2 of 4 malicious, 1 benign."""
    return [
        make("R1", True, 0.9, True, technique="T1110.003"), make("R1", True, 0.8, False, technique="T1110.003"),
        make("R2", True, 0.7, True, "hint", "T1558.003"), make("R2", True, 0.2, False, technique="T1558.003"),
        make("R3", False, 0.6, True), make("R3", False, 0.1, False), make("R3", False, 0.2, False),
        make("R4", False, 0.3, False),
        make("V1", True, 0.9, True, technique="T1110.003", variant=True),
        make("V1", False, 0.9, True, variant=True),
    ]


def write(path, rows):
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(COLUMNS)
        for n, r in enumerate(rows):
            writer.writerow([n, r["run_id"], r["scenario"], int(r["variant"]), int(r["malicious"]), r["technique"],
                             r["label_reason"], r["score"], int(r["anomalous"])])


def test_known_confusion_matrix():
    normal = [r for r in sample() if not r["variant"]]
    result = confusion(normal, lambda r: r["score"] >= 0.5)
    assert (result["tp"], result["fn"], result["fp"], result["tn"]) == (3, 1, 1, 3)
    assert result["precision"] == 0.75 and result["recall"] == 0.75 and result["f1"] == 0.75
    assert result["accuracy"] == 6 / 8 and result["windows"] == 8 and result["runs"] == 4


def test_leak_free_drops_hint_rows_and_does_not_count_them_as_benign():
    normal = [r for r in sample() if not r["variant"]]
    subset = leak_free(normal)
    assert len(subset) == 7
    assert not any(r["label_reason"] == "hint" for r in subset)
    assert sum(not r["malicious"] for r in subset) == 4      # benign count unchanged
    result = confusion(subset, lambda r: r["score"] >= 0.5)
    assert (result["tp"], result["fn"], result["fp"], result["tn"]) == (2, 1, 1, 3)


def test_variant_is_never_in_the_headline(tmp_path):
    rows = sample()
    assert all(r["windows"] == 8 or r["windows"] == 7 for r in headline([r for r in rows if not r["variant"]]))
    write(tmp_path / "p.csv", rows)
    report = evaluate(read_predictions(tmp_path / "p.csv"), tmp_path / "out").read_text(encoding="utf-8")
    assert "Variant windows" in report
    with (tmp_path / "out" / "headline.csv").open(encoding="utf-8") as handle:
        assert {int(r["windows"]) for r in csv.DictReader(handle)} == {7, 8}
    with (tmp_path / "out" / "variant.csv").open(encoding="utf-8") as handle:
        assert {int(r["windows"]) for r in csv.DictReader(handle)} == {2}


def test_arp_is_left_out_of_the_per_technique_table_only(tmp_path):
    rows = [*sample(), make("R1", True, 0.0, False, technique="T1557.002")]
    write(tmp_path / "p.csv", rows)
    report = evaluate(read_predictions(tmp_path / "p.csv"), tmp_path / "out").read_text(encoding="utf-8")
    assert "T1557.002" in report and "excluded from the per-technique table only" in report
    assert "not a miss" not in report and "not counted as miss" not in report
    with (tmp_path / "out" / "per_technique.csv").open(encoding="utf-8") as handle:
        assert "T1557.002" not in {r["technique"] for r in csv.DictReader(handle)}
    with (tmp_path / "out" / "headline.csv").open(encoding="utf-8") as handle:
        every = next(r for r in csv.DictReader(handle) if r["view"] == "all" and r["model"] == "supervised")
    assert int(every["windows"]) == sum(not r["variant"] for r in rows)  # ARP still counts in the headline
    assert "T1557.002" in NOT_MEASURABLE


def test_sweep_is_monotone_where_it_should_be():
    curve = sweep([r for r in sample() if not r["variant"]])
    for low, high in zip(curve, curve[1:], strict=False):
        assert high["fp"] <= low["fp"] and high["tp"] <= low["tp"]       # a higher threshold never adds alerts
        assert high["fn"] >= low["fn"] and high["tn"] >= low["tn"]
    assert curve[0]["recall"] == 1.0 and curve[-1]["tp"] == 0


def test_small_sample_warning_and_window_counts_in_report(tmp_path):
    write(tmp_path / "p.csv", sample())
    report = evaluate(read_predictions(tmp_path / "p.csv"), tmp_path / "out").read_text(encoding="utf-8")
    assert "SMALL SAMPLE" in report and "| windows |" in report and "| runs |" in report


def test_budget_threshold_uses_train_rows_only():
    train = [make("T1", False, s / 100) for s in range(100)]
    assert budget_threshold(train, 0.05) == 0.95
    assert budget_threshold([make("T1", True, 0.9)], 0.05) is None


def test_empty_input_is_a_clear_error(tmp_path):
    path = tmp_path / "empty.csv"
    write(path, [])
    with pytest.raises(ValueError, match="no prediction rows"):
        read_predictions(path)
    with pytest.raises(ValueError, match="no prediction rows"):
        evaluate([], tmp_path / "out")
    assert not (tmp_path / "out" / "report.md").exists()


def test_only_variant_rows_is_an_error(tmp_path):
    with pytest.raises(ValueError, match="variant"):
        evaluate([make("V1", True, 0.9, variant=True)], tmp_path / "out")


def test_missing_column_is_refused(tmp_path):
    path = tmp_path / "bad.csv"
    path.write_text("run_id,score\nR1,0.5\n", encoding="utf-8")
    with pytest.raises(ValueError, match="missing columns"):
        read_predictions(path)


def test_sweep_figure_is_written_headless(tmp_path):
    """Skipped only on a laptop without matplotlib. In CI it is required, so the figure is always tested."""
    if not os.getenv("CI"):
        pytest.importorskip("matplotlib")
    import matplotlib

    write(tmp_path / "p.csv", sample())
    evaluate(read_predictions(tmp_path / "p.csv"), tmp_path / "out")
    image = tmp_path / "out" / "sweep_leak_free.png"
    assert image.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"
    assert matplotlib.get_backend().lower() == "agg"
    assert "sweep_leak_free.png" in (tmp_path / "out" / "report.md").read_text(encoding="utf-8")
