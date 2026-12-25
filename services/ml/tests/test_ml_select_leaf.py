"""Leave-one-run-out comparison of min_samples_leaf. Synthetic rows only."""

import os

import pytest
from ml import select_leaf
from ml.build_dataset import LABEL_COLUMNS, write_csv
from ml.features import FEATURE_COLUMNS

pytestmark = pytest.mark.unit
RUN_COLUMN = FEATURE_COLUMNS.index("auth_success_count")    # the fake model reads the run number here
ALARM_COLUMN = FEATURE_COLUMNS.index("deny_count")          # and predicts malicious when this is above 0

# (run number, malicious, label_reason, alarm). Run 4 is a benign run.
WINDOWS = [
    *[(1, 0, "", 0)] * 3, *[(1, 1, "ip", 1)] * 2,
    *[(2, 0, "", 0)] * 3, (2, 1, "hint", 1),
    *[(3, 0, "", 0)] * 3, (3, 1, "ip", 1), (3, 1, "ip", 0),
    *[(4, 0, "", 0)] * 3, (4, 0, "", 1),
]


def write_train(folder, windows=WINDOWS):
    """Train files only, plus broken test files: reading them would fail."""
    rows = []
    for run, _, _, alarm in windows:
        row = [0.0] * len(FEATURE_COLUMNS)
        row[RUN_COLUMN], row[ALARM_COLUMN] = float(run), float(alarm)
        rows.append(row)
    write_csv(folder / "train_features.csv", FEATURE_COLUMNS, rows)
    write_csv(folder / "train_labels.csv", LABEL_COLUMNS,
              [(n, f"EXR-20260101-R{run:03d}", "ad", 0, "10.10.30.50", "", bad, "", "", reason)
               for n, (run, bad, reason, _) in enumerate(windows)])
    for name in ("test_features.csv", "test_labels.csv"):
        (folder / name).write_text("not a dataset\n", encoding="utf-8")
    return folder


class FakeModel:
    """Stands in for the classifier, so the folds and the counts can be checked exactly."""

    def __init__(self, fitted: list):
        self.fitted = fitted

    def fit(self, rows, labels):
        self.seen = {row[RUN_COLUMN] for row in rows}
        self.fitted.append(self.seen)

    def predict_proba(self, rows):
        import numpy as np

        assert not self.seen & {row[RUN_COLUMN] for row in rows}    # the left-out run was not used to fit
        return np.array([[0.0, 1.0] if row[ALARM_COLUMN] else [1.0, 0.0] for row in rows])


def test_each_run_is_left_out_once_and_the_counts_are_right(tmp_path, monkeypatch):
    pytest.importorskip("numpy")
    fitted, leaves = [], []

    def fake(seed, min_samples_leaf):
        leaves.append(min_samples_leaf)
        return FakeModel(fitted)

    monkeypatch.setattr(select_leaf, "supervised_model", fake)
    rows, labels = select_leaf.read_table(write_train(tmp_path), "train")
    lines = select_leaf.compare(rows, labels)
    assert leaves == [leaf for leaf in (20, 10, 5, 2, 1) for _ in range(4)]     # 4 folds per value
    assert sorted(fitted[:4], key=sum) == [{1, 2, 3}, {1, 2, 4}, {1, 3, 4}, {2, 3, 4}]
    assert [(line["view"], line["min_samples_leaf"]) for line in lines] == [
        (view, leaf) for view in ("leak_free", "all") for leaf in (20, 10, 5, 2, 1)]
    # leak-free: the hint window of run 2 is left out. all: it counts.
    assert {(line["view"], line["tp"], line["fp"], line["fn"]) for line in lines} == {
        ("leak_free", 3, 1, 1), ("all", 4, 1, 1)}
    assert (lines[0]["precision"], lines[0]["recall"], lines[0]["f1"]) == (0.75, 0.75, 0.75)


def test_a_fold_with_one_class_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(select_leaf, "supervised_model", lambda seed, leaf: FakeModel([]))
    one_attack_run = [(1, 1, "ip", 1), (1, 0, "", 0), (2, 0, "", 0)]
    with pytest.raises(ValueError, match="both"):
        select_leaf.main(["--data", str(write_train(tmp_path, one_attack_run))])


def test_it_prints_totals_only_with_the_real_model(tmp_path, capsys):
    if not os.getenv("CI"):
        pytest.importorskip("sklearn")
    select_leaf.main(["--data", str(write_train(tmp_path))])
    text = capsys.readouterr().out
    assert "18 windows, 4 runs" in text
    assert len([line for line in text.splitlines() if line.startswith(("| leak_free", "| all"))]) == 10
    assert "EXR-" not in text and "10.10." not in text
