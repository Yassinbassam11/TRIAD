"""Training, prediction, explanations and DEP-02 (G-04). Synthetic rows only."""

import csv
import importlib.util
import json
import os

import pytest
from ml.build_dataset import LABEL_COLUMNS, write_csv
from ml.features import FEATURE_COLUMNS, LeakError, build_tables
from ml.labels import LabelledWindow
from ml.predict import FALLBACK_METHOD, SCORE_COLUMNS, SHAP_METHOD, Detector, score_split
from ml.train import fit, main, read_split
from ml.windows import make_windows
from synthetic import benign_run, event

pytestmark = pytest.mark.unit
FORBIDDEN = ["exercise_run_id", "attack_stage", "labels", "run_id", "src_ip"]


@pytest.fixture
def sklearn():
    """Skip on a laptop without scikit-learn. In CI it is required, so DEP-02 can never be skipped there."""
    if not os.getenv("CI"):
        pytest.importorskip("sklearn")


@pytest.fixture
def shap_library(sklearn):
    """The same rule for shap: without it the detector falls back, so CI must not pass without testing TreeSHAP."""
    if not os.getenv("CI"):
        pytest.importorskip("shap")


def matrix(extra: dict | None = None):
    """40 spray and 40 normal windows (a few mistyped passwords), built by the real feature code.
    `extra` is added to every event."""
    run, items, labels = benign_run(), [], []
    for number in range(80):
        bad = number % 2
        events = ([event(i, "logon_failure", user=f"u{i}") for i in range(8 + number % 5)] if bad
                  else [event(0, "logon_success"),
                        *(event(i + 1, "logon_failure", user="u0") for i in range(number % 3))])
        window, = make_windows([dict(item, **(extra or {})) for item in events])
        items.append(LabelledWindow(window, run.run_id, "ad", False, bool(bad)))
        labels.append(bad)
    return build_tables(items)[0], labels


def write_dataset(folder, run_id="EXR-20260101-SYN1", stage="spray"):
    rows, labels = matrix()
    folder.mkdir()
    write_csv(folder / "train_features.csv", FEATURE_COLUMNS, rows)
    write_csv(folder / "train_labels.csv", LABEL_COLUMNS,
              [(n, run_id, "ad", 0, "10.10.30.50", "", label, stage, "") for n, label in enumerate(labels)])
    return folder


def trained(tmp_path, name="a", **changes) -> Detector:
    main(["--dataset", str(write_dataset(tmp_path / f"data-{name}", **changes)), "--out", str(tmp_path / name)])
    return Detector.load(tmp_path / name)


@pytest.mark.parametrize("column", FORBIDDEN)
def test_dep02_training_and_prediction_refuse_a_forbidden_column(tmp_path, column):
    columns, rows = (*FEATURE_COLUMNS, column), [[0.0] * (len(FEATURE_COLUMNS) + 1)]
    with pytest.raises(LeakError, match=column):
        fit(columns, rows, [0])
    with pytest.raises(LeakError, match=column):
        Detector(None, None, {"feature_columns": list(FEATURE_COLUMNS)}).predict(columns, rows)
    write_csv(tmp_path / "train_features.csv", columns, rows)
    with pytest.raises(LeakError, match=column):
        read_split(tmp_path, "train")


def test_dep02_run_id_and_stage_do_not_change_predictions(tmp_path, sklearn):
    tags = {"exercise_run_id": "EXR-20260101-ZZZ9", "attack_stage": "exploit"}
    changed, _ = matrix({**tags, "labels": tags, "run_id": "EXR-20260101-ZZZ9", "raw_log": "EXR-20260101-ZZZ9"})
    plain, _ = matrix()
    assert len(plain) == 80 and changed == plain                     # not two empty matrices
    model = trained(tmp_path)
    assert model.supervised.n_features_in_ == model.anomaly.n_features_in_ == len(FEATURE_COLUMNS) == 20
    expected = model.predict(FEATURE_COLUMNS, plain)
    assert model.predict(FEATURE_COLUMNS, changed) == expected
    other = trained(tmp_path, "b", run_id="EXR-20260101-ZZZ9", stage="exploit")
    assert other.predict(FEATURE_COLUMNS, plain) == expected


def test_train_predict_and_explain(tmp_path, sklearn):
    model = trained(tmp_path)
    rows, labels = matrix()
    results = model.predict(FEATURE_COLUMNS, rows)
    assert [int(r["malicious"]) for r in results] == labels and model.predict(FEATURE_COLUMNS, []) == []
    top = results[1]["explanation"]["top_features"]
    assert top[0]["feature"].startswith("auth_") and top[0]["contribution"] > 0
    assert {part["feature"] for part in results[1]["anomaly_explanation"]["top_features"]} <= set(FEATURE_COLUMNS)


def test_known_limit_isolation_forest_does_not_see_past_the_benign_maximum(tmp_path, sklearn):
    model = trained(tmp_path)
    rows, _ = matrix()
    spray, two_typos = model.predict(FEATURE_COLUMNS, [rows[1], rows[2]])
    assert spray["score"] > 0.5 > two_typos["score"]              # the supervised model tells them apart
    assert spray["anomaly_score"] == two_typos["anomaly_score"]   # the Isolation Forest does not


def test_tree_shap_explains_both_models(tmp_path, shap_library):
    model = trained(tmp_path)
    rows, _ = matrix()
    result = model.predict(FEATURE_COLUMNS, rows)[1]
    assert result["explanation"]["method"] == result["anomaly_explanation"]["method"] == SHAP_METHOD
    score = model.supervised.decision_function
    base = score(rows) - [sum(parts) for parts in model._contributions(model.supervised, score, rows, 1)]
    assert base.max() - base.min() < 1e-6   # one base value for all rows: the contributions add up to the score
    unusual = -model.anomaly.score_samples(rows)
    parts = [sum(row) for row in model._contributions(model.anomaly, None, rows, -1)]
    pairs = sorted(zip(unusual, parts, strict=True))
    assert pairs[0][1] < pairs[-1][1]       # the most unusual row has the larger sum: the sign is right


def test_the_fallback_explanation_says_it_is_not_shap(tmp_path, sklearn, monkeypatch):
    model = trained(tmp_path)
    monkeypatch.setattr(importlib.util, "find_spec", lambda name: None)   # as if shap were not installed
    model = Detector(model.supervised, model.anomaly, model.metadata)
    assert model.method == FALLBACK_METHOD
    result = model.predict(FEATURE_COLUMNS, matrix()[0][:2])[1]
    assert "not SHAP" in result["explanation"]["method"] and result["explanation"]["top_features"]


def test_metadata_has_stats_and_no_identifiers(tmp_path, sklearn):
    model = trained(tmp_path)
    assert model.supervised.min_samples_leaf == model.metadata["min_samples_leaf"] == 2
    text = (tmp_path / "a" / "metadata.json").read_text(encoding="utf-8")
    metadata = json.loads(text)
    assert metadata["feature_columns"] == list(FEATURE_COLUMNS) and metadata["seed"] == 42
    assert (metadata["train"]["malicious"], metadata["train"]["benign"]) == (40, 40)
    assert metadata["versions"]["scikit-learn"]
    assert "EXR-" not in text and "10.10." not in text


def test_predictions_keep_the_label_columns_next_to_the_scores(tmp_path, sklearn):
    trained(tmp_path)
    data = tmp_path / "data-a"
    rows, _ = matrix()
    kinds = [("EXR-20260101-R001", "0", "0", "", "", ""),
             ("EXR-20260101-R002", "0", "1", "spray", "T1110.003", "ip"),
             ("EXR-20260101-R003", "1", "1", "roast", "T1558.003", "hint")]
    labels = [(n, run, "ad", variant, "10.10.30.50", "", bad, stage, technique, reason)
              for n, (run, variant, bad, stage, technique, reason) in enumerate(kinds)]
    write_csv(data / "test_features.csv", FEATURE_COLUMNS, [rows[0], rows[1], rows[1]])
    write_csv(data / "test_labels.csv", LABEL_COLUMNS, labels)
    with score_split(tmp_path / "a", data).open(encoding="utf-8", newline="") as handle:
        written = list(csv.DictReader(handle))
    assert list(written[0]) == [*LABEL_COLUMNS, *SCORE_COLUMNS]
    assert [[row[name] for name in LABEL_COLUMNS] for row in written] == [[str(v) for v in row] for row in labels]
    assert [row["predicted_malicious"] for row in written] == ["0", "1", "1"]
    # Same features, other variant, stage, technique and label_reason: same scores.
    assert [written[1][name] for name in SCORE_COLUMNS] == [written[2][name] for name in SCORE_COLUMNS]


def test_one_class_is_refused():
    with pytest.raises(ValueError, match="both"):
        fit(FEATURE_COLUMNS, [[0.0] * len(FEATURE_COLUMNS)], [0])
