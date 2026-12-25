"""Train the two detectors on the train split only (G-04, SRS M06-02).

    python -m ml.train --dataset data/datasets/ --out data/models/

- HistGradientBoosting (supervised, class_weight="balanced"): the main detector for known attacks.
- Isolation Forest, trained on benign windows only: flags unusual windows, also from unseen attacks.

Writes model.joblib and metadata.json (no run IDs, IPs or user names). Test files are never opened.
"""

import argparse
import csv
import hashlib
import importlib.metadata
import json
import platform
from pathlib import Path
from statistics import median

from ml.features import FEATURE_COLUMNS, check_matrix

SEED = 42
# The sklearn default (20) is too large for 35 malicious training windows.
# 2 was chosen by leave-one-run-out cross-validation on TRAIN runs only.
MIN_SAMPLES_LEAF = 2


def library_versions() -> dict[str, str | None]:
    versions = {"python": platform.python_version()}
    for name in ("scikit-learn", "numpy", "joblib", "shap"):
        try:
            versions[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            versions[name] = None
    return versions


def read_table(dataset: Path, side: str) -> tuple[list[list[float]], list[dict[str, str]]]:
    """(feature rows, label rows), same order."""
    with (dataset / f"{side}_features.csv").open(encoding="utf-8", newline="") as handle:
        header, *lines = list(csv.reader(handle))
    check_matrix(header, lines)   # DEP-02
    with (dataset / f"{side}_labels.csv").open(encoding="utf-8", newline="") as handle:
        labels = list(csv.DictReader(handle))
    if len(labels) != len(lines):
        raise ValueError(f"{side}: {len(lines)} feature rows but {len(labels)} label rows")
    return [[float(value) for value in line] for line in lines], labels


def read_split(dataset: Path, side: str) -> tuple[list[list[float]], list[int]]:
    """For training: only the malicious column of the labels file. The other columns are never used."""
    rows, labels = read_table(dataset, side)
    return rows, [int(row["malicious"]) for row in labels]


def supervised_model(seed: int = SEED, min_samples_leaf: int = MIN_SAMPLES_LEAF):
    """The untrained supervised detector. train and select_leaf both use it, so their settings cannot differ."""
    from sklearn.ensemble import HistGradientBoostingClassifier

    return HistGradientBoostingClassifier(class_weight="balanced", early_stopping=False, random_state=seed,
                                          min_samples_leaf=min_samples_leaf)


def fit(columns, rows: list[list[float]], labels: list[int], seed: int = SEED):
    """(supervised model, anomaly model)."""
    check_matrix(columns, rows)   # DEP-02
    if set(labels) != {0, 1}:
        raise ValueError("the train split needs both benign (0) and malicious (1) windows")
    from sklearn.ensemble import IsolationForest

    supervised = supervised_model(seed)
    supervised.fit(rows, labels)
    anomaly = IsolationForest(random_state=seed)
    anomaly.fit([row for row, label in zip(rows, labels, strict=True) if label == 0])
    return supervised, anomaly


def train(dataset: Path, out: Path, seed: int = SEED) -> dict:
    rows, labels = read_split(dataset, "train")
    supervised, anomaly = fit(FEATURE_COLUMNS, rows, labels, seed)
    import joblib

    benign = [row for row, label in zip(rows, labels, strict=True) if label == 0]
    metadata = {
        "feature_columns": list(FEATURE_COLUMNS),
        "seed": seed,
        "min_samples_leaf": supervised.min_samples_leaf,   # supervised model only
        "versions": library_versions(),
        "train": {
            "windows": len(labels), "malicious": sum(labels), "benign": len(benign),
            "malicious_ratio": round(sum(labels) / len(labels), 4),
            "sha256": {name: hashlib.sha256((dataset / name).read_bytes()).hexdigest()
                       for name in ("train_features.csv", "train_labels.csv")},
        },
        # A normal value for each feature; the explanation fallback compares against it.
        "benign_median": [median(column) for column in zip(*benign, strict=True)],
    }
    out.mkdir(parents=True, exist_ok=True)
    joblib.dump({"supervised": supervised, "anomaly": anomaly}, out / "model.joblib")
    (out / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    return metadata


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m ml.train", description=__doc__.splitlines()[0])
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=SEED)
    args = parser.parse_args(argv)
    print(json.dumps(train(args.dataset, args.out, args.seed)["train"], indent=2))


if __name__ == "__main__":
    main()
