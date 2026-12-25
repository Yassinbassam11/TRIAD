"""Compare min_samples_leaf values by leave-one-run-out cross-validation on the TRAIN split (G-05).

    python -m ml.select_leaf --data data/datasets/

Each train run is left out once. The supervised model (same settings as train.py) is fitted on the other runs and
scores the left-out run at threshold 0.5. The counts of all runs are added up. Only train_features.csv and
train_labels.csv are read: test files are never opened. Prints totals only, no rows and no run IDs.
"""

import argparse
from pathlib import Path

from ml.evaluate import DEFAULT_THRESHOLD, confusion, confusion_warning, table, views
from ml.train import SEED, read_table, supervised_model

LEAF_VALUES = (20, 10, 5, 2, 1)
COLUMNS = ["view", "min_samples_leaf", "tp", "fp", "fn", "precision", "recall", "f1"]


def cross_validate(rows: list[list[float]], labels: list[dict], min_samples_leaf: int, seed: int = SEED) -> list[dict]:
    """One scored window per train window, each scored by a model that did not see any window of its run."""
    runs = sorted({label["run_id"] for label in labels})
    scored = []
    for held_out in runs:
        others = [(row, int(label["malicious"])) for row, label in zip(rows, labels, strict=True)
                  if label["run_id"] != held_out]
        if {bad for _, bad in others} != {0, 1}:
            raise ValueError("with one run left out, the other runs need both benign and malicious windows")
        model = supervised_model(seed, min_samples_leaf)
        model.fit([row for row, _ in others], [bad for _, bad in others])
        held = [(row, label) for row, label in zip(rows, labels, strict=True) if label["run_id"] == held_out]
        scores = model.predict_proba([row for row, _ in held])[:, 1]
        scored += [{"run_id": held_out, "malicious": label["malicious"] == "1", "label_reason": label["label_reason"],
                    "score": float(score)} for (_, label), score in zip(held, scores, strict=True)]
    return scored


def compare(rows: list[list[float]], labels: list[dict], seed: int = SEED) -> list[dict]:
    """One line per view (leak-free, all) and value of min_samples_leaf."""
    results = {leaf: views(cross_validate(rows, labels, leaf, seed)) for leaf in LEAF_VALUES}
    return [{"view": view, "min_samples_leaf": leaf,
             **confusion(results[leaf][view], lambda r: r["score"] >= DEFAULT_THRESHOLD)}
            for view in ("leak_free", "all") for leaf in LEAF_VALUES]


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m ml.select_leaf", description=__doc__.splitlines()[0])
    parser.add_argument("--data", type=Path, required=True, help="dataset folder; only the train files are read")
    parser.add_argument("--seed", type=int, default=SEED)
    args = parser.parse_args(argv)
    rows, labels = read_table(args.data, "train")   # DEP-02: read_table checks the columns
    print(f"Leave-one-run-out on TRAIN only: {len(rows)} windows, {len({label['run_id'] for label in labels})} runs, "
          f"seed {args.seed}, threshold {DEFAULT_THRESHOLD}.")
    print(table(compare(rows, labels, args.seed), COLUMNS, confusion_warning))


if __name__ == "__main__":
    main()
