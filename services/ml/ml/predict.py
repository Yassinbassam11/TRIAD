"""Score windows and explain each score (G-04, SRS M06-02, M06-03).

    python -m ml.predict --dataset data/datasets/ --models data/models/ [--split test]

Writes <split>_predictions.csv: the label columns as they are (run, variant, stage, technique, label_reason, for the
G-05 reports) and the scores next to them. The model only gets FEATURE_COLUMNS.

Explanations are TreeSHAP values when shap is installed. Without it, a simpler fallback is used and named in the
output: how much the score changes when one feature is set back to its usual benign value. It is not SHAP.
TreeSHAP units: log-odds for the supervised model (they add up to its score); for the Isolation Forest, tree path
length with the sign turned, so compare them with each other, not with anomaly_score.
Only load model files that you trained yourself: joblib files can run code.
"""

import argparse
import importlib.util
import json
from pathlib import Path

from ml.build_dataset import LABEL_COLUMNS, write_csv
from ml.features import FEATURE_COLUMNS, check_matrix
from ml.train import read_table

TOP = 5
SCORE_COLUMNS = ("score", "predicted_malicious", "anomaly_score", "anomalous")
SHAP_METHOD = "tree_shap"
FALLBACK_METHOD = "benign_median_replacement (not SHAP: shap is not installed)"


class Detector:
    def __init__(self, supervised, anomaly, metadata: dict):
        check_matrix(metadata["feature_columns"], [])   # a model trained on other columns is refused
        self.supervised, self.anomaly, self.metadata = supervised, anomaly, metadata
        self.method = SHAP_METHOD if importlib.util.find_spec("shap") else FALLBACK_METHOD

    @classmethod
    def load(cls, folder: Path) -> "Detector":
        import joblib

        metadata = json.loads((folder / "metadata.json").read_text(encoding="utf-8"))
        models = joblib.load(folder / "model.joblib")
        return cls(models["supervised"], models["anomaly"], metadata)

    def _contributions(self, model, score, rows, sign: int) -> list[list[float]]:
        """One number per row and feature. Positive pushes towards "malicious" or "unusual"."""
        if self.method == SHAP_METHOD:
            import numpy as np
            import shap

            return (sign * shap.TreeExplainer(model).shap_values(np.asarray(rows, dtype=float))).tolist()
        base, full = self.metadata["benign_median"], score(rows)
        changes = [full - score([[*row[:i], base[i], *row[i + 1:]] for row in rows]) for i in range(len(base))]
        return [[float(change[number]) for change in changes] for number in range(len(rows))]

    def predict(self, columns, rows: list[list[float]]) -> list[dict]:
        """One result per row, in the same order. `columns` must be FEATURE_COLUMNS (DEP-02)."""
        check_matrix(columns, rows)
        if not rows:
            return []

        def unusual(matrix):
            return -self.anomaly.score_samples(matrix)   # higher = more unusual

        probabilities = self.supervised.predict_proba(rows)[:, 1]
        scores = unusual(rows)
        flags = self.anomaly.predict(rows)   # -1 = unusual
        # SHAP explains the forest's path length, which is high for NORMAL rows, so its sign is turned.
        why = self._contributions(self.supervised, self.supervised.decision_function, rows, 1)
        why_unusual = self._contributions(self.anomaly, unusual, rows, -1)
        return [
            {"score": float(probability), "malicious": bool(probability >= 0.5),
             "anomaly_score": float(scores[n]), "anomalous": bool(flags[n] == -1),
             "explanation": {"method": self.method, "top_features": top_features(rows[n], why[n])},
             "anomaly_explanation": {"method": self.method, "top_features": top_features(rows[n], why_unusual[n])}}
            for n, probability in enumerate(probabilities)
        ]


def top_features(row: list[float], contributions: list[float]) -> list[dict]:
    """The strongest features first; features that changed nothing are left out."""
    ranked = sorted(zip(FEATURE_COLUMNS, row, contributions, strict=True), key=lambda item: -abs(item[2]))
    return [{"feature": name, "value": value, "contribution": part} for name, value, part in ranked[:TOP] if part]


def score_split(models: Path, dataset: Path, side: str = "test") -> Path:
    rows, labels = read_table(dataset, side)
    results = Detector.load(models).predict(FEATURE_COLUMNS, rows)
    path = dataset / f"{side}_predictions.csv"
    write_csv(path, (*LABEL_COLUMNS, *SCORE_COLUMNS), [
        (*(label[name] for name in LABEL_COLUMNS), result["score"], int(result["malicious"]),
         result["anomaly_score"], int(result["anomalous"]))
        for label, result in zip(labels, results, strict=True)
    ])
    return path


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m ml.predict", description=__doc__.splitlines()[0])
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--models", type=Path, required=True)
    parser.add_argument("--split", choices=("train", "test"), default="test")
    args = parser.parse_args(argv)
    print(score_split(args.models, args.dataset, args.split))


if __name__ == "__main__":
    main()
