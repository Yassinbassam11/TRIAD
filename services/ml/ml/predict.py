"""Score windows and explain each score (G-04, SRS M06-02, M06-03).

Explanations are TreeSHAP values when shap is installed. Without it, a simpler fallback is used and named in the
output: how much the score changes when one feature is set back to its usual benign value. It is not SHAP.
Only load model files that you trained yourself: joblib files can run code.
"""

import importlib.util
import json
from pathlib import Path

from ml.features import FEATURE_COLUMNS, check_matrix

TOP = 5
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
            import shap

            return (sign * shap.TreeExplainer(model).shap_values(rows)).tolist()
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
