# services/ml: Blue ML (G-03, G-04)

Owner: Ganna. Dataset details: [data/DATASHEET_blue_windows.md](../../data/DATASHEET_blue_windows.md).

PowerShell, from the repository root:

    pip install -r services/ml/requirements.txt
    $env:PYTHONPATH = "services/ml"
    python -m ml.build_dataset --runs data/datasets/runs.jsonl --events data/datasets/events.jsonl.gz --out data/datasets/
    python -m ml.train --dataset data/datasets/ --out data/models/

`data/datasets/` and `data/models/` are git-ignored. Copy the class ratio that `train` prints into the datasheet.

Use the model (the columns must be `FEATURE_COLUMNS`, DEP-02):

    from ml.features import FEATURE_COLUMNS
    from ml.predict import Detector
    results = Detector.load(Path("data/models")).predict(FEATURE_COLUMNS, rows)

Each result has `score` (supervised), `anomaly_score` (Isolation Forest) and the top features behind both.
Explanations use TreeSHAP when `shap` is installed; otherwise `method` says that a fallback was used.
Only load model files that you trained yourself: a joblib file can run code.
