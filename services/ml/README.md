# services/ml: Blue ML (G-03, G-04)

Owner: Ganna. Dataset details: [data/DATASHEET_blue_windows.md](../../data/DATASHEET_blue_windows.md).

PowerShell, from the repository root:

    pip install -r services/ml/requirements.txt
    $env:PYTHONPATH = "services/ml"
    python -m ml.build_dataset --runs data/datasets/runs.jsonl --events data/datasets/events.jsonl.gz --out data/datasets/
    python -m ml.train --dataset data/datasets/ --out data/models/
    python -m ml.predict --dataset data/datasets/ --models data/models/

`data/datasets/` and `data/models/` are git-ignored. Copy the class ratio that `train` prints into the datasheet.

`predict` writes `data/datasets/test_predictions.csv`: the label columns (`variant`, `stage`, `technique`,
`label_reason`, ...) and the scores, so G-05 can report per technique, the leak-free subset (benign and `ip` rows)
and the variant runs.

Evaluate (G-05), after `ml.predict`:

    python -m ml.evaluate --predictions data/datasets/test_predictions.csv --out data/evaluation/

It writes `report.md` and CSV tables (`headline`, `per_technique`, `per_scenario`, `variant`, `sweep_*`) to `data/evaluation/`
(git-ignored; copy the aggregate numbers into `docs/evidence/` yourself). `sweep_leak_free.png` is written only if matplotlib
is installed. The headline is the leak-free subset. Do not tune the threshold on the test set: `--train-predictions` and
`--budget` compute an alert-budget threshold from train data. Train benign windows are optimistic for the supervised model (it saw them in training), so that threshold is informational, not a final operating point.

Use the model (the columns must be `FEATURE_COLUMNS`, DEP-02):

    from ml.features import FEATURE_COLUMNS
    from ml.predict import Detector
    results = Detector.load(Path("data/models")).predict(FEATURE_COLUMNS, rows)

Each result has `score` (supervised), `anomaly_score` (Isolation Forest) and the top features behind both.
Explanations use TreeSHAP when `shap` is installed; otherwise `method` says that a fallback was used.
TreeSHAP units are log-odds (supervised) and tree path length (Isolation Forest), not `anomaly_score` units.
Only load model files that you trained yourself: a joblib file can run code.
