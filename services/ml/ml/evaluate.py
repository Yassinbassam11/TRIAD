"""Evaluate the detectors on the test predictions (G-05, SRS M06-05).

    python -m ml.evaluate --predictions data/datasets/test_predictions.csv --out data/evaluation/
        [--train-predictions data/datasets/train_predictions.csv --budget 0.01]

Reads the file that `ml.predict` wrote. Writes report.md and CSV tables (and sweep.png if matplotlib is installed).

Rules:
- Headline numbers use windows of normal runs only. Variant windows have their own section.
- Views: all windows; leak-free (benign + label_reason "ip"; "hint" rows are left out, not counted as benign);
  per technique and per scenario.
- Supervised model: score >= 0.5. Isolation Forest: its own `anomalous` flag.
- The threshold sweep is a curve. The operating point is the fixed default 0.5. It must not be tuned on the test
  set. An optional alert-budget threshold is computed from the train predictions only.
"""

import argparse
import csv
from pathlib import Path

from ml.drift import AUTO_ACTION_NOTE, BAND_HIGH, BAND_LOW, HIGH, blind_spot, bucket_table, count_buckets

DEFAULT_THRESHOLD = 0.5
SMALL = 20                        # fewer windows than this: small sample warning
NOT_MEASURABLE = {"T1557.002": "ARP spoofing has no feature of its own; "
                               "its windows are excluded from the per-technique table only"}
REQUIRED = ("run_id", "scenario", "variant", "malicious", "technique", "label_reason", "score", "anomalous")
THRESHOLDS = [n / 20 for n in range(21)]


def read_predictions(path: Path) -> list[dict]:
    """Read the CSV and turn the columns into numbers and booleans. An empty file is an error."""
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        missing = [name for name in REQUIRED if name not in (reader.fieldnames or [])]
        if missing:
            raise ValueError(f"{path}: missing columns {missing}")
        rows = [{**row, "variant": row["variant"] == "1", "malicious": row["malicious"] == "1",
                 "anomalous": row["anomalous"] == "1", "score": float(row["score"])} for row in reader]
    if not rows:
        raise ValueError(f"{path}: no prediction rows; run ml.predict first")
    return rows


def divide(top: float, bottom: float) -> float | None:
    return top / bottom if bottom else None


def confusion(rows: list[dict], predict) -> dict:
    """TP/FP/TN/FN and the four metrics. A metric with an empty denominator is None (shown as n/a)."""
    tp = sum(1 for r in rows if r["malicious"] and predict(r))
    fn = sum(1 for r in rows if r["malicious"] and not predict(r))
    fp = sum(1 for r in rows if not r["malicious"] and predict(r))
    tn = sum(1 for r in rows if not r["malicious"] and not predict(r))
    precision, recall = divide(tp, tp + fp), divide(tp, tp + fn)
    f1 = divide(2 * precision * recall, precision + recall) if precision is not None and recall is not None else None
    return {"windows": len(rows), "runs": len({r["run_id"] for r in rows}), "tp": tp, "fp": fp, "tn": tn, "fn": fn,
            "precision": precision, "recall": recall, "f1": f1, "accuracy": divide(tp + tn, len(rows)),
            "false_alarm_rate": divide(fp, fp + tn)}


MODELS = {"supervised": lambda r: r["score"] >= DEFAULT_THRESHOLD, "isolation_forest": lambda r: r["anomalous"]}


def leak_free(rows: list[dict]) -> list[dict]:
    """Benign rows and "ip" rows. "hint" rows are left out: they are not benign, and their label comes from a hint."""
    return [r for r in rows if not r["malicious"] or r["label_reason"] == "ip"]


def split_variant(rows: list[dict]) -> tuple[list[dict], list[dict]]:
    return [r for r in rows if not r["variant"]], [r for r in rows if r["variant"]]


def views(normal: list[dict]) -> dict[str, list[dict]]:
    return {"all": normal, "leak_free": leak_free(normal)}


def headline(rows: list[dict]) -> list[dict]:
    return [{"view": view, "model": model, **confusion(part, predict)}
            for view, part in views(rows).items() for model, predict in MODELS.items()]


def recall_by(rows: list[dict], key: str, skip: set[str] = frozenset()) -> list[dict]:
    """Recall of both models for each value of `key`, over malicious windows only."""
    out = []
    for value in sorted({r[key] for r in rows if r["malicious"]} - skip):
        part = [r for r in rows if r["malicious"] and r[key] == value]
        out.append({key: value, "windows": len(part), "runs": len({r["run_id"] for r in part}),
                    "ip_windows": sum(r["label_reason"] == "ip" for r in part),
                    **{f"recall_{model}": divide(sum(bool(predict(r)) for r in part), len(part))
                       for model, predict in MODELS.items()}})
    return out


def sweep(rows: list[dict], thresholds=THRESHOLDS) -> list[dict]:
    """Supervised model at each threshold. A curve for the report, not a place to choose the operating point."""
    return [{"threshold": t, **confusion(rows, lambda r, t=t: r["score"] >= t)} for t in thresholds]


def budget_threshold(train_rows: list[dict], budget: float) -> float | None:
    """Lowest threshold whose false-alarm rate on TRAIN benign windows is at most `budget`. Test data is not used."""
    benign = sorted(r["score"] for r in train_rows if not r["malicious"] and not r["variant"])
    if not benign:
        return None
    for t in THRESHOLDS:
        if sum(score >= t for score in benign) / len(benign) <= budget:
            return t
    return None


def show(value) -> str:
    if value is None:
        return "n/a"
    return f"{value:.3f}" if isinstance(value, float) else str(value)


def warning(windows: int, positives: int | None = None, negatives: int | None = None) -> str:
    small = [name for name, n in (("windows", windows), ("malicious", positives), ("benign", negatives))
             if n is not None and n < SMALL]
    return "SMALL SAMPLE (" + ", ".join(small) + f" < {SMALL})" if small else ""


def table(rows: list[dict], columns: list[str], warn=None) -> str:
    lines = ["| " + " | ".join([*columns, "note"]) + " |", "|" + "---|" * (len(columns) + 1)]
    for row in rows:
        lines.append("| " + " | ".join([*(show(row[c]) for c in columns), warn(row) if warn else ""]) + " |")
    return "\n".join(lines)


def confusion_warning(row: dict) -> str:
    return warning(row["windows"], row["tp"] + row["fn"], row["tn"] + row["fp"])


def write_csv(path: Path, rows: list[dict]) -> None:
    if not rows:
        return
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def figure(rows: list[dict], path: Path) -> bool:
    """Draw the sweep if matplotlib is installed. Returns False if it is not."""
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return False
    fig, axes = plt.subplots(1, 2, figsize=(10, 4.6))
    t = [r["threshold"] for r in rows]
    for name in ("precision", "recall", "f1"):
        axes[0].plot(t, [r[name] if r[name] is not None else float("nan") for r in rows], label=name)
    axes[0].axvline(DEFAULT_THRESHOLD, color="grey", linestyle="--", label="default 0.5")
    axes[0].set_xlabel("threshold")
    axes[0].legend()
    axes[1].plot(t, [r["fp"] for r in rows])
    axes[1].axvline(DEFAULT_THRESHOLD, color="grey", linestyle="--")
    axes[1].set_xlabel("threshold")
    axes[1].set_ylabel("false alarms (benign windows)")
    first = rows[0]
    note = warning(first["windows"], first["tp"] + first["fn"], first["tn"] + first["fp"])
    axes[0].set_ylabel("score")
    axes[0].set_title("Precision, recall, F1")
    axes[1].set_title("False alarms")
    fig.suptitle(f"Supervised model, leak-free subset: {first['windows']} windows, {first['runs']} runs"
                 + (f"\n{note}" if note else "") + "\nThreshold sweep, not an operating point (default 0.5)",
                 fontsize=9)
    fig.tight_layout(rect=(0, 0, 1, 0.94))
    fig.savefig(path, dpi=150)
    plt.close(fig)
    return True


METRICS = ["windows", "runs", "tp", "fp", "tn", "fn", "precision", "recall", "f1", "accuracy"]


def evaluate(rows: list[dict], out: Path, train_rows: list[dict] | None = None, budget: float = 0.01,
             limits: dict | None = None) -> Path:
    if not rows:
        raise ValueError("no prediction rows to evaluate")
    out.mkdir(parents=True, exist_ok=True)
    normal, variant = split_variant(rows)
    if not normal:
        raise ValueError("all rows are variant windows: no headline numbers can be computed")
    head, lf = headline(normal), leak_free(normal)
    by_technique = recall_by(normal, "technique", set(NOT_MEASURABLE))
    by_scenario = recall_by(normal, "scenario")
    curves = {"all": sweep(normal), "leak_free": sweep(lf)}
    variant_table = [{"model": model, **confusion(variant, predict)} for model, predict in MODELS.items()] \
        if variant else []
    for name, data in (("headline", head), ("per_technique", by_technique), ("per_scenario", by_scenario),
                       ("variant", variant_table), ("sweep_all", curves["all"]),
                       ("sweep_leak_free", curves["leak_free"])):
        write_csv(out / f"{name}.csv", data)
    drawn = figure(curves["leak_free"], out / "sweep_leak_free.png")

    chosen = budget_threshold(train_rows, budget) if train_rows else None
    present = sorted({r["technique"] for r in rows if r["technique"] in NOT_MEASURABLE} | set(NOT_MEASURABLE))
    hints = sum(1 for r in normal if r["malicious"] and r["label_reason"] != "ip")
    text = [
        "# Evaluation report (G-05, M06-05)", "",
        f"Test windows: {len(rows)} in {len({r['run_id'] for r in rows})} runs; normal: {len(normal)}; "
        f"variant: {len(variant)}. Supervised model at threshold {DEFAULT_THRESHOLD}; Isolation Forest at its own "
        "default rule. Headline numbers use normal (non-variant) windows only.", "",
        "## Headline: leak-free subset", "",
        "Benign windows plus malicious windows labelled by attacker IP. Windows labelled only by a `mitre_hint` "
        f"are left out ({hints} windows), not counted as benign.", "",
        table([r for r in head if r["view"] == "leak_free"], ["model", *METRICS], confusion_warning), "",
        "## All test windows (normal runs)", "",
        "Includes hint-labelled windows, so the label and a feature can share the same source. Read with care.", "",
        table([r for r in head if r["view"] == "all"], ["model", *METRICS], confusion_warning), "",
        "## Recall per technique", "",
        "Malicious normal windows only. `ip_windows` is the part labelled by attacker IP.", "",
        table(by_technique, ["technique", "windows", "runs", "ip_windows", "recall_supervised",
                             "recall_isolation_forest"], lambda r: warning(r["windows"])), "",
        "Left out of the per-technique table:", "",
        *[f"- {name}: {NOT_MEASURABLE[name]}" for name in present], "",
        "## Recall per scenario", "",
        table(by_scenario, ["scenario", "windows", "runs", "ip_windows", "recall_supervised",
                            "recall_isolation_forest"], lambda r: warning(r["windows"])), "",
        "## Threshold sweep (supervised model, leak-free subset)", "",
        "This is a curve, not a tuning step. The operating point is the fixed default "
        f"{DEFAULT_THRESHOLD}. Do NOT pick a threshold from this table and report the result on the same test "
        "set: that would be tuned on the test set. Full tables: `sweep_leak_free.csv`, `sweep_all.csv`.", "",
        table([r for r in curves["leak_free"]],
              ["threshold", "tp", "fp", "tn", "fn", "precision", "recall", "f1", "false_alarm_rate"],
              confusion_warning), "",
        f"Figure: {'sweep_leak_free.png' if drawn else 'not written (matplotlib is not installed)'}.", "",
    ]
    if train_rows is None:
        text += ["Alert-budget threshold: not computed (no `--train-predictions`).", ""]
    elif chosen is None:
        text += [f"Alert-budget threshold: no threshold keeps the TRAIN false-alarm rate at or below {budget}.", ""]
    else:
        text += [f"Alert-budget threshold: {chosen} keeps the false-alarm rate on TRAIN benign windows at or below "
                 f"{budget}. It comes from train data only. Its test numbers are in the sweep row of the same "
                 "threshold. TRAIN benign windows are optimistic for the supervised model (it saw them in "
                 "training), so this threshold is informational, not a final operating point.", ""]
    text += ["## Variant windows (separate, never in the headline)", ""]
    text += [table(variant_table, ["model", *METRICS], confusion_warning)] if variant else ["No variant windows."]
    limits = limits or {}
    shown = {"high": HIGH, "low": BAND_LOW, "top": BAND_HIGH, **limits}
    columns = ["group", "bucket", "windows", "share", "group_windows", "runs"]
    normal_buckets, variant_buckets = bucket_table(normal, **limits), bucket_table(variant, **limits)
    write_csv(out / "buckets_normal.csv", normal_buckets)
    write_csv(out / "buckets_variant.csv", variant_buckets)
    attack_counts = count_buckets([r for r in variant if r["malicious"]], **limits)
    text += ["", "## Decision buckets", "",
             f"alert: score >= {shown['high']}, or score >= {DEFAULT_THRESHOLD} and the Isolation Forest agrees. "
             f"analyst review: the models disagree, or the score is in [{shown['low']}, {shown['top']}]. "
             "ignore: the rest. These limits are fixed defaults and must not be tuned on the test set. "
             + AUTO_ACTION_NOTE, "",
             "Normal test windows (false alarms = benign windows in `alert`; review is a workload, not an alert):", "",
             table(normal_buckets, columns, lambda r: warning(r["group_windows"])), "",
             "Variant windows:", "",
             table(variant_buckets, columns, lambda r: warning(r["group_windows"])) if variant
             else "No variant windows.",
             "", blind_spot(attack_counts) if variant else "No variant windows: no blind-spot statement.", "",
             "Feature drift of the variant windows: run `python -m ml.drift` (needs the feature files).", ""]
    (out / "report.md").write_text("\n".join(text) + "\n", encoding="utf-8")
    return out / "report.md"


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m ml.evaluate", description=__doc__.splitlines()[0])
    parser.add_argument("--predictions", type=Path, required=True)
    parser.add_argument("--out", type=Path, default=Path("data/evaluation"))
    parser.add_argument("--train-predictions", type=Path)
    parser.add_argument("--budget", type=float, default=0.01, help="target false-alarm rate on train benign windows")
    parser.add_argument("--high", type=float, default=HIGH, help="score that is an alert on its own")
    parser.add_argument("--band-low", type=float, default=BAND_LOW, help="start of the uncertain band")
    parser.add_argument("--band-high", type=float, default=BAND_HIGH, help="end of the uncertain band")
    args = parser.parse_args(argv)
    limits = {"high": args.high, "low": args.band_low, "top": args.band_high}
    train = read_predictions(args.train_predictions) if args.train_predictions else None
    print(evaluate(read_predictions(args.predictions), args.out, train, args.budget, limits))


if __name__ == "__main__":
    main()
