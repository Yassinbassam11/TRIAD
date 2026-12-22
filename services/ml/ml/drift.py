"""Decision buckets for the unseen variant and per-feature drift (G-05, steps 3 and 4).

    python -m ml.drift --dataset data/datasets/ --out data/evaluation/

Buckets (from the supervised score and the Isolation Forest flag; the defaults are fixed, never tuned on test):
- alert:          score >= HIGH, or (score >= 0.5 and the Isolation Forest agrees).
- analyst review: not an alert, and either the two models disagree or the score is in the uncertain band
                  [BAND_LOW, BAND_HIGH]. Low confidence: a person looks at it.
- ignore:         everything else.
Analyst review is never auto-actioned: Blue SOAR must not use it as an input to automatic containment.

Drift: PSI of the variant windows against the TRAIN windows of the same class, one feature at a time, with bins from
train quantiles. PSI > 0.25 is a common rule of thumb for a big shift, not a statistical test.
"""

import argparse
import bisect
import math
from pathlib import Path

from ml.build_dataset import write_csv
from ml.features import FEATURE_COLUMNS
from ml.train import read_table

DEFAULT_THRESHOLD = 0.5
HIGH = 0.9
BAND_LOW, BAND_HIGH = 0.3, 0.7
BUCKETS = ("alert", "analyst review", "ignore")
BINS = 10
PSI_LIMIT = 0.25                  # rule of thumb
SMALL = 20
EPSILON = 1e-4                    # an empty bin would make the log infinite
AUTO_ACTION_NOTE = "Analyst review is never auto-actioned: Blue SOAR must not use it as an input to containment."


def bucket(score: float, anomalous: bool, high: float = HIGH, low: float = BAND_LOW, top: float = BAND_HIGH) -> str:
    if not 0 <= low <= top <= high <= 1:
        raise ValueError("thresholds must satisfy 0 <= band_low <= band_high <= high <= 1")
    supervised = score >= DEFAULT_THRESHOLD
    if score >= high or (supervised and anomalous):
        return "alert"
    if supervised != anomalous or low <= score <= top:
        return "analyst review"
    return "ignore"


def count_buckets(rows: list[dict], **limits) -> dict[str, int]:
    counts = dict.fromkeys(BUCKETS, 0)
    for row in rows:
        counts[bucket(row["score"], row["anomalous"], **limits)] += 1
    return counts


def bucket_table(rows: list[dict], **limits) -> list[dict]:
    """One line per group and bucket: counts, share, windows and runs behind the group."""
    out = []
    groups = (("attack", [r for r in rows if r["malicious"]]), ("benign", [r for r in rows if not r["malicious"]]))
    for group, part in groups:
        counts = count_buckets(part, **limits)
        for name in BUCKETS:
            out.append({"group": group, "bucket": name, "windows": counts[name],
                        "share": counts[name] / len(part) if part else None, "group_windows": len(part),
                        "runs": len({r["run_id"] for r in part})})
    return out


def blind_spot(counts: dict[str, int]) -> str:
    total = sum(counts.values())
    if not total:
        return "No variant attack windows: nothing to say about a blind spot."
    if counts["ignore"] * 2 > total:
        return (f"BLIND SPOT: {counts['ignore']} of {total} variant attack windows are ignored. The detectors mostly "
                "do not see this variant.")
    return (f"{counts['alert']} of {total} variant attack windows are alerts and {counts['analyst review']} go to "
            f"an analyst; {counts['ignore']} are ignored.")


def psi(train: list[float], new: list[float], bins: int = BINS) -> float:
    """Population stability index. Bin edges are train quantiles; repeated edges are merged."""
    if not train or not new:
        raise ValueError("PSI needs values on both sides")
    ordered = sorted(train)
    edges = sorted({ordered[min(len(ordered) - 1, len(ordered) * k // bins)] for k in range(1, bins)})

    def shares(values: list[float]) -> list[float]:
        counts = [0] * (len(edges) + 1)
        for value in values:
            counts[bisect.bisect_right(edges, value)] += 1
        return [max(count / len(values), EPSILON) for count in counts]

    return sum((n - t) * math.log(n / t) for t, n in zip(shares(train), shares(new), strict=True))


def drift_table(train_rows, train_malicious, new_rows, new_malicious, columns=FEATURE_COLUMNS) -> list[dict]:
    """PSI per feature and class. A class with no windows on either side is skipped and not reported as 0."""
    out = []
    for group, flag in (("attack", True), ("benign", False)):
        before = [r for r, m in zip(train_rows, train_malicious, strict=True) if m == flag]
        after = [r for r, m in zip(new_rows, new_malicious, strict=True) if m == flag]
        if not before or not after:
            continue
        for number, name in enumerate(columns):
            out.append({"group": group, "feature": name, "psi": psi([r[number] for r in before],
                                                                    [r[number] for r in after]),
                        "train_windows": len(before), "variant_windows": len(after)})
    return sorted(out, key=lambda r: -r["psi"])


def drift_summary(rows: list[dict]) -> str:
    if not rows:
        return "No drift numbers: no variant windows (or no train windows of the same class)."
    top = rows[0]
    over = sorted({f"{r['feature']} ({r['group']})" for r in rows if r["psi"] > PSI_LIMIT})
    small = sorted({r["group"] for r in rows if r["variant_windows"] < SMALL})
    text = (f"Max PSI {top['psi']:.3f} ({top['feature']}, {top['group']}). Above {PSI_LIMIT} (a rule of thumb, "
            f"not a test): {', '.join(over) if over else 'none'}.")
    return text + (f" SMALL SAMPLE: fewer than {SMALL} variant windows for {', '.join(small)}." if small else "")


def drift_report(dataset: Path, out: Path, top: int = 10) -> Path:
    train_x, train_labels = read_table(dataset, "train")
    test_x, test_labels = read_table(dataset, "test")
    if not train_x or not test_x:
        raise ValueError("empty train or test split: run ml.build_dataset first")
    picked = [n for n, row in enumerate(test_labels) if row["variant"] == "1"]
    table = drift_table(train_x, [row["malicious"] == "1" for row in train_labels],
                        [test_x[n] for n in picked], [test_labels[n]["malicious"] == "1" for n in picked])
    out.mkdir(parents=True, exist_ok=True)
    write_csv(out / "drift.csv", ("group", "feature", "psi", "train_windows", "variant_windows"),
              [tuple(r.values()) for r in table])
    lines = ["# Drift of the variant windows (G-05)", "", f"Variant windows: {len(picked)}.", "",
             drift_summary(table), "",
             "| group | feature | PSI | train windows | variant windows |", "|---|---|---|---|---|",
             *[f"| {r['group']} | {r['feature']} | {r['psi']:.3f} | {r['train_windows']} | {r['variant_windows']} |"
               for r in table[:top]], ""]
    (out / "drift.md").write_text("\n".join(lines), encoding="utf-8")
    return out / "drift.md"


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m ml.drift", description=__doc__.splitlines()[0])
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--out", type=Path, default=Path("data/evaluation"))
    args = parser.parse_args(argv)
    print(drift_report(args.dataset, args.out))


if __name__ == "__main__":
    main()
