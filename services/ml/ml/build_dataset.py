"""Build the dataset from the run list and the normalized events (G-03).

    python -m ml.build_dataset --runs runs.jsonl --events events.jsonl more.jsonl.gz --out data/datasets/

Writes <split>_features.csv (only FEATURE_COLUMNS), <split>_labels.csv (same row order) and stats.json.
Error messages give a file name and line number, never the content of an event.
"""

import argparse
import csv
import hashlib
import json
from pathlib import Path

from ml.features import FEATURE_COLUMNS, build_tables, check_matrix
from ml.labels import label_windows
from ml.runs import Run, load_runs, read_jsonl
from ml.split import SEED, split_runs
from ml.windows import WINDOW, entity_of, make_windows

LABEL_COLUMNS = ("row", "run_id", "scenario", "variant", "entity", "window_start_utc", "malicious",
                 "stage", "technique")


def load_events(path: Path) -> list[dict]:
    events = []
    for number, line in read_jsonl(path):
        try:
            event = json.loads(line)
            if not all(isinstance(event[name], str) for name in ("event_id", "timestamp_utc", "host_id")):
                raise TypeError
            if not event["timestamp_utc"].endswith("Z"):
                raise ValueError
            entity_of(event)   # refuses a src_ip that is not an address
        except (ValueError, KeyError, TypeError):
            raise ValueError(f"events file {path.name}, line {number}: not a normalized event") from None
        events.append(event)
    return events


def stage_names(run: Run, start, malicious: bool) -> tuple[str, str]:
    """Names and techniques of the stages a malicious window overlaps, joined with ';'."""
    stages = [s for s in run.stages if malicious and start < s.end and start + WINDOW > s.start]
    return ";".join(s.name for s in stages), ";".join(s.technique for s in stages)


def write_csv(path: Path, columns, rows) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(columns)
        writer.writerows(rows)


def build(runs_path: Path, events_paths: list[Path], out: Path, seed: int = SEED) -> dict:
    inputs = [runs_path, *events_paths]
    if len({p.name for p in inputs}) != len(inputs):
        raise ValueError("input files need different names: stats.json lists each checksum by file name")
    runs = load_runs(runs_path)
    split = split_runs(runs, seed)
    by_id = {run.run_id: run for run in runs}
    events = [event for path in events_paths for event in load_events(path)]
    labelled, dropped = label_windows(make_windows(events), runs)   # make_windows drops repeated event_ids
    matrix, info = build_tables(labelled)

    out.mkdir(parents=True, exist_ok=True)
    stats = {"seed": seed, "dropped_windows": dict(sorted(dropped.items())), "splits": {},
             "sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs}}
    for side in ("train", "test"):
        picked = [i for i, row in enumerate(info) if split[row.run_id] == side]
        features = [matrix[i] for i in picked]
        check_matrix(FEATURE_COLUMNS, features)
        write_csv(out / f"{side}_features.csv", FEATURE_COLUMNS, features)
        write_csv(out / f"{side}_labels.csv", LABEL_COLUMNS, [
            (number, row.run_id, row.scenario, int(row.variant), row.entity,
             row.window_start.strftime("%Y-%m-%dT%H:%M:%SZ"), int(row.malicious),
             *stage_names(by_id[row.run_id], row.window_start, row.malicious))
            for number, row in enumerate(info[i] for i in picked)
        ])
        malicious = sum(info[i].malicious for i in picked)
        stats["splits"][side] = {
            "windows": len(picked), "malicious": malicious, "benign": len(picked) - malicious,
            "malicious_ratio": round(malicious / len(picked), 4) if picked else None,
            "runs": sorted(run_id for run_id, where in split.items() if where == side),
            "benign_runs": sum(split[run.run_id] == side for run in runs if run.kind == "benign"),
        }
    # An attack run without a malicious window usually means a wrong clock, IP or host name in the run list.
    found = {row.run_id for row in info if row.malicious}
    stats["attack_runs_without_malicious_windows"] = sorted(
        run.run_id for run in runs if run.kind == "attack" and run.run_id not in found)
    (out / "stats.json").write_text(json.dumps(stats, indent=2) + "\n", encoding="utf-8")
    return stats


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m ml.build_dataset", description=__doc__.splitlines()[0])
    parser.add_argument("--runs", type=Path, required=True)
    parser.add_argument("--events", type=Path, nargs="+", required=True, help=".jsonl or .jsonl.gz files")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=SEED)
    args = parser.parse_args(argv)
    print(json.dumps(build(args.runs, args.events, args.out, args.seed), indent=2))


if __name__ == "__main__":
    main()
