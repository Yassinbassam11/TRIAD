"""Split train and test by run, so no run is on both sides (G-03).

For each scenario, attack runs and benign runs are split separately. Runs are ordered by
sha256("<seed>:<run_id>") and the first 30 % (rounded up) go to test, but at least one run stays in train.
A group with a single run goes to train. Variant runs (the unseen attacks) always go to test.
"""

import hashlib

from ml.runs import SCENARIOS, Run

SEED = 42
TEST_PERCENT = 30
MIN_ATTACK_RUNS = 2   # per scenario, not counting variants: one to train on and one to test on


class SplitError(ValueError):
    """The runs cannot give a fair split."""


def split_runs(runs: list[Run], seed: int = SEED) -> dict[str, str]:
    """run_id -> "train" or "test"."""
    split = {run.run_id: "test" for run in runs if run.variant}
    for scenario in SCENARIOS:
        in_scenario = [run for run in runs if run.scenario == scenario]
        if not in_scenario:
            continue
        for kind in ("attack", "benign"):
            ids = sorted((run.run_id for run in in_scenario if run.kind == kind and not run.variant),
                         key=lambda run_id: hashlib.sha256(f"{seed}:{run_id}".encode()).hexdigest())
            if kind == "attack" and len(ids) < MIN_ATTACK_RUNS:
                raise SplitError(f"scenario {scenario!r} has {len(ids)} completed attack run(s) without the "
                                 f"variants; at least {MIN_ATTACK_RUNS} are needed for train and test")
            test_count = min((len(ids) * TEST_PERCENT + 99) // 100, max(len(ids) - 1, 0))
            split |= {run_id: "test" if position < test_count else "train" for position, run_id in enumerate(ids)}
    return split
