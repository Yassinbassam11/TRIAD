"""Label windows from the run list (G-03).

A window belongs to the one run it overlaps. It is malicious when that run is an attack and the entity is one of its
attacker IPs or target hosts. Label noise: normal activity on a target host during a run is labelled malicious too.

Dropped windows (never guessed), with the reason:
    two_runs     overlaps two runs, so it could end up on both sides of the train/test split
    near_run     within 30 s of a run it does not overlap (for a window inside a run: of another attack run)
    outside_run  overlaps no run, so it has no run_id to split by
"""

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import timedelta

from ml.runs import Run
from ml.windows import Window

GUARD = timedelta(seconds=30)


@dataclass(frozen=True)
class LabelledWindow:
    window: Window
    run_id: str
    scenario: str
    variant: bool
    malicious: bool


def overlaps(window: Window, run: Run) -> bool:
    return window.start < run.end and window.end > run.start


def near(window: Window, run: Run) -> bool:
    """The gap between a window and a run it does not overlap is 30 s or less."""
    return not overlaps(window, run) and window.start <= run.end + GUARD and window.end >= run.start - GUARD


def label_windows(windows: Iterable[Window], runs: list[Run]) -> tuple[list[LabelledWindow], Counter]:
    """Return the labelled windows and how many were dropped for each reason."""
    labelled: list[LabelledWindow] = []
    dropped: Counter = Counter()
    for window in windows:
        inside = [run for run in runs if overlaps(window, run)]
        if len(inside) > 1:
            dropped["two_runs"] += 1
        elif not inside:
            dropped["near_run" if any(near(window, run) for run in runs) else "outside_run"] += 1
        elif any(run.kind == "attack" and near(window, run) for run in runs):
            dropped["near_run"] += 1
        else:
            run = inside[0]
            malicious = run.kind == "attack" and (
                window.entity in run.attacker_ips or window.entity.lower() in run.target_hosts
            )
            labelled.append(LabelledWindow(window=window, run_id=run.run_id, scenario=run.scenario,
                                           variant=run.variant, malicious=malicious))
    return labelled, dropped
