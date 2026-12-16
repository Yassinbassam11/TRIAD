"""Label windows from the run list (G-03).

A window belongs to the one run it overlaps. In a benign run it is benign. In an attack run it is malicious when it
overlaps a stage AND one of:
    a) the entity is an attacker IP;
    b) an event in it has an attacker IP as source or destination;
    c) an event in it has a mitre_hint equal to the stage technique or its parent (T1548 matches T1548.003).
Every other window of an attack run is ambiguous: dropped, never labelled benign or malicious.
mitre_hint is read here for the label only. A malicious window records why: "ip" (rule a or b) or "hint" (only
rule c).

Dropped windows (never guessed), with the reason:
    ambiguous    inside an attack run, but not malicious by the rule above (also between stages)
    two_runs     overlaps two runs, so it could end up on both sides of the train/test split
    near_run     within 30 s of a run it does not overlap (for a window inside a run: of another attack run)
    outside_run  overlaps no run, so it has no run_id to split by
"""

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import timedelta

from ml.runs import Run, Stage
from ml.windows import Window

GUARD = timedelta(seconds=30)


@dataclass(frozen=True)
class LabelledWindow:
    window: Window
    run_id: str
    scenario: str
    variant: bool
    malicious: bool
    stage: Stage | None = None   # the matched stage
    reason: str = ""             # "ip", "hint", "" if benign


def overlaps(window: Window, run: Run) -> bool:
    return window.start < run.end and window.end > run.start


def near(window: Window, run: Run) -> bool:
    """The gap between a window and a run it does not overlap is 30 s or less."""
    return not overlaps(window, run) and window.start <= run.end + GUARD and window.end >= run.start - GUARD


def matched_stage(window: Window, run: Run) -> tuple[Stage | None, str]:
    """The earliest stage that makes this window malicious and the reason, or (None, "")."""
    attacker = window.entity in run.attacker_ips or any(
        event.get(field) in run.attacker_ips for event in window.events for field in ("src_ip", "dst_ip"))
    hints = {event.get("mitre_hint") for event in window.events}
    matched = [
        stage for stage in run.stages
        if window.start < stage.end and window.end > stage.start
        and (attacker or hints & {stage.technique, stage.technique.split(".")[0]})
    ]
    first = min(matched, key=lambda stage: (stage.start, stage.end, stage.name), default=None)
    return first, "" if first is None else "ip" if attacker else "hint"


def label_windows(windows: Iterable[Window], runs: list[Run]) -> tuple[list[LabelledWindow], Counter, Counter]:
    """Return the labelled windows, the dropped count per reason, and the ambiguous count per (scenario, run_id)."""
    labelled: list[LabelledWindow] = []
    dropped: Counter = Counter()
    ambiguous: Counter = Counter()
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
            stage, reason = matched_stage(window, run) if run.kind == "attack" else (None, "")
            if run.kind == "attack" and stage is None:
                dropped["ambiguous"] += 1
                ambiguous[run.scenario, run.run_id] += 1
                continue
            labelled.append(LabelledWindow(window=window, run_id=run.run_id, scenario=run.scenario,
                                           variant=run.variant, malicious=stage is not None, stage=stage,
                                           reason=reason))
    return labelled, dropped, ambiguous
