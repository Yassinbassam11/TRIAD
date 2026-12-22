"""Which exercise run a detection belongs to (README.md, "Run markers").

Web requests from Red carry the run ID in a header, so it comes from the evidence itself. Lab attacks do not: there it
is the run that was active at that time, from the run markers.

Used only to stamp `exercise_run_id` on a finished detection. The rules never see it (DEP-02).
"""

from datetime import datetime, timedelta

SKEW = timedelta(seconds=2)
LONGEST_RUN = timedelta(minutes=45)      # an end marker can be lost (UDP): a run never stays open for ever
REMEMBER = 10_000                        # labelled events; a rule's evidence is never older than its timeframe


class RunTracker:
    def __init__(self):
        self.runs: dict[str, list[datetime | None]] = {}      # run ID -> [start, end]
        self.labelled: dict[str, str] = {}                    # event ID -> run ID

    def observe(self, event: dict) -> None:
        run_id = (event.get("labels") or {}).get("exercise_run_id")
        if not run_id:
            return
        if event.get("action") != "run_marker":
            self.labelled[event["event_id"]] = run_id
            if len(self.labelled) > REMEMBER:
                self.labelled.pop(next(iter(self.labelled)))
            return
        moment = datetime.fromisoformat(event["timestamp_utc"].replace("Z", "+00:00"))
        run = self.runs.setdefault(run_id, [None, None])
        run[1 if event.get("event_code") == "run_end" else 0] = moment

    def of(self, evidence: list[str], moment: datetime) -> str | None:
        return next((self.labelled[i] for i in evidence if i in self.labelled), None) or self.at(moment)

    def at(self, moment: datetime) -> str | None:
        """The run that started last before `moment` and had not ended."""
        active = [(start, run_id) for run_id, (start, end) in self.runs.items()
                  if start and start - SKEW <= moment <= min(end or start + LONGEST_RUN, start + LONGEST_RUN) + SKEW]
        return max(active)[1] if active else None
