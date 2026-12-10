"""Small run API for the Red Operator page (Y-10's "expose a run command/endpoint" step).

H-11 (the Streamlit console, Ganna/Hamza's task) is not built by this task; this module is the
plain Python surface it can import and call. It is deliberately not a FastAPI route of its own:
Red has no standing HTTP service in this repo today, and adding one is a bigger, separate
decision than "the reporter can list its findings and export SARIF" — flagged for Yassin rather
than guessed at.
"""

import json
from dataclasses import dataclass, field
from typing import Any

from red.report.sarif import build_sarif


@dataclass
class RunController:
    """One per exercise run. The planner/engines call `record()`; the console calls the rest."""

    run_id: str
    _findings: list[dict[str, Any]] = field(default_factory=list)
    _started: bool = field(default=False)

    def start_run(self) -> str:
        """Idempotent: calling it again on an already-started run just returns the run_id."""
        self._started = True
        return self.run_id

    def record(self, finding: dict[str, Any]) -> None:
        """Add one verified finding (a dict from `finding_json.build_finding[_chain]`)."""
        self._findings.append(finding)

    def list_verified(self) -> list[dict[str, Any]]:
        return list(self._findings)

    def sarif_bytes(self) -> bytes:
        """UTF-8 JSON bytes of the SARIF log for this run's findings so far, ready to download."""
        return json.dumps(build_sarif(self._findings), indent=2).encode("utf-8")
