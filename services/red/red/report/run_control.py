"""Small run API for the Red Operator page (Y-10's "expose a run command/endpoint" step).

H-11 (the Streamlit console, Ganna/Hamza's task) is not built by this task; this module is the
plain Python surface it can import and call. It is deliberately not a FastAPI route of its own:
Red has no standing HTTP service in this repo today, and adding one is a bigger, separate
decision than "the reporter can list its findings and export SARIF" — flagged for Yassin rather
than guessed at.

Finding IDs: `finding_id_for(key)` gives `FND-<run_id>-<nnn>` (docs/integration/CONVENTIONS.md).
The same key in the same run always gets the same ID, so exporting a chain twice does not create
a second finding in GRC: the real GRC API answers a second `finding.verified` for a known
finding_id with `202 duplicate`.
"""

import json
import logging
from dataclasses import dataclass, field
from typing import Any

from red.report.sarif import build_sarif

logger = logging.getLogger(__name__)


@dataclass
class RunController:
    """One per exercise run. The planner/engines call `record()`; the console calls the rest."""

    run_id: str
    _findings: list[dict[str, Any]] = field(default_factory=list)
    _started: bool = field(default=False)
    _ids_by_key: dict[str, str] = field(default_factory=dict)  # finding key -> finding_id

    def start_run(self) -> str:
        """Idempotent: calling it again on an already-started run just returns the run_id."""
        self._started = True
        return self.run_id

    def finding_id_for(self, key: str) -> str:
        """Return the finding_id for `key`, numbering new keys 001, 002, ... in this run.

        `key` names what was found: the `chain_id` for a chain finding, or for a single finding
        something like `<target_asset>|<cwe_id>|<title>`. Same key -> same finding_id.
        """
        if not key:
            raise ValueError("finding key must not be empty")
        if key not in self._ids_by_key:
            self._ids_by_key[key] = f"FND-{self.run_id}-{len(self._ids_by_key) + 1:03d}"
            logger.info("finding_id_assigned run_id=%s key=%s finding_id=%s",
                        self.run_id, key, self._ids_by_key[key])
        return self._ids_by_key[key]

    def record(self, finding: dict[str, Any]) -> bool:
        """Add one verified finding (a dict from `finding_json.build_finding[_chain]`).

        Return False and keep the first copy if this finding_id is already recorded, so the run's
        list and its SARIF export hold each finding once.
        """
        finding_id = finding["finding_id"]
        if any(f["finding_id"] == finding_id for f in self._findings):
            logger.info("finding_not_recorded run_id=%s finding_id=%s reason=already_recorded",
                        self.run_id, finding_id)
            return False
        self._findings.append(finding)
        return True

    def list_verified(self) -> list[dict[str, Any]]:
        return list(self._findings)

    def sarif_bytes(self) -> bytes:
        """UTF-8 JSON bytes of the SARIF log for this run's findings so far, ready to download."""
        return json.dumps(build_sarif(self._findings), indent=2).encode("utf-8")
