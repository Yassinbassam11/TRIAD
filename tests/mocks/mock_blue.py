"""Mock Blue pipeline (G-02): sends incidents to a receiver (mock GRC or GRC).

    python mock_blue.py --scenario normal|duplicate|malformed|late [--url http://localhost:8013]

Exit code: 0 = receiver answered as the contract says, 1 = it did not, 2 = receiver not reachable.
"""
from __future__ import annotations

import sys

from emitter import run_cli

PATH = "/api/v1/incidents"
EXAMPLES = {
    "normal": ("valid", "incident"),
    "duplicate": ("valid", "incident"),
    "malformed": ("invalid", "incident_bad_action"),
    "late": ("valid", "incident"),
}

if __name__ == "__main__":
    sys.exit(run_cli("mock_blue", PATH, EXAMPLES, "incident.opened", "blue"))
