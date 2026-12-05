"""Mock Red agent (G-02): sends findings to a receiver (mock GRC, Blue or GRC).

    python mock_red.py --scenario normal|duplicate|malformed|late|chain [--url http://localhost:8013]

Exit code: 0 = receiver answered as the contract says, 1 = it did not, 2 = receiver not reachable.
"""
from __future__ import annotations

import sys

from emitter import run_cli

PATH = "/api/v1/findings"
EXAMPLES = {
    "normal": ("valid", "finding_single"),
    "duplicate": ("valid", "finding_single"),
    "malformed": ("invalid", "finding_missing_cwe"),
    "late": ("valid", "finding_single"),
    "chain": ("valid", "finding_chain"),
}

if __name__ == "__main__":
    sys.exit(run_cli("mock_red", PATH, EXAMPLES, "finding.verified", "red"))
