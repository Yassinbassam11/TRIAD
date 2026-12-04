"""Exercise run ID rules.

Same pattern as contracts/schemas/envelope.schema.json.
TODO Y-02: use triad_common.ids when it exists.
"""

import re
from typing import Final

RUN_ID_HEADER: Final = "X-Exercise-Run-ID"
RUN_ID_PATTERN: Final = re.compile(r"EXR-[0-9]{8}-[A-Z0-9]{3,8}")


def validate_run_id(run_id: str) -> str:
    if not isinstance(run_id, str) or not RUN_ID_PATTERN.fullmatch(run_id):
        raise ValueError(f"invalid exercise_run_id: {run_id!r}")
    return run_id
