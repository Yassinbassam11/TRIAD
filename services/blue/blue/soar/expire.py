"""Roll back containment whose time is up (H-07; ARCHITECTURE 7.2: block_ip expires after 30 minutes).

    python -m blue.soar.expire              # once
    python -m blue.soar.expire --every 60   # keep running

Finds actions with a 'contained' row whose expires_at has passed and no rollback row yet, and undoes them with the
same adapter. FortiGate quarantine also expires by itself; undoing it again is harmless and keeps the log complete.
"""

import argparse
import logging
import time

import psycopg

from blue.soar.base import Action, Adapter
from blue.soar.runner import ActionLog, Outcome, PostgresActionLog, undo

log = logging.getLogger(__name__)

DUE = """
SELECT DISTINCT ON (c.action_id) c.action_id, c.kind, c.target, c.adapter, c.requested_by, c.reason, c.incident_id
FROM blue.soar_actions c
WHERE c.status = 'contained' AND c.expires_at <= now()
  AND NOT EXISTS (SELECT 1 FROM blue.soar_actions r WHERE r.action_id = c.action_id AND r.step = 'rollback')
ORDER BY c.action_id, c.id
"""


def due_actions(url: str) -> list[tuple]:
    with psycopg.connect(url) as conn:
        return conn.execute(DUE).fetchall()


def expire(rows: list[tuple], adapters: dict[str, Adapter], log_to: ActionLog) -> list[Outcome]:
    outcomes = []
    for action_id, kind, target, adapter_name, requested_by, reason, incident_id in rows:
        if adapter_name not in adapters:
            log.warning("%s expired but adapter %s is not configured: undo it by hand", action_id, adapter_name)
            continue
        action = Action(kind, target, reason=f"expired (was: {reason}, by {requested_by})",
                        requested_by="soar-expiry", incident_id=incident_id, ttl_minutes=None, action_id=action_id)
        outcomes.append(undo(action, adapters[adapter_name], log_to))
    return outcomes


def main() -> None:
    from blue.soar.__main__ import configured_adapters

    parser = argparse.ArgumentParser(prog="python -m blue.soar.expire")
    parser.add_argument("--every", type=int, default=0, help="seconds between checks (0 = run once)")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    action_log, adapters = PostgresActionLog(), configured_adapters()
    while True:
        for outcome in expire(due_actions(action_log.url), adapters, action_log):
            print(f"{outcome.action_id} {outcome.status}: {outcome.detail}")
        if not args.every:
            return
        time.sleep(args.every)


if __name__ == "__main__":
    main()
