"""Run one containment action by hand (lab tests for H-07). Dry-run unless --execute is given.

    python -m blue.soar block_ip 10.10.30.50 --adapter opnsense --by hamza --reason "H-07 lab test"
    python -m blue.soar block_ip 10.10.30.50 --adapter opnsense --by hamza --reason "H-07 lab test" --execute
    python -m blue.soar block_ip 10.10.30.50 --adapter opnsense --by hamza --reason "H-07 lab test" --rollback

Settings come from .env (OPNSENSE_*, FORTIGATE_*, SOAR_CA_BUNDLE, BLUE_DATABASE_URL). Every step goes to
blue.soar_actions.
"""

import argparse
import logging
import sys

from blue.soar.base import KINDS, Action
from blue.soar.firewall import from_env
from blue.soar.runner import PostgresActionLog, run, undo


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m blue.soar", description="Run one containment action.")
    parser.add_argument("kind", choices=sorted(KINDS))
    parser.add_argument("target", help="IP address, or account name for disable_account")
    parser.add_argument("--adapter", required=True)
    parser.add_argument("--by", required=True, help="who asks for it (logged)")
    parser.add_argument("--reason", required=True, help="why (logged)")
    parser.add_argument("--incident")
    parser.add_argument("--ttl", type=int, default=30, help="minutes until a block expires (0 = no expiry)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--execute", action="store_true", help="really change the device (default: dry-run)")
    mode.add_argument("--rollback", action="store_true", help="undo the same action")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    adapters = from_env()
    if args.adapter not in adapters:
        print(f"adapter {args.adapter!r} is not configured in .env (configured: {sorted(adapters) or 'none'})")
        return 2
    action = Action(args.kind, args.target, reason=args.reason, requested_by=args.by, incident_id=args.incident,
                    ttl_minutes=args.ttl or None)
    log = PostgresActionLog()
    if args.rollback:
        outcome = undo(action, adapters[args.adapter], log)
    else:
        outcome = run(action, adapters[args.adapter], log, dry_run=not args.execute)
    print(f"{outcome.action_id} {outcome.status}: {outcome.detail}")
    return 0 if outcome.status in ("dry_run", "contained", "rolled_back") else 1


if __name__ == "__main__":
    sys.exit(main())
