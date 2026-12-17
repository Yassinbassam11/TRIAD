"""Run one containment action by hand (lab tests for H-07). Dry-run unless --execute is given.

    python -m blue.soar block_ip 10.10.30.50 --adapter opnsense --by hamza --reason "H-07 lab test"
    python -m blue.soar block_ip 10.10.30.50 --adapter opnsense --by hamza --reason "H-07 lab test" --execute
    python -m blue.soar block_ip 10.10.30.50 --adapter opnsense --by hamza --reason "H-07 lab test" --rollback

Settings come from .env (OPNSENSE_*, FORTIGATE_*, SOAR_CA_BUNDLE, WINRM_*, LINUX_SSH_*, BLUE_DATABASE_URL).
Every step goes to blue.soar_actions. With --rollback, pass --action-id from the --execute output so the undo is
logged under the same action.
"""

import argparse
import logging
import os
import sys

from blue.soar.base import BLOCK_TTL_MINUTES, KINDS, Action, Adapter
from blue.soar.firewall import from_env
from blue.soar.hosts import AdAccountAdapter, LinuxIsolateAdapter, SshRunner, WinrmRunner
from blue.soar.runner import PostgresActionLog, run, undo


def configured_adapters() -> dict[str, Adapter]:
    """Every adapter whose settings are filled in .env. Hosts are only contacted when an action runs."""
    adapters = from_env()
    if os.environ.get("WINRM_USERNAME"):
        adapters["ad"] = AdAccountAdapter(WinrmRunner(os.environ["WINRM_HOST"], os.environ["WINRM_USERNAME"],
                                                      os.environ["WINRM_PASSWORD"]))
    if os.environ.get("LINUX_SSH_USERNAME"):
        adapters["linux"] = LinuxIsolateAdapter(SshRunner(os.environ["LINUX_SSH_HOST"],
                                                          os.environ["LINUX_SSH_USERNAME"],
                                                          os.environ["LINUX_SSH_KEY_PATH"],
                                                          os.environ.get("LINUX_SSH_KNOWN_HOSTS") or None))
    return adapters


def ttl(args) -> int | None:
    if args.ttl is not None:
        return args.ttl or None
    return BLOCK_TTL_MINUTES if args.kind == "block_ip" else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m blue.soar", description="Run one containment action.")
    parser.add_argument("kind", choices=sorted(KINDS))
    parser.add_argument("target", help="IP address, or account name for disable_account")
    parser.add_argument("--adapter", required=True)
    parser.add_argument("--by", required=True, help="who asks for it (logged)")
    parser.add_argument("--reason", required=True, help="why (logged)")
    parser.add_argument("--incident")
    parser.add_argument("--action-id", help="with --rollback: the ACT-... ID printed by --execute")
    parser.add_argument("--ttl", type=int,
                        help=f"minutes until it expires (block_ip default {BLOCK_TTL_MINUTES}, others never)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--execute", action="store_true", help="really change the device (default: dry-run)")
    mode.add_argument("--rollback", action="store_true", help="undo the same action")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    adapters = configured_adapters()
    if args.adapter not in adapters:
        print(f"adapter {args.adapter!r} is not configured in .env (configured: {sorted(adapters) or 'none'})")
        return 2
    action = Action(args.kind, args.target, reason=args.reason, requested_by=args.by, incident_id=args.incident,
                    ttl_minutes=ttl(args), **({"action_id": args.action_id} if args.action_id else {}))
    log = PostgresActionLog()
    if args.rollback:
        outcome = undo(action, adapters[args.adapter], log)
    else:
        outcome = run(action, adapters[args.adapter], log, dry_run=not args.execute)
    print(f"{outcome.action_id} {outcome.status}: {outcome.detail}")
    return 0 if outcome.status in ("dry_run", "contained", "rolled_back") else 1


if __name__ == "__main__":
    sys.exit(main())
