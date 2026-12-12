#!/usr/bin/env python3
"""Y-13: run the Y-11 chain live against crAPI and send the resulting finding to the real GRC API.

Reuses the chain exactly as Y-11's own evidence describes it (docs/evidence/red/2026-12-10_y11-attack-chain.md
"Using the planner and reporter directly"): `chain_leaked_token_bola_admin.run_chain()` through the scoped
`HttpTool`, then `finding_json.build_chain_finding()` and `sender.Reporter`, unchanged (Y-10/Y-11 code, no
reshaping here). The only new piece is this entry point: nothing in `red/` builds a `Reporter` from the
environment today (see docs/evidence/red/2026-12-11_y13-export-chain-to-grc.md).

Run (from the repo root, with the lab's crAPI containers and grc-api up):

    PYTHONPATH=libs:services/red python services/red/scripts/export_chain_to_grc.py

Reads from the environment, or from a `.env` in the repo root if the variable is not already set in the
shell (a real environment variable always wins over `.env`):
    RED_API_KEY     required. Stops with an error if empty: never guessed, never read as a default.
    GRC_BASE_URL    default http://127.0.0.1:8003
    BLUE_BASE_URL   default http://127.0.0.1:8002 (only used with --send-to-blue)
    EXERCISE_RUN_ID default: a fresh EXR-<today>-<random> id (see --run-id to reuse one)

No key, password or `X-TRIAD-Key` value is ever printed. On success only run_id, finding_id, the step count
and GRC's own accepted/duplicate reply are printed.
"""
from __future__ import annotations

import argparse
import os
import secrets
import sys
from datetime import UTC, datetime
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
RED_DIR = SCRIPT_DIR.parent  # services/red
REPO_ROOT = RED_DIR.parent.parent
for path in (REPO_ROOT / "libs", RED_DIR):  # same two entries services/red needs from pyproject.toml's pythonpath
    path_str = str(path)
    if path_str not in sys.path:
        sys.path.insert(0, path_str)

from red.adapters.http import HttpTool  # noqa: E402
from red.domains.web import chain_leaked_token_bola_admin as chain  # noqa: E402
from red.lab import CRAPI  # noqa: E402
from red.report.finding_json import build_chain_finding  # noqa: E402
from red.report.run_control import RunController  # noqa: E402
from red.report.sender import Reporter  # noqa: E402
from red.run_id import validate_run_id  # noqa: E402

DEFAULT_TARGET_ASSET = "AST-MOBILE-API"  # data/horusmart/assets.yaml: crapi-web, the chain's real target


def load_dotenv(path: Path) -> None:
    """Fill unset environment variables from `.env`. A variable already in the shell is never overwritten."""
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


def default_run_id() -> str:
    today = datetime.now(UTC).strftime("%Y%m%d")
    return validate_run_id(f"EXR-{today}-{secrets.token_hex(3).upper()}")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--grc-url", default=os.environ.get("GRC_BASE_URL", "http://127.0.0.1:8003"))
    parser.add_argument("--run-id", default=os.environ.get("EXERCISE_RUN_ID") or default_run_id(),
                        help="reuse a run_id so a re-run is a duplicate in GRC, not a second finding")
    parser.add_argument("--target-asset", default=DEFAULT_TARGET_ASSET)
    parser.add_argument("--send-to-blue", action="store_true",
                        help="also POST to Blue (off by default: Blue is not running yet, see Y-13 evidence)")
    parser.add_argument("--blue-url", default=os.environ.get("BLUE_BASE_URL", "http://127.0.0.1:8002"))
    return parser.parse_args(argv)


def run(argv: list[str], *, http: HttpTool | None = None, reporter: Reporter | None = None) -> int:
    """The script's logic, injectable for a test: `http`/`reporter` replace the real network when given."""
    load_dotenv(REPO_ROOT / ".env")
    args = parse_args(argv)
    validate_run_id(args.run_id)

    red_api_key = os.environ.get("RED_API_KEY", "")
    if not red_api_key and reporter is None:
        print("RED_API_KEY is empty. Set it in the environment or in the repo's .env, then try again.",
              file=sys.stderr)
        return 1

    controller = RunController(args.run_id)
    controller.start_run()

    close_http = http is None
    http = http or HttpTool(args.run_id)
    try:
        result = chain.run_chain(http, base_url=CRAPI)
    finally:
        if close_http:
            http.close()

    if result.finding is None:
        print(f"run_id={args.run_id}: the chain did not verify end to end (a step returned no VERIFIED "
              f"finding), so nothing was built or sent.", file=sys.stderr)
        return 1

    finding_id = controller.finding_id_for(chain.CHAIN_ID)
    doc = build_chain_finding(
        result.finding, result.steps, finding_id=finding_id, exercise_run_id=args.run_id,
        target_asset=args.target_asset, chain_id=chain.CHAIN_ID, goal=chain.CHAIN_GOAL,
    )
    controller.record(doc)

    reporter = reporter or Reporter(grc_url=args.grc_url, blue_url=args.blue_url, triad_key=red_api_key)
    grc_result, *_ = reporter.send_finding(doc, send_to_blue=args.send_to_blue)

    outcome = (grc_result.body or {}).get("status") if grc_result.ok else (grc_result.error or "rejected")
    print(f"run_id={args.run_id}")
    print(f"finding_id={finding_id}")
    print(f"chain_steps={len(result.steps)}")
    print(f"grc_status={grc_result.status_code} grc_outcome={outcome}")
    return 0 if grc_result.ok else 1


def main() -> None:
    sys.exit(run(sys.argv[1:]))


if __name__ == "__main__":
    main()
