"""Create .env from .env.example with random passwords and keys (H-09, docs/lab/LAB_SETUP.md section 10).

    python scripts/lab/make_env.py                 # writes .env next to .env.example
    python scripts/lab/make_env.py --console-port 8650

Every placeholder that starts with 'change-me' gets one random value, used everywhere it appears, so a
password and the *_DATABASE_URL that contains it always match. RED_API_KEY, BLUE_API_KEY and GRC_API_KEY get
random values too (GRC refuses requests while they are empty). Nothing else is changed.

Never prints a value, only the names it filled. Refuses to overwrite an existing .env: the database
passwords are read only on the first Postgres start, so a new .env would no longer match the volume.
"""

import argparse
import re
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PLACEHOLDER = re.compile(r"change-me[a-z0-9-]*")
# Empty in .env.example but required by the APIs. The same values must be used on every laptop (section 10.3).
GENERATED_KEYS = ("RED_API_KEY", "BLUE_API_KEY", "GRC_API_KEY", "SOAR_API_KEY", "BLUE_CONSOLE_KEY")


def new_secret() -> str:
    return secrets.token_urlsafe(24)  # letters, digits, '-' and '_': safe inside a postgresql:// URL


def fill(example: str, make=new_secret) -> tuple[str, list[str]]:
    """Return (.env text, names of the settings that got a generated value)."""
    values: dict[str, str] = {}
    filled: list[str] = []
    lines = []
    for line in example.splitlines():
        name, sep, value = line.partition("=")
        if sep and not line.lstrip().startswith("#"):
            if name in GENERATED_KEYS and not value.strip():
                value = make()
                filled.append(name)
            elif PLACEHOLDER.search(value):
                value = PLACEHOLDER.sub(lambda m: values.setdefault(m.group(0), make()), value)
                filled.append(name)
            line = f"{name}={value}"
        lines.append(line)
    return "\n".join(lines) + "\n", filled


def set_value(text: str, name: str, value: str) -> str:
    """Replace NAME=... or add it at the end."""
    pattern = re.compile(rf"^{re.escape(name)}=.*$", re.MULTILINE)
    if pattern.search(text):
        return pattern.sub(lambda _: f"{name}={value}", text)
    return text + f"{name}={value}\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Create .env with random passwords and keys.")
    parser.add_argument("--console-port", type=int, help="host port for the console (Windows may reserve 8501)")
    parser.add_argument("--root", type=Path, default=ROOT, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    target = args.root / ".env"
    if target.exists():
        print(f"{target} already exists; not changed. Delete it first only if you also reset the database "
              "(docker compose --profile base down -v).", file=sys.stderr)
        return 1
    text, filled = fill((args.root / ".env.example").read_text(encoding="utf-8"))
    if args.console_port:
        text = set_value(text, "CONSOLE_PORT", str(args.console_port))
    target.write_text(text, encoding="utf-8")
    print(f"wrote {target}; generated values for: {', '.join(filled)}")
    print("Share RED_API_KEY, BLUE_API_KEY and INGEST_TOKEN with teammates privately (never in git or chat logs).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
