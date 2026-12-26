"""Build the CNC 418 report PDF from the LaTeX source next to this file.

    python docs/reports/418/build.py --engine pdflatex

Unlike docs/reports/419/build.py (which prints Markdown through a headless browser), this
report is real LaTeX, matching docs/reports/411/Team_TRIAD_CNC411_Report.tex's style. Needs a
LaTeX engine (pdflatex, from MiKTeX or TeX Live) on PATH, or pass its full path with --engine.
Runs it twice: this report has no cross-references today, but a second pass costs little and
protects against adding any later.
"""

import argparse
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
NAME = "Team_TRIAD_CNC418_Report"


def main() -> None:
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--engine", default="pdflatex", help="pdflatex, xelatex or lualatex, by name or full path")
    engine = args.parse_args().engine
    for _pass in range(2):
        subprocess.run(  # noqa: S603 - the engine path is typed by the person running this
            [engine, "-interaction=nonstopmode", "-halt-on-error", f"{NAME}.tex"],
            cwd=HERE, check=True, timeout=180)
    for ext in ("aux", "log", "out"):
        (HERE / f"{NAME}.{ext}").unlink(missing_ok=True)
    print(f"wrote {HERE / f'{NAME}.pdf'}")


if __name__ == "__main__":
    main()
