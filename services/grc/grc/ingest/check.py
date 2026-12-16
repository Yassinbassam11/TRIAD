"""Check how a regulation PDF is read and split, for evidence (A-03, docs/evidence/grc/a03_unseen_regulation.md).

    python -m grc.ingest.check <file.pdf> <CODE> [--stand-in]

Prints the clause counts and page coverage. With --stand-in it also runs the quote check with a stand-in LLM that,
per call, returns the first real sentence of the text it was given plus one invented rule: every invented rule must
be rejected and every real sentence kept. This tests the pipeline, not a real model's quoting.
"""
from __future__ import annotations

import argparse
import json
import logging
import re
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

from grc.ingest.clauses import split_clauses
from grc.ingest.obligations import MIN_QUOTE, extract, normalize
from grc.ingest.readers import read_pdf

INVENTED = "The organization shall rotate every password daily without exception."


class StandInLLM:
    """Not a model: copies one real sentence and adds one invented rule (see module docstring)."""

    def __init__(self) -> None:
        self.calls = 0

    def complete_json(self, **kwargs: object) -> SimpleNamespace:
        self.calls += 1
        text = json.loads(str(kwargs["user"]))["text"]
        real = [s for s in re.split(r"(?<=[.;:])\s+", normalize(text)) if len(s) >= MIN_QUOTE][:1]
        items = [{"quote": q, "obligation": "Restated rule.", "actor": "organization"} for q in [*real, INVENTED]]
        return SimpleNamespace(model="stand-in", data={"obligations": items})


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("pdf", type=Path)
    parser.add_argument("code", help="regulation code, e.g. GDPR")
    parser.add_argument("--stand-in", action="store_true", help="also run the quote check with the stand-in LLM")
    args = parser.parse_args()
    logging.disable(logging.WARNING)  # one line per rejection would hide the summary

    pages = read_pdf(args.pdf.read_bytes())
    clauses = split_clauses(pages)
    kinds = Counter(c.clause_id.split()[0] for c in clauses)
    print(f"pages: {len(pages)}  clauses: {len(clauses)}  by kind: {dict(kinds)}")
    print(f"pages with a clause start: {len({c.page_start for c in clauses})}  "
          f"distinct numbered clauses: {len({c.clause_id for c in clauses})}")
    if args.stand_in:
        llm = StandInLLM()
        result = extract(clauses, args.code, llm)
        invented_kept = sum(o.quote == INVENTED for o in result.obligations)
        real_rejected = sum(r.quote != INVENTED for r in result.rejected)
        print(f"stand-in calls: {llm.calls}  real kept: {len(result.obligations)}  real rejected: {real_rejected}  "
              f"invented rejected: {len(result.rejected) - real_rejected}  invented kept: {invented_kept}")


if __name__ == "__main__":
    main()
