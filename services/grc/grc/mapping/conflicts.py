"""Conflict screen between two regulations (A-04, SRS E03-01 and OQ-04, 419-C6 and 419-V2).

GRC lists candidate pairs (data/horusmart/conflict_candidates.yaml) and shows both legal citations side by side: the
checked quote, the document, the page and the article of each side. A human decides if the pair is a real conflict.
Rules, all deterministic:
  - A candidate is never called a conflict by GRC. The decision is the reviewer's, with a written reason.
  - A decision is accepted only when BOTH sides have a checked quote to read.
  - A decision made before a regulation was uploaded again is marked stale.
The quotes come from the uploaded regulations, never from the repository (D-015).
"""
from __future__ import annotations

import threading
from dataclasses import asdict, dataclass
from pathlib import Path

import yaml

from grc.assets import default_register_path
from grc.intake import utc_now

DECISIONS = ("conflict", "no_conflict", "unsure")
MIN_REASON, MAX_REASON = 10, 1000


def default_candidates_path() -> Path:
    return default_register_path().parent / "conflict_candidates.yaml"


def load_candidates(path: Path | None = None) -> list[dict]:
    pairs = yaml.safe_load((path or default_candidates_path()).read_text(encoding="utf-8"))["pairs"]
    seen = set()
    for pair in pairs:
        where = f"conflict_candidates.yaml: {pair.get('id')}"
        if not pair.get("id") or not pair.get("topic") or not pair.get("why"):
            raise ValueError(f"{where}: id, topic and why are required")
        if pair["id"] in seen:
            raise ValueError(f"{where}: duplicate id")
        seen.add(pair["id"])
        sides = pair.get("sides", [])
        if len(sides) != 2 or sides[0].get("regulation") == sides[1].get("regulation"):
            raise ValueError(f"{where}: a pair needs two sides from two different regulations")
        for side in sides:
            if not side.get("regulation") or not side.get("article") or not isinstance(side.get("page_from"), int):
                raise ValueError(f"{where}: each side needs regulation, article and an integer page_from")
    return pairs


def build_side(side: dict, record) -> dict:
    """What the reviewer sees for one regulation. `record` is the uploaded regulation, or None."""
    out = {"regulation": side["regulation"], "article": side["article"], "document": None, "uploaded_at": None,
           "obligations": [], "status": "ok", "note": ""}
    if record is None:
        return out | {"status": "not_uploaded", "note": f"Upload {side['regulation']} on the Regulations tab."}
    out |= {"document": record.filename, "uploaded_at": record.uploaded_at}
    if record.status == "processing":
        return out | {"status": "processing", "note": "The obligations are still being extracted."}
    if record.status == "failed":
        return out | {"status": "failed", "note": f"The extraction failed: {record.reason}"}
    # the same article number can appear twice (promulgation articles, then the law's own): page_from skips the first
    found = [o for o in record.extraction.obligations
             if o.clause_id == side["article"] and o.page_start >= side["page_from"]]
    out["obligations"] = [{"obligation_id": o.obligation_id, "clause_id": o.clause_id, "page_start": o.page_start,
                           "page_end": o.page_end, "quote": o.quote, "obligation": o.obligation} for o in found]
    if not found:
        return out | {"status": "no_obligation",
                      "note": f"The extraction kept no obligation from {side['article']} "
                              f"(page {side['page_from']} on)."}
    return out


@dataclass(frozen=True)
class Decision:
    pair_id: str
    decision: str
    reason: str
    decided_by: str
    role: str
    decided_at: str
    uploads: dict          # regulation -> uploaded_at that the reviewer read


class MemoryConflictStore:
    """Reviewer decisions, kept in memory: a restart loses them. Every decision is kept, the newest one counts."""

    def __init__(self) -> None:
        self._history: dict[str, list[Decision]] = {}
        self._lock = threading.Lock()

    def add(self, decision: Decision) -> None:
        with self._lock:
            self._history.setdefault(decision.pair_id, []).append(decision)

    def history(self, pair_id: str) -> list[Decision]:
        with self._lock:
            return list(self._history.get(pair_id, []))


def build_screen(candidates: list[dict], regulations, store: MemoryConflictStore) -> dict:
    items = []
    for pair in candidates:
        sides = [build_side(side, regulations.get(side["regulation"])) for side in pair["sides"]]
        history = store.history(pair["id"])
        latest = history[-1] if history else None
        uploads = {s["regulation"]: s["uploaded_at"] for s in sides}
        items.append({
            "pair_id": pair["id"], "topic": pair["topic"], "why": " ".join(pair["why"].split()), "sides": sides,
            "ready": all(s["status"] == "ok" for s in sides),
            "decision": None if latest is None else asdict(latest) | {"stale": latest.uploads != uploads},
            "decisions_made": len(history)})
    counts = {name: sum(1 for i in items if i["decision"] and i["decision"]["decision"] == name) for name in DECISIONS}
    counts["undecided"] = sum(1 for i in items if i["decision"] is None)
    return {"now": utc_now(), "counts": counts, "pairs": items,
            "note": "These are candidates found by reading both laws. GRC does not decide that any of them is a real "
                    "conflict: the reviewer does, after reading both quotes. Nothing here changes a risk or a control."}
