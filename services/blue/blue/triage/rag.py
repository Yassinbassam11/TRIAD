"""Pick the ATT&CK notes that go into the prompt (the retrieval part of RAG).

The note of the rule's own technique is always first: the rule knows it for certain, so it is not searched for. The
other places are filled by similarity between the alert text and the notes (embedding model, D-006). If embeddings
are not available, triage goes on with the first note only.
"""

import logging
import math
from collections.abc import Callable
from pathlib import Path

import yaml

log = logging.getLogger("blue.triage.rag")
NOTES_FILE = Path(__file__).parent / "notes.yml"
FIELDS = ("what", "evidence", "benign", "next_step")


def load_notes(path: Path = NOTES_FILE) -> dict[str, dict]:
    return {note["id"]: note for note in yaml.safe_load(path.read_text(encoding="utf-8"))}


def note_text(note: dict) -> str:
    return f"{note['id']} {note['name']}. " + " ".join(note[name] for name in FIELDS)


def cosine(a: list[float], b: list[float]) -> float:
    size = math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(x * x for x in b))
    return sum(x * y for x, y in zip(a, b, strict=True)) / size if size else 0.0


class NoteRetriever:
    def __init__(self, embed: Callable[[list[str]], list[list[float]]], notes: dict[str, dict] | None = None):
        self.embed, self.notes = embed, notes or load_notes()
        self.vectors: dict[str, list[float]] = {}           # filled at the first question

    def pick(self, technique: str | None, question: str, k: int = 3) -> list[dict]:
        own = [self.notes[technique]] if technique in self.notes else []
        try:
            if not self.vectors:
                ids = list(self.notes)
                self.vectors = dict(zip(ids, self.embed([note_text(self.notes[i]) for i in ids]), strict=True))
            asked = self.embed([question])[0]
            ranked = sorted(self.vectors, key=lambda i: cosine(asked, self.vectors[i]), reverse=True)
        except Exception as error:  # noqa: BLE001 - no embeddings is a weaker prompt, not a failure
            log.warning("no similar notes (%s): only the rule's own technique is used", type(error).__name__)
            return own
        return (own + [self.notes[i] for i in ranked if i != technique])[:k]
