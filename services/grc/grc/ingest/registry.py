"""Uploaded regulations and their extraction status, kept in memory (A-03; the Postgres version follows).

One record per regulation code. Status: processing -> done | failed. A restart loses in-memory records; the
Postgres version marks a run left in "processing" as failed ("interrupted") at start-up.
"""
from __future__ import annotations

import threading
from dataclasses import asdict, dataclass, field

from grc.ingest.obligations import Extraction
from grc.intake import utc_now


class RegulationBusy(Exception):
    """An upload with this code is still being processed."""


@dataclass
class RegulationRecord:
    code: str
    filename: str
    pages: int
    clause_count: int
    status: str = "processing"           # processing | done | failed
    reason: str | None = None            # why it failed
    uploaded_at: str = field(default_factory=utc_now)
    finished_at: str | None = None
    extraction: Extraction | None = None

    def summary(self) -> dict:
        """What GET returns: the record, the kept obligations and the rejected quotes (no clause texts)."""
        body = {k: v for k, v in asdict(self).items() if k != "extraction"}
        found = self.extraction or Extraction()
        body["obligations"] = [asdict(o) for o in found.obligations]
        body["rejected"] = [asdict(r) for r in found.rejected]
        return body


class MemoryRegulationStore:
    def __init__(self) -> None:
        self._records: dict[str, RegulationRecord] = {}
        self._lock = threading.Lock()  # the extraction runs in a background thread

    def start(self, code: str, filename: str, pages: int, clause_count: int) -> RegulationRecord:
        """A new upload. Replaces a finished one with the same code; refuses while one is processing."""
        with self._lock:
            old = self._records.get(code)
            if old and old.status == "processing":
                raise RegulationBusy(f"{code} is still being processed (uploaded {old.uploaded_at})")
            record = RegulationRecord(code, filename, pages, clause_count)
            self._records[code] = record
            return record

    def finish(self, code: str, extraction: Extraction) -> None:
        with self._lock:
            record = self._records[code]
            record.extraction, record.status, record.finished_at = extraction, "done", utc_now()

    def fail(self, code: str, reason: str) -> None:
        with self._lock:
            record = self._records[code]
            record.status, record.reason, record.finished_at = "failed", reason, utc_now()

    def get(self, code: str) -> RegulationRecord | None:
        with self._lock:
            return self._records.get(code)
