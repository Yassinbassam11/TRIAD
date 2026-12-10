"""Session store (Y-09, SRS M03-01): one per exercise run.

Keeps cookies, JWTs, CSRF tokens, discovered endpoints and failed payloads so later steps in the
same run can reuse what earlier steps found, instead of each attack engine keeping its own copy
for one function call only (the gap the SRS draft row described).
"""

from dataclasses import dataclass, field


@dataclass
class Session:
    run_id: str
    cookies: dict[str, str] = field(default_factory=dict)
    jwts: dict[str, str] = field(default_factory=dict)  # keyed by account/role label
    csrf_tokens: dict[str, str] = field(default_factory=dict)
    discovered_endpoints: set[str] = field(default_factory=set)
    failed_payloads: set[str] = field(default_factory=set)  # payload hashes (budget.py), SRS M03-04

    def remember_endpoint(self, path: str) -> None:
        self.discovered_endpoints.add(path)

    def mark_failed(self, payload_hash: str) -> None:
        self.failed_payloads.add(payload_hash)

    def already_failed(self, payload_hash: str) -> bool:
        return payload_hash in self.failed_payloads

    def summary(self) -> dict:
        """Short facts for the planner prompt (OQ-02: never the full session state as prose)."""
        return {
            "known_cookies": sorted(self.cookies),
            "known_jwts": sorted(self.jwts),
            "discovered_endpoints": sorted(self.discovered_endpoints),
            "failed_attempts": len(self.failed_payloads),
        }


class SessionStore:
    """One `Session` per `run_id`. A new run never sees another run's state."""

    def __init__(self) -> None:
        self._sessions: dict[str, Session] = {}

    def get(self, run_id: str) -> Session:
        if run_id not in self._sessions:
            self._sessions[run_id] = Session(run_id=run_id)
        return self._sessions[run_id]

    def drop(self, run_id: str) -> None:
        self._sessions.pop(run_id, None)
