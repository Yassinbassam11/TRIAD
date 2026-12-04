"""Verifier core (Y-06).

The project rule is "the AI proposes, deterministic code decides". Here that is literal:

- A `Candidate` is what an attack engine *proposes*. On its own it is not a finding.
- An `Oracle` inspects evidence it gathered itself (a response, a timing sample, a callback
  hit) and returns a `Verdict` with a `Proof`. It never trusts a flag the engine or an LLM set.
- `export_gate.keep()` turns a candidate into a `VerifiedFinding` only on a VERIFIED verdict.

`Proof` fields match the finding contract's `verified_poc` object (oracle / requests /
expected / observed), so the Y-10 reporter can serialize a finding without reshaping it.
"""

import enum
from abc import ABC, abstractmethod
from dataclasses import dataclass, field


class Verdict(enum.Enum):
    VERIFIED = "verified"
    REJECTED = "rejected"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class Proof:
    """Reproducible evidence for a verdict. Maps to finding.schema `verified_poc`."""

    oracle: str
    expected: str
    observed: str
    requests: list[dict] = field(default_factory=list)


@dataclass(frozen=True)
class Candidate:
    """A proposed finding. Field names follow finding.schema so the reporter can reuse them."""

    domain: str                 # finding.schema domain enum, e.g. "web_session"
    title: str
    cwe_id: str                 # e.g. "CWE-89"
    stride_category: str        # e.g. "Tampering"
    mitre_technique_id: str     # e.g. "T1190"
    target: str                 # URL or asset the attempt ran against
    severity: str = "medium"


@dataclass(frozen=True)
class VerifiedFinding:
    """Only produced by the export gate, only for a VERIFIED verdict."""

    candidate: Candidate
    verdict: Verdict
    proof: Proof


class Oracle(ABC):
    """Returns a verdict it can defend from evidence it gathered itself.

    Implementations take their evidence at construction and compute in `judge()`, so a test
    can drive them with fixed inputs and no network.
    """

    name: str = "oracle"

    @abstractmethod
    def judge(self) -> tuple[Verdict, Proof]:
        """Return (verdict, proof). Must not raise on a normal "not proven" outcome."""
