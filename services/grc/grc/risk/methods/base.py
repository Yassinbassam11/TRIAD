"""What every ISRM method plug-in returns (A-05, SRS M10-01).

A method is a small class with a name, a source and one function: score(scenario, areas) -> RiskScore.
The engine never looks inside a method, so adding or switching a method needs no change elsewhere.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol


@dataclass(frozen=True)
class RiskScore:
    risk_id: str
    asset_id: str
    method: str          # the method's name, e.g. "iso27005_nist80030"
    score: float         # the method's own number (its scale is in `scale`)
    scale: str           # e.g. "0-25 (likelihood x impact)"
    level: str           # the method's own level word, e.g. "High"
    steps: list[str] = field(default_factory=list)  # every input, weight and rule used: shown to the analyst
    source: str = ""     # where the scales come from (D-015: cite, never copy the standard's text)


class RiskMethod(Protocol):
    name: str
    source: str

    def score(self, scenario: dict, areas: list[str]) -> RiskScore: ...
