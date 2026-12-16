"""ISO/IEC 27005 / NIST SP 800-30 style method: risk = likelihood x impact (A-05, full plug-in).

Scales and matrix as taught in CNC 419, Lec. 3 (Dr. M. Hataba): likelihood 0-5 (slide 15), consequence 0-5
(slide 16), risk matrix (slide 17), "risk equals likelihood times impact" (slide 18).

Impact of a scenario = its worst area (the highest of the five area ratings): one severe area is enough to make
the consequence severe.

GRC assumption (Ahmed, 2026-12-11), because the slide 17 matrix has 4 likelihood rows and 3 consequence columns
while the scales have 5 levels:
    likelihood 1-2 -> Rare, 3 -> Possible, 4 -> Likely, 5 -> Certain
    impact     1-2 -> Insignificant, 3 -> Moderate, 4-5 -> Catastrophic
    0 in either    -> not applicable (score 0, level "N/A")
"""
from __future__ import annotations

from grc.risk.methods.base import RiskScore

LIKELIHOOD_ROW = {1: "Rare", 2: "Rare", 3: "Possible", 4: "Likely", 5: "Certain"}
IMPACT_COLUMN = {1: "Insignificant", 2: "Insignificant", 3: "Moderate", 4: "Catastrophic", 5: "Catastrophic"}

# Slide 17. L = Low, M = Medium, H = High, E = Extreme.
MATRIX = {
    "Certain":  {"Insignificant": "M", "Moderate": "E", "Catastrophic": "E"},
    "Likely":   {"Insignificant": "M", "Moderate": "H", "Catastrophic": "E"},
    "Possible": {"Insignificant": "L", "Moderate": "M", "Catastrophic": "H"},
    "Rare":     {"Insignificant": "L", "Moderate": "M", "Catastrophic": "H"},
}
LEVEL_NAME = {"L": "Low", "M": "Medium", "H": "High", "E": "Extreme"}


class Iso27005Nist80030:
    name = "iso27005_nist80030"
    source = "CNC 419 Lec. 3 slides 15-18 (Dr. M. Hataba); ISO/IEC 27005, NIST SP 800-30 Rev. 1"

    def score(self, scenario: dict, areas: list[str]) -> RiskScore:
        likelihood = scenario["likelihood"]
        worst_area = max(areas, key=lambda a: scenario["impact"][a])  # first area wins a tie (list order)
        impact = scenario["impact"][worst_area]
        steps = [f"likelihood = {likelihood} (0-5)",
                 f"impact = {impact}, the worst area ({worst_area}) of {scenario['impact']}"]
        if likelihood == 0 or impact == 0:
            steps.append("0 means not applicable: no risk to score")
            score, level = 0, "N/A"
        else:
            row, column = LIKELIHOOD_ROW[likelihood], IMPACT_COLUMN[impact]
            score = likelihood * impact
            level = LEVEL_NAME[MATRIX[row][column]]
            steps += [f"score = likelihood x impact = {likelihood} x {impact} = {score} (0-25)",
                      f"matrix: likelihood {likelihood} -> {row}, impact {impact} -> {column} -> {level}"]
        return RiskScore(risk_id=scenario["risk_id"], asset_id=scenario["asset_id"], method=self.name,
                         score=score, scale="0-25 (likelihood x impact)", level=level, steps=steps,
                         source=self.source)
