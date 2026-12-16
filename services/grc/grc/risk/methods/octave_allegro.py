"""OCTAVE Allegro method: impact areas -> relative risk score (A-05, full plug-in).

From CNC 419, Lec. 3 (Dr. M. Hataba), slides 6-7: each impact area is judged Low / Moderate / High against the
organisation's criteria (worksheet 1), and the impact areas are ranked by priority (worksheet 7):
    reputation 5, financial 4, productivity 3, safety and health 2, fines and legal penalties 1.
HorusMart adopts the slide's ranking as its own (GRC decision, Ahmed, 2026-12-11).

relative risk score = sum over areas of (area priority x impact value), with Low = 1, Moderate = 2, High = 3.
Highest possible: (5+4+3+2+1) x 3 = 45. Source of the formula: the SEI OCTAVE Allegro report (CMU/SEI-2007-TR-012),
to be checked against the report before it is cited.

Note: the relative risk score uses impact only. OCTAVE Allegro looks at probability separately, when it chooses
how to treat the risk; so `likelihood` is shown in the steps but not used in the score.

GRC assumptions (Ahmed, 2026-12-11):
    our 0-5 impact ratings -> 0 not applicable (value 0), 1-2 Low (1), 3 Moderate (2), 4-5 High (3)
    level from the score, in thirds of 45: 0 "N/A", 1-15 Low, 16-30 Medium, 31-45 High
"""
from __future__ import annotations

from grc.risk.methods.base import RiskScore

PRIORITY = {"reputation": 5, "financial": 4, "productivity": 3, "safety_health": 2, "fines_legal": 1}
IMPACT_VALUE = {0: (0, "not applicable"), 1: (1, "Low"), 2: (1, "Low"), 3: (2, "Moderate"), 4: (3, "High"),
                5: (3, "High")}
MAX_SCORE = sum(PRIORITY.values()) * 3  # 45


def level_for(score: int) -> str:
    if score == 0:
        return "N/A"
    if score <= MAX_SCORE // 3:
        return "Low"
    if score <= 2 * MAX_SCORE // 3:
        return "Medium"
    return "High"


class OctaveAllegro:
    name = "octave_allegro"
    source = ("CNC 419 Lec. 3 slides 6-7 (Dr. M. Hataba); SEI OCTAVE Allegro report CMU/SEI-2007-TR-012 "
              "(formula, to verify)")

    def score(self, scenario: dict, areas: list[str]) -> RiskScore:
        steps, total = [], 0
        for area in areas:
            value, word = IMPACT_VALUE[scenario["impact"][area]]
            points = PRIORITY[area] * value
            total += points
            steps.append(f"{area}: rating {scenario['impact'][area]} -> {word} ({value}) x priority "
                         f"{PRIORITY[area]} = {points}")
        level = level_for(total)
        steps += [f"relative risk score = {total} of {MAX_SCORE}", f"level: {level} (thirds of {MAX_SCORE})",
                  f"likelihood {scenario['likelihood']} is not part of this score (used later to pick treatment)"]
        return RiskScore(risk_id=scenario["risk_id"], asset_id=scenario["asset_id"], method=self.name,
                         score=total, scale=f"0-{MAX_SCORE} (relative risk score)", level=level, steps=steps,
                         source=self.source)
