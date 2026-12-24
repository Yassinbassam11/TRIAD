"""CRAMM, adapted: asset value x likelihood (A-05, lighter plug-in). THE SCALES HERE ARE GRC'S, NOT CRAMM'S.

What we take from CRAMM is its structure only: risk depends on the value of the asset and on how likely a threat is
to succeed (CRAMM works in three stages: value the assets, assess threats and vulnerabilities, select countermeasures).
The published CRAMM rating scales are in a commercial tool and manual that we do not have, and the free sources we
found did not agree, so we did not copy any. Everything below is GRC's own adaptation (Ahmed, 2026-12-23), as the
handout allows ("support or adapt", 419-P2):
    asset value = 2 x the worst impact area (impact 1-5 -> value 2-10, a 1-10 scale)
    threat x vulnerability is one number here, our likelihood 1-5 (the scenario file has no separate vulnerability)
    score = asset value x likelihood (2-50); level in thirds: 1-16 Low, 17-33 Medium, 34-50 High
    0 in either -> not applicable (score 0, level "N/A")
Do not present these scales as CRAMM's. The level and the source line say "adapted".
"""
from __future__ import annotations

from grc.risk.methods.base import RiskScore

MAX_SCORE = 50  # asset value 10 x likelihood 5


def level_for(score: int) -> str:
    if score == 0:
        return "N/A"
    if score <= 16:
        return "Low"
    if score <= 33:
        return "Medium"
    return "High"


class CrammAdapted:
    name = "cramm_adapted"
    source = ("CRAMM structure only (asset value, threat, vulnerability); scales are a GRC adaptation, not the "
              "published CRAMM scales (419-P2: support or adapt)")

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
            value = 2 * impact
            score = value * likelihood
            level = level_for(score)
            steps += [f"asset value = 2 x impact = {value} (1-10, adapted)",
                      f"score = asset value x likelihood = {value} x {likelihood} = {score} (up to {MAX_SCORE})",
                      f"level: {level} (thirds of {MAX_SCORE}); adapted from CRAMM's structure, not its scales"]
        return RiskScore(risk_id=scenario["risk_id"], asset_id=scenario["asset_id"], method=self.name,
                         score=score, scale=f"0-{MAX_SCORE} (asset value x likelihood, adapted)", level=level,
                         steps=steps, source=self.source)
