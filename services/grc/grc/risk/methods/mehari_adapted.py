"""MEHARI, adapted: seriousness from impact and likelihood on four levels (A-05, lighter plug-in).
THE SCALES HERE ARE GRC'S, NOT MEHARI'S.

What we take from MEHARI is its structure only: the seriousness of a risk scenario comes from the impact it would
have and the likelihood of the threat, and is rated on a short scale. We did not find a free document with MEHARI's
own rating scales (the ENISA inventory of 2006 describes the method and gives none), so we did not copy any.
Everything below is GRC's own adaptation (Ahmed, 2026-12-23), as the handout allows ("support or adapt", 419-P2):
    impact (worst area): 1-2 -> 1, 3 -> 2, 4 -> 3, 5 -> 4        likelihood: the same map, 1-2 -> 1 ... 5 -> 4
    seriousness = impact level + likelihood level - 2, kept between 1 and 4
    1 Low, 2 Medium, 3 High, 4 Very high;  0 in either -> not applicable (score 0, level "N/A")
Do not present these scales as MEHARI's. The level and the source line say "adapted".
"""
from __future__ import annotations

from grc.risk.methods.base import RiskScore

TO_FOUR = {1: 1, 2: 1, 3: 2, 4: 3, 5: 4}
LEVEL = {1: "Low", 2: "Medium", 3: "High", 4: "Very high"}


class MehariAdapted:
    name = "mehari_adapted"
    source = ("MEHARI structure only (seriousness from impact and likelihood); scales are a GRC adaptation, not "
              "the published MEHARI scales (419-P2: support or adapt)")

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
            i, p = TO_FOUR[impact], TO_FOUR[likelihood]
            score = min(4, max(1, i + p - 2))
            level = LEVEL[score]
            steps += [f"impact {impact} -> level {i} of 4, likelihood {likelihood} -> level {p} of 4 (adapted)",
                      f"seriousness = {i} + {p} - 2, kept between 1 and 4 = {score}",
                      f"level: {level}; adapted from MEHARI's structure, not its scales"]
        return RiskScore(risk_id=scenario["risk_id"], asset_id=scenario["asset_id"], method=self.name,
                         score=score, scale="0-4 (seriousness, adapted)", level=level, steps=steps,
                         source=self.source)
