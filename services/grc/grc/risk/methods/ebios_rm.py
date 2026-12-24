"""EBIOS Risk Manager method: severity (G1-G4) x likelihood (V1-V4) (A-05, lighter plug-in).

The scales and the three acceptance classes are the ones printed in the ANSSI guide "EBIOS Risk Manager - The method"
(English edition, v1.0, 2019): the severity scale in Workshop 1 (G1 Minor to G4 Critical), the likelihood scale in
Workshop 4 (V1 Rather unlikely to V4 Nearly certain), the acceptance classes in Workshop 5 (Low acceptable as is,
Moderate tolerable under control, High unacceptable). The guide gives them as an example scale for a sample company
and tells each user to adapt them; GRC adopts them as HorusMart's scales. We cite the level names only (D-015).

What the guide does NOT give is a rule that turns a severity and a likelihood into a risk level (it draws a grid and
says the level "is deduced"). That rule, and the map from our 0-5 ratings to four levels, are GRC assumptions:
    impact (worst area): 1-2 -> G1 Minor, 3 -> G2 Significant, 4 -> G3 Serious, 5 -> G4 Critical
    likelihood:          1-2 -> V1 Rather unlikely, 3 -> V2 Likely, 4 -> V3 Very likely, 5 -> V4 Nearly certain
    score = G x V (1-16); level: 1-4 Low, 6-8 Moderate, 9-16 High
    0 in either -> not applicable (score 0, level "N/A")
(GRC assumptions, Ahmed, 2026-12-23.)
"""
from __future__ import annotations

from grc.risk.methods.base import RiskScore

SEVERITY = {1: (1, "G1 Minor"), 2: (1, "G1 Minor"), 3: (2, "G2 Significant"), 4: (3, "G3 Serious"),
            5: (4, "G4 Critical")}
LIKELIHOOD = {1: (1, "V1 Rather unlikely"), 2: (1, "V1 Rather unlikely"), 3: (2, "V2 Likely"),
              4: (3, "V3 Very likely"), 5: (4, "V4 Nearly certain")}
MAX_SCORE = 16
ACCEPTANCE = {"Low": "acceptable as is", "Moderate": "tolerable under control", "High": "unacceptable"}


def level_for(score: int) -> str:
    if score == 0:
        return "N/A"
    if score <= 4:
        return "Low"
    if score <= 8:
        return "Moderate"
    return "High"


class EbiosRm:
    name = "ebios_rm"
    source = ("ANSSI, EBIOS Risk Manager - The method (EN, v1.0, 2019): severity scale G1-G4 (Workshop 1), "
              "likelihood scale V1-V4 (Workshop 4), acceptance classes (Workshop 5); score rule is a GRC assumption")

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
            g, g_name = SEVERITY[impact]
            v, v_name = LIKELIHOOD[likelihood]
            score = g * v
            level = level_for(score)
            steps += [f"impact {impact} -> severity {g_name} (G{g})", f"likelihood {likelihood} -> {v_name} (V{v})",
                      f"score = severity x likelihood = {g} x {v} = {score} (1-{MAX_SCORE})",
                      f"level: {level}, {ACCEPTANCE[level]} (EBIOS RM acceptance class)"]
        return RiskScore(risk_id=scenario["risk_id"], asset_id=scenario["asset_id"], method=self.name,
                         score=score, scale=f"0-{MAX_SCORE} (severity G1-G4 x likelihood V1-V4)", level=level,
                         steps=steps, source=self.source)
