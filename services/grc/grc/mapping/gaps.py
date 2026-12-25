"""Gap finder (A-04 step 3, SRS M09-03, 419-C5). Deterministic: fixed rules over checked links, no LLM.

1. Obligation coverage, per obligation of an uploaded regulation:
     not_applicable  the duty is a public body's, not HorusMart's (scope.py); its links are shown but not counted
     met           an equivalent or overlapping link to an implemented control that is not a general one
     partly_met    links exist, but only partial ones, only to controls that are partial or planned, or only a
                   general control (controls.yaml `general: true`, the security policy) covers it fully
     not_met       marked framework-specific: no HorusMart control addresses it
     not_reviewed  no accepted link and no framework-specific mark yet, or the CISO rejected every link
                   (the mapping is not finished)
   A link the CISO rejected (review.py) is never counted. A link that still waits for the CISO is counted.
   Every verdict other than "met" says why.
2. Framework gaps (419-C5), from the catalog and the asset register:
     asset gap     an asset must follow a framework, but no implemented control on it cites that framework
     control gap   a control cites some of the frameworks its assets must follow, but not the others
"""
from __future__ import annotations

from dataclasses import dataclass, field

from grc.mapping.controls import Control
from grc.mapping.links import MappingSet, ObligationLike
from grc.mapping.review import REJECTED
from grc.mapping.scope import Scope, load_scopes, out_of_scope

FULL = ("equivalent", "overlapping")  # relations that cover the whole obligation


@dataclass(frozen=True)
class Coverage:
    obligation_id: str
    regulation: str
    clause_id: str
    verdict: str                 # met | partly_met | not_met | not_reviewed | not_applicable
    control_ids: tuple[str, ...]
    reasons: tuple[str, ...]     # empty when met


@dataclass(frozen=True)
class AssetGap:
    asset_id: str
    framework: str
    reason: str


@dataclass(frozen=True)
class ControlGap:
    control_id: str
    cites: tuple[str, ...]       # frameworks the control cites that its assets need
    missing: tuple[str, ...]     # frameworks its assets need that it does not cite


@dataclass
class GapReport:
    coverage: list[Coverage] = field(default_factory=list)
    asset_gaps: list[AssetGap] = field(default_factory=list)
    control_gaps: list[ControlGap] = field(default_factory=list)

    def obligation_gaps(self) -> list[Coverage]:
        return [c for c in self.coverage if c.verdict not in ("met", "not_applicable")]


def cover(obligation: ObligationLike, mapping: MappingSet, controls: dict[str, Control],
          scopes: dict[str, Scope]) -> Coverage:
    oid = obligation.obligation_id
    proposed = [k for k in mapping.links if k.obligation_id == oid]
    links = [k for k in proposed if k.status != REJECTED]
    specific = [s for s in mapping.specific if s.obligation_id == oid]
    ids = tuple(k.control_id for k in links)

    def result(verdict: str, reasons: list[str]) -> Coverage:
        return Coverage(oid, obligation.regulation, obligation.clause_id, verdict, ids, tuple(reasons))

    if not_ours := out_of_scope(obligation, scopes):
        return result("not_applicable", [not_ours])
    if specific:
        return result("not_met", [f"framework-specific: {specific[0].rationale}"])
    if proposed and not links:
        return result("not_reviewed", ["the CISO rejected every proposed link: a person must map this obligation"])
    if not links:
        return result("not_reviewed", ["no accepted link yet"])
    full = [k.control_id for k in links if k.relation in FULL and controls[k.control_id].status == "implemented"]
    if any(not controls[cid].general for cid in full):
        return result("met", [])
    reasons = [f"{cid} is a general policy: it cannot meet an obligation alone, a specific control must"
               for cid in full]
    if all(k.relation not in FULL for k in links):
        reasons.append("every link is partially_overlapping: part of the obligation has no control")
    reasons += [f"{k.control_id} is {controls[k.control_id].status}, not implemented"
                for k in links if controls[k.control_id].status != "implemented"]
    return result("partly_met", reasons)


def asset_gaps(controls: list[Control], register: dict) -> list[AssetGap]:
    gaps = []
    for asset in register["assets"]:
        for framework in asset.get("applicable_standards", []):
            on_asset = [c for c in controls if asset["asset_id"] in c.assets and framework in c.refs]
            if not on_asset:
                gaps.append(AssetGap(asset["asset_id"], framework, "no control on this asset cites it"))
            elif not any(c.status == "implemented" for c in on_asset):
                names = ", ".join(f"{c.control_id} ({c.status})" for c in on_asset)
                gaps.append(AssetGap(asset["asset_id"], framework, f"only controls not implemented yet: {names}"))
    return gaps


def control_gaps(controls: list[Control], register: dict) -> list[ControlGap]:
    needs = {a["asset_id"]: set(a.get("applicable_standards", [])) for a in register["assets"]}
    gaps = []
    for control in controls:
        needed = set().union(*(needs[a] for a in control.assets))
        cites = needed & set(control.refs)
        missing = needed - set(control.refs)
        if cites and missing:  # meets one framework its assets need, but not another
            gaps.append(ControlGap(control.control_id, tuple(sorted(cites)), tuple(sorted(missing))))
    return gaps


def find_gaps(mapping: MappingSet, obligations: list[ObligationLike], controls: list[Control],
              register: dict, scopes: dict[str, Scope] | None = None) -> GapReport:
    scopes = load_scopes() if scopes is None else scopes
    by_id = {c.control_id: c for c in controls}
    return GapReport([cover(o, mapping, by_id, scopes) for o in obligations],
                     asset_gaps(controls, register), control_gaps(controls, register))
