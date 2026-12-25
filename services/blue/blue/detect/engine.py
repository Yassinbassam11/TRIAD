"""The matcher for rules/*.yml (O-03). No database and no clock: the same events always give the same detections.

- Time is the event's own time (timestamp_utc). Events may arrive a little out of order.
- A rule counts matching events per group (for example per source IP) inside its timeframe. When it fires, it stays
  quiet for its cooldown (default 60 s) and starts counting again from zero. Long attacks therefore give a few
  detections, not hundreds; grouping them into one incident is O-06.
- Rules can only use the fields in FIELDS. `labels` and `raw_log` are not in it: they may hold the exercise run ID,
  and a rule must never know that an exercise is running (DEP-02).
"""

import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

import yaml

from blue.gate.explanation import build as build_explanation

RULES_DIR = Path(__file__).parent / "rules"
FIELDS = {"source", "host_id", "asset_id", "criticality_tier", "src_ip", "dst_ip", "src_port", "dst_port", "user",
          "process", "event_code", "action", "mitre_hint", "dns_query", "rule_name", "url", "http_method", "user_agent"}
ENTITIES = {"src_ip", "dst_ip", "host_id", "logon_ip"}
LOGON_AGE = timedelta(hours=8)          # how long an SSH logon explains later commands of the same user
SKEW = timedelta(seconds=2)             # clocks of the lab hosts agree within 2 s (preflight P7)
MAX_EVIDENCE = 50
# CONVENTIONS.md section 4: base severity -> severity on tier 1, 2, 3, 4.
SEVERITY = {"high": ("critical", "critical", "high", "medium"), "medium": ("critical", "high", "medium", "low"),
            "low": ("high", "medium", "low", "info")}


class RuleError(ValueError):
    """A rule file is wrong. The service does not start with a broken rule."""


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    technique: str | None
    level: str
    confidence: float
    summary: str
    timeframe: timedelta
    cooldown: timedelta
    detection: tuple[tuple[str, str, object], ...] = ()     # (field, modifier, value), all must match
    group_by: tuple[str, ...] = ()
    distinct: str | None = None                             # count different values of this field, else events
    at_least: int = 1
    entity: str = "src_ip"
    response: str | None = None
    steps: tuple[str, ...] = ()                             # only chains
    join: str = ""                                          # only chains: entity or network


@dataclass
class Detection:
    detection_id: str
    rule_id: str
    mitre_technique_id: str | None
    severity: str
    confidence: float
    entity: str
    asset_id: str | None
    asset_tier: int | None
    stale_context: bool
    first_event_at: datetime
    last_event_at: datetime
    evidence_event_ids: list[str]
    explanation: dict
    response_kind: str | None = None
    response_target: str | None = None


@dataclass
class _Group:
    events: list[tuple[datetime, dict]] = field(default_factory=list)
    fired_at: datetime | None = None


# ---- loading

def _rule(raw: dict) -> Rule:
    try:
        chain = "steps" in raw
        threshold = raw.get("threshold", {"events": 1})
        distinct = threshold.get("distinct")
        conditions = []
        for key, value in raw.get("detection", {}).items():
            name, _, modifier = key.partition("|")
            if name not in FIELDS:
                raise RuleError(f"{raw['id']}: field {name!r} is not allowed in a rule")
            if modifier not in ("", "re", "exists", "not", "label_len"):
                raise RuleError(f"{raw['id']}: unknown modifier {modifier!r}")
            conditions.append((name, modifier, re.compile(value) if modifier == "re" else value))
        rule = Rule(
            id=raw["id"], title=raw["title"], technique=raw["technique"], level=raw["level"],
            confidence=float(raw["confidence"]), summary=raw["summary"],
            timeframe=timedelta(seconds=raw["timeframe"]), cooldown=timedelta(seconds=raw.get("cooldown", 60)),
            detection=tuple(conditions), group_by=tuple(raw.get("group_by", ())), distinct=distinct,
            at_least=int(threshold["at_least"] if distinct else threshold["events"]),
            entity=raw.get("entity", "src_ip"), response=raw.get("response"),
            steps=tuple(raw.get("steps", ())), join=raw.get("join", ""))
    except (KeyError, TypeError, re.error) as error:
        raise RuleError(f"{raw.get('id', raw)}: {type(error).__name__}: {error}") from error
    names = set(rule.group_by) | ({distinct} if distinct else set())
    if rule.level not in SEVERITY or not 0 < rule.confidence <= 1 or names - FIELDS or rule.entity not in ENTITIES:
        raise RuleError(f"{rule.id}: bad level, confidence, group_by, distinct or entity")
    if chain and (len(rule.steps) < 2 or rule.join not in ("entity", "network")):
        raise RuleError(f"{rule.id}: a chain needs two or more steps and join: entity or network")
    if not chain and (not rule.detection or not rule.group_by):
        raise RuleError(f"{rule.id}: detection and group_by are required")
    if rule.response not in (None, "block_ip", "disable_account"):
        raise RuleError(f"{rule.id}: unknown response {rule.response!r}")
    return rule


def load_rules(folder: Path = RULES_DIR) -> list[Rule]:
    rules = [_rule(raw) for path in sorted(folder.glob("*.yml"))
             for raw in yaml.safe_load(path.read_text(encoding="utf-8")) or []]
    ids = [rule.id for rule in rules]
    if len(ids) != len(set(ids)):
        raise RuleError("two rules have the same id")
    for rule in rules:
        if missing := set(rule.steps) - set(ids):
            raise RuleError(f"{rule.id}: unknown steps {sorted(missing)}")
    return rules


# ---- matching

def when(event: dict) -> datetime:
    return datetime.fromisoformat(event["timestamp_utc"].replace("Z", "+00:00"))


def _matches(condition: tuple[str, str, object], event: dict) -> bool:
    name, modifier, wanted = condition
    value = event.get(name)
    if modifier == "exists":
        return (value is not None) == wanted
    if modifier == "not":
        return value not in wanted
    if value is None:
        return False
    if modifier == "re":
        return wanted.search(str(value)) is not None
    if modifier == "label_len":                     # the longest part between the dots of a DNS name
        return max(map(len, str(value).split("."))) >= wanted
    return value in wanted if isinstance(wanted, list) else value == wanted


def severity(level: str, tier: int | None) -> str:
    """Rule severity weighted by the asset's tier. An unknown tier keeps the rule's own severity."""
    return SEVERITY[level][tier - 1] if tier in (1, 2, 3, 4) else level


def network(entity: str) -> str | None:
    try:
        return str(ipaddress.ip_network(f"{entity}/24", strict=False))
    except ValueError:
        return None


def is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


class Engine:
    def __init__(self, rules: list[Rule]):
        self.rules = [r for r in rules if not r.steps]
        self.chains = [r for r in rules if r.steps]
        self.titles = {r.id: r.title for r in rules}
        self.groups: dict[tuple, _Group] = {}
        self.logons: dict[tuple[str, str], tuple[datetime, str, str]] = {}   # (host, user) -> time, IP, event ID
        self.recent: list[Detection] = []                                    # for the chains
        self.newest: datetime | None = None

    def process(self, event: dict) -> list[Detection]:
        event = {k: v for k, v in event.items() if k not in ("labels", "raw_log")}
        moment = when(event)
        self._forget(moment)
        if event.get("action") == "logon_success" and event.get("src_ip") and event.get("user"):
            self.logons[(event["host_id"], event["user"].lower())] = (moment, event["src_ip"], event["event_id"])
        found = []
        for rule in self.rules:
            if all(_matches(condition, event) for condition in rule.detection):
                if detection := self._count(rule, event, moment):
                    found.append(detection)
        for detection in list(found):
            found += self._chains(detection)
        return found

    def _count(self, rule: Rule, event: dict, moment: datetime) -> Detection | None:
        key = (rule.id, *(str(event.get(name)).lower() for name in rule.group_by))
        group = self.groups.setdefault(key, _Group())
        if group.fired_at and group.fired_at - rule.timeframe <= moment < group.fired_at + rule.cooldown:
            return None
        group.events.append((moment, event))
        group.events.sort(key=lambda item: item[0])
        newest = group.events[-1][0]
        group.events = [item for item in group.events if newest - item[0] <= rule.timeframe]
        values = {str(e.get(rule.distinct)).lower() for _, e in group.events if e.get(rule.distinct)}
        if (len(values) if rule.distinct else len(group.events)) < rule.at_least:
            return None
        events, group.events, group.fired_at = group.events, [], newest
        return self._detection(rule, events, len(values))

    def _detection(self, rule: Rule, events: list[tuple[datetime, dict]], distinct: int) -> Detection:
        first, last = events[0][0], events[-1][0]
        event = events[-1][1]
        ids = [e["event_id"] for _, e in events][:MAX_EVIDENCE]
        indicators = [f"{rule.title} ({rule.technique})" if rule.technique else rule.title]
        entity = event.get(rule.entity) if rule.entity != "logon_ip" else None
        if rule.entity == "logon_ip":              # sudo and audit lines have no IP: take it from the user's logon
            logon = self.logons.get((event["host_id"], str(event.get("user")).lower()))
            if logon and -SKEW <= first - logon[0] <= LOGON_AGE:
                entity = logon[1]
                ids = [logon[2], *ids][:MAX_EVIDENCE]
                indicators.append(f"{event.get('user')} had logged on to {event['host_id']} from {entity}")
        entity = entity or event["host_id"]
        text = rule.summary.format(entity=entity, host=event["host_id"], user=event.get("user") or "unknown user",
                                   process=(event.get("process") or "an unknown program")[:200], distinct=distinct,
                                   count=len(events), seconds=max(1, round((last - first).total_seconds())))
        targets = {"block_ip": entity if is_ip(entity) else None, "disable_account": event.get("user")}
        target = targets.get(rule.response)
        return self._remember(self._make(rule, entity, event, first, last, ids, text, indicators, target))

    @staticmethod
    def _make(rule: Rule, entity: str, event: dict, first: datetime, last: datetime, ids: list[str], text: str,
              indicators: list[str], target: str | None) -> Detection:
        digest = hashlib.sha256("|".join([rule.id, *sorted(ids)]).encode()).hexdigest()[:12]
        tier = event.get("criticality_tier")
        return Detection(
            detection_id=f"DET-{digest}", rule_id=rule.id, mitre_technique_id=rule.technique,
            severity=severity(rule.level, tier), confidence=rule.confidence, entity=entity,
            asset_id=event.get("asset_id"), asset_tier=tier, stale_context=event.get("stale_context", True),
            first_event_at=first, last_event_at=last, evidence_event_ids=ids,
            explanation=build_explanation(text, ids, rule_id=rule.id, indicators=indicators),
            response_kind=rule.response if target else None, response_target=target)

    def _remember(self, detection: Detection) -> Detection:
        self.recent.append(detection)
        return detection

    def _chains(self, new: Detection) -> list[Detection]:
        """Look for a chain that the new detection completes, whichever step arrived last."""
        found = []
        for chain in self.chains:
            if new.rule_id not in chain.steps:
                continue
            link = network if chain.join == "network" else str
            picked: list[Detection] = []
            for step in reversed(chain.steps):       # last step first; before it, the latest earlier match
                candidates = [new] if step == new.rule_id else [
                    d for d in self.recent if d.rule_id == step and link(d.entity) == link(new.entity)]
                if picked:
                    candidates = [d for d in candidates if d.first_event_at <= picked[-1].first_event_at]
                if not candidates or link(new.entity) is None:
                    break
                picked.append(max(candidates, key=lambda d: d.first_event_at))
            picked.reverse()
            if len(picked) < len(chain.steps) or picked[-1].last_event_at - picked[0].first_event_at > chain.timeframe:
                continue
            last = picked[-1]
            ids = list(dict.fromkeys(i for d in picked for i in d.evidence_event_ids))[:MAX_EVIDENCE]
            event = {"asset_id": last.asset_id, "criticality_tier": last.asset_tier,
                     "stale_context": last.stale_context}
            found.append(self._make(chain, last.entity, event, picked[0].first_event_at, last.last_event_at, ids,
                                    chain.summary.format(entity=last.entity),
                                    [d.explanation["summary"] for d in picked], None))
            self.recent = [d for d in self.recent if not any(d is p for p in picked)]     # each step is used once
        return found

    def _forget(self, moment: datetime) -> None:
        """Drop state that no rule can need any more (at most once per minute of event time)."""
        if self.newest and moment - self.newest < timedelta(minutes=1):
            return
        self.newest = moment
        keep = max([r.timeframe + r.cooldown for r in self.rules], default=timedelta())
        self.groups = {k: g for k, g in self.groups.items()
                       if any(t and moment - t <= keep for t in (g.fired_at, g.events[-1][0] if g.events else None))}
        self.logons = {k: v for k, v in self.logons.items() if moment - v[0] <= LOGON_AGE}
        longest = max([c.timeframe for c in self.chains], default=timedelta())
        self.recent = [d for d in self.recent if moment - d.last_event_at <= longest]
