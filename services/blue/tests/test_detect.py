"""O-03: the rules against made-up logs that follow the O-02 attack-runner step by step, and against a real benign
export from DC01. Windows, Linux and DNS lines go through the real parsers first. No lab run is claimed here."""

import os
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from blue.detect.engine import FIELDS, Engine, RuleError, _rule, load_rules, severity
from blue.detect.replay import check_runs, detect, read_events
from blue.detect.runs import RunTracker
from blue.normalize.pipeline import normalize

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parents[3]
T0 = datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)
ATTACKER, INSIDE, GATEWAY = "10.10.30.50", "10.10.20.50", "opnsense.horusmart.lab"
STAFF = ["nour.adel", "karim.fathy", "salma.hany", "youssef.samir", "mariam.tarek", "omar.lotfy", "farida.nabil",
         "ali.mostafa", "hana.wael", "ziad.kamal"]
ASSETS = {"DC01": ("AST-DC01", 1), "LNX-APP01": ("AST-LNX-APP01", 3), "OPNSENSE": ("AST-FW-OPNSENSE", 1)}


def at(seconds: float) -> datetime:
    return T0 + timedelta(seconds=seconds)


def enriched(event: dict) -> dict:
    asset, tier = ASSETS[event["host_id"]]
    return event | {"asset_id": asset, "criticality_tier": tier, "stale_context": False}


def windows(seconds, code, user, ip=ATTACKER, **data):
    record = {"@timestamp": at(seconds).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
              "channel": "Security", "event_id": code, "record_id": int(seconds * 1000),
              "computer": "DC01.horusmart.lab",
              "data": {"TargetUserName": user, "IpAddress": ip, "IpPort": "50000", **data}}
    return enriched(normalize("windows_security", "DC01", record))


def auth(seconds, text):
    return enriched(normalize("linux_auth", "LNX-APP01", {"log": f"{at(seconds).isoformat()} lnx-app01 {text}"}))


def audit(seconds, key, exe="/usr/bin/dash", auid="appuser"):
    line = (f'type=SYSCALL msg=audit({at(seconds).timestamp():.3f}:{int(seconds * 10)}): arch=c000003e syscall=257 '
            f'success=yes auid=1001 uid=1001 comm="sh" exe="{exe}" key="{key}"\x1dAUID="{auid}" UID="{auid}"')
    return enriched(normalize("auditd", "LNX-APP01", {"log": line}))


def dns(seconds, name, client=INSIDE):
    line = f"<30>1 {at(seconds).isoformat()} {GATEWAY} unbound 77 - - [77:0] info: {client} {name}. TXT IN"
    return enriched(normalize("opnsense", "OPNSENSE", {"message": line}))


def arp(seconds, ip="10.10.20.30"):      # the parser for this line is in PR #163, so the event is written by hand
    return {**dns(seconds, "x"), "event_id": f"EVT-arp-{seconds}", "action": "arp_change", "event_code": "arp_moved",
            "src_ip": None, "dst_ip": ip, "dns_query": None, "mitre_hint": "T1557.002"}


# ---- one attack run each, with the runner's timing (lab/attack_runner/scenarios)
def ad_attack(start=0):
    tries = [(p, u) for p in range(4) for u in [*STAFF, "helpdesk01"]]
    events = [windows(start + n * 1.05, 4624 if (p, u) == (3, "helpdesk01") else 4625, u)
              for n, (p, u) in enumerate(tries)]
    end = start + len(tries) * 1.05
    return [*events, windows(end, 4768, "helpdesk01")] + [
        windows(end + 0.5 * n, 4769, "helpdesk01@HORUSMART.LAB", ServiceName=s, TicketEncryptionType=t)
        for n, (s, t) in enumerate([("svc_sql", "0x17"), ("svc_web", "0x12"), ("svc_backup", "0x12")], 1)]


def linux_attack(start=0):
    sudo = ("sudo:  appuser : PWD=/home/appuser ; USER=root ; COMMAND=/usr/bin/find /etc/hostname -exec /bin/sh -c "
            "'id; head -1 /etc/shadow' \\;")
    return [auth(start, f"sshd[900]: Accepted password for appuser from {ATTACKER} port 50000 ssh2"),
            auth(start + 0.6, "sudo:  appuser : PWD=/home/appuser ; USER=root ; COMMAND=list"),
            auth(start + 1.2, sudo), audit(start + 1.3, "privesc"), audit(start + 2, "cron"),
            audit(start + 2.1, "exec"), audit(start + 30, "exec", exe="/tmp/.hm-cache")]     # noqa: S108 - a path on the lab VM


def network_attack(start=0):
    rng = random.Random(1)  # noqa: S311 - test data
    chunk = "".join(rng.choices("abcdefghijklmnopqrstuvwxyz234567", k=50))
    return [arp(start), arp(start + 61)] + [dns(start + 68 + n * 0.2, f"{n:04d}.{chunk}.cdn-sync.horusmart.lab")
                                            for n in range(132)]


def ids(detections):
    return [d.rule_id for d in detections]


# ---- acceptance: all three scenarios raise the right alerts
def test_ad_scenario():
    spray, kerberoast, chain = detect(ad_attack())
    assert ids([spray, kerberoast, chain]) == ["WIN-SPRAY-001", "WIN-KERB-001", "WIN-CHAIN-001"]
    assert (spray.mitre_technique_id, spray.severity, spray.entity) == ("T1110.003", "critical", ATTACKER)
    assert spray.last_event_at < at(5) and "5 different accounts" in spray.explanation["summary"]
    assert (spray.response_kind, spray.response_target) == ("block_ip", ATTACKER)
    assert (kerberoast.response_kind, kerberoast.response_target) == ("disable_account", "helpdesk01")
    assert chain.first_event_at == spray.first_event_at and chain.confidence == 0.95 and chain.response_kind is None


def test_linux_scenario_finds_the_attacker_address_from_the_ssh_logon():
    sudo, cron = detect(linux_attack())
    assert ids([sudo, cron]) == ["LNX-SUDO-001", "LNX-CRON-001"]
    for d in (sudo, cron):
        assert (d.entity, d.response_kind, d.response_target, d.severity) == (ATTACKER, "block_ip", ATTACKER, "high")
        assert len(d.evidence_event_ids) == 2 and "logged on to LNX-APP01" in d.explanation["indicators"][1]


def test_network_scenario():
    found = detect(network_attack())
    assert ids(found) == ["NET-ARP-001", "NET-DNS-001", "NET-CHAIN-001"]
    assert found[0].response_kind is None and found[1].entity == found[2].entity == INSIDE


@pytest.mark.parametrize("attack, length, expected", [
    (ad_attack, 48, ["WIN-SPRAY-001", "WIN-KERB-001", "WIN-CHAIN-001"]), (linux_attack, 33, ["LNX-SUDO-001",
     "LNX-CRON-001"]), (network_attack, 96, ["NET-ARP-001", "NET-DNS-001", "NET-CHAIN-001"])])
def test_five_runs_in_a_row_are_all_detected(attack, length, expected):
    """The runner's loop waits only 30 s between runs: a long quiet time would hide runs 2 to 5."""
    assert ids(detect([e for n in range(5) for e in attack(n * (length + 30))])) == expected * 5


# ---- acceptance: the same rules on benign activity give few alerts
def test_real_benign_export_from_dc01_gives_no_alert():
    events = read_events(sorted((ROOT / "tests/fixtures/windows").glob("DC01_h03-verify_*.jsonl")))
    assert len(events) > 300 and detect(events) == []


@pytest.mark.parametrize("seed", range(40))
def test_benign_runs_like_the_runner_makes_them(seed):
    rng, events, t = random.Random(seed), [], 0.0  # noqa: S311 - test data
    while t < 1800:                                   # AD: correct logons, one typo in ten
        user = rng.choice(STAFF)
        events.append(windows(t, 4624, user))
        if rng.random() < 0.1:
            events.append(windows(t + 1, 4625, user))
        events.append(windows(t + 2, 4769, user, ServiceName="DC01$", TicketEncryptionType="0x12"))
        t += rng.uniform(20, 60)
    for n in range(0, 1800, 120):                     # Linux: short SSH sessions; network: known short names
        events += [auth(n, f"sshd[9]: Accepted password for appuser from {ATTACKER} port 5 ssh2"), audit(n + 1, "exec")]
        events += [dns(n + i, name) for i, name in enumerate(["www.microsoft.com", "github.com", "dc01.horusmart.lab"])]
    assert detect(sorted(events, key=lambda e: e["timestamp_utc"])) == []


def test_near_misses():
    assert detect([windows(n, 4625, STAFF[n % 4]) for n in range(40)]) == []                   # 4 accounts, not 5
    assert detect([windows(n, 4625, u, ip=f"10.10.20.{n + 60}") for n, u in enumerate(STAFF)]) == []  # 10 addresses
    assert detect([windows(n * 40, 4625, u) for n, u in enumerate(STAFF)]) == []               # too slow
    assert detect([dns(n, "a" * 45 + ".cdn.example.com") for n in range(50)]) == []            # one long name
    assert detect([auth(0, "sudo:  admin1 : PWD=/ ; USER=root ; COMMAND=/usr/bin/find /var -name x.log")]) == []
    assert detect([audit(0, "cron", auid="unset"), audit(1, "cron", auid="root")]) == []       # package update, root


# ---- the engine
def test_order_of_arrival_does_not_matter_for_a_chain_but_order_of_events_does():
    dns_first = [*network_attack()[2:], *network_attack()[:2]]
    assert "NET-CHAIN-001" in ids(replay(dns_first))
    late = [*network_attack()[2:], arp(200)]
    assert "NET-CHAIN-001" not in ids(replay(late))


def replay(events):
    """In the order given; detect() is the same, read_events() is what sorts."""
    engine = Engine(load_rules())
    return [d for event in events for d in engine.process(event)]


def test_a_chain_needs_the_same_attacker():
    events = [e for e in ad_attack() if e["event_code"] == "4625"]
    other = windows(60, 4769, "helpdesk01", ip="10.10.20.77", TicketEncryptionType="0x17")
    assert ids(detect([*events, other])) == ["WIN-SPRAY-001", "WIN-KERB-001"]


def test_rules_never_see_the_run_id():
    assert not {"labels", "raw_log"} & FIELDS
    raw = {"id": "X", "title": "t", "technique": None, "level": "low", "confidence": 0.5, "summary": "s",
           "timeframe": 1, "group_by": ["host_id"], "detection": {"labels": "EXR"}}
    with pytest.raises(RuleError, match="not allowed"):
        _rule(raw)
    plain = detect(ad_attack())
    marked = detect([e | {"labels": {"exercise_run_id": "EXR-20261220-AD01"}} for e in ad_attack()])
    assert [d.detection_id for d in plain] == [d.detection_id for d in marked]


@pytest.mark.parametrize("change", [{"level": "huge"}, {"confidence": 2}, {"detection": {"user|re": "("}},
                                    {"group_by": []}, {"response": "shutdown"}, {"steps": ["A"]}])
def test_a_broken_rule_stops_the_service(change):
    raw = {"id": "X", "title": "t", "technique": None, "level": "low", "confidence": 0.5, "summary": "s",
           "timeframe": 1, "group_by": ["host_id"], "detection": {"action": "a"}}
    _rule(raw)
    with pytest.raises(RuleError):
        _rule(raw | change)


def test_severity_follows_conventions_md():
    assert [severity("high", t) for t in (1, 2, 3, 4)] == ["critical", "critical", "high", "medium"]
    assert (severity("low", 4), severity("medium", None)) == ("info", "medium")


def test_silence_events_are_an_alert_or_a_health_notice():
    base = {**dns(0, "x"), "source": "other", "action": None, "dns_query": None, "src_ip": None}
    silent, health = (detect([base | {"event_code": code}])[0] for code in ("source_silent", "pipeline_silent"))
    assert (silent.rule_id, silent.mitre_technique_id, silent.response_kind) == ("R-SILENT-01", "T1562.006", None)
    assert (health.rule_id, health.mitre_technique_id) == ("R-HEALTH-01", None)


# ---- run IDs and the replay report
def marker(seconds, kind, run_id="EXR-20261220-AD01"):
    return {"event_id": f"EVT-{kind}-{run_id}", "timestamp_utc": at(seconds).isoformat(), "source": "other",
            "host_id": "ATTACK-RUNNER", "raw_log": "m", "action": "run_marker", "event_code": f"run_{kind}",
            "labels": {"exercise_run_id": run_id}}


def test_run_tracker():
    tracker = RunTracker()
    for event in (marker(0, "start"), marker(50, "end"), marker(80, "start", "EXR-20261220-AD02")):
        tracker.observe(event)
    assert tracker.at(at(20)) == "EXR-20261220-AD01" and tracker.at(at(65)) is None
    assert tracker.at(at(90)) == "EXR-20261220-AD02" and tracker.at(at(80 + 3600)) is None      # lost end marker


def test_replay_report():
    def z(seconds):
        return at(seconds).isoformat().replace("+00:00", "Z")
    stages = [{"technique": t} for t in ("T1110.003", "T1558.003")]
    good = {"run_id": "A", "kind": "attack", "status": "completed", "start_utc": z(0), "end_utc": z(50),
            "stages": stages}
    runs = [good, good | {"kind": "benign", "start_utc": z(900), "end_utc": z(999), "stages": []},
            good | {"status": "failed"}]
    attack, benign = check_runs(detect(ad_attack()), runs)
    assert (attack["alerts"], attack["detected"], attack["missed"]) == (3, ["T1110.003", "T1558.003"], [])
    assert benign["alerts"] == 0


@pytest.mark.integration
@pytest.mark.skipif(not os.environ.get("BLUE_DATABASE_URL"), reason="needs BLUE_DATABASE_URL (Postgres, blue_svc)")
def test_worker_survives_a_restart_in_the_middle_of_an_attack():
    import psycopg
    from blue.detect.worker import Detector
    from blue.normalize.worker import CREATE_TABLES
    from psycopg.types.json import Jsonb
    with psycopg.connect(os.environ["BLUE_DATABASE_URL"]) as conn:
        conn.execute("DROP TABLE IF EXISTS blue.events, blue.detections, blue.detector_state")
        conn.execute(CREATE_TABLES)
        for raw_id, e in enumerate([marker(-1, "start"), *ad_attack(), marker(60, "end")], 1):
            conn.execute("INSERT INTO blue.events VALUES (%s, %s, %s, %s, %s, %s, %s)", (
                e["event_id"], raw_id, e["timestamp_utc"], e["source"], e["host_id"], e.get("asset_id"), Jsonb(e)))
    Detector().create_tables()
    assert Detector().run_once(batch=4) == (4, [])                # three failures so far
    rest = Detector()                                             # a new process: memory is empty
    assert ids(rest.run_once()[1]) == ["WIN-SPRAY-001", "WIN-KERB-001", "WIN-CHAIN-001"]
    assert rest.run_once() == (0, [])
    with psycopg.connect(os.environ["BLUE_DATABASE_URL"]) as conn:
        rows = conn.execute("SELECT rule_id, severity, exercise_run_id, explanation->>'rule_id' FROM blue.detections "
                            "ORDER BY rule_id").fetchall()
        conn.execute("UPDATE blue.detector_state SET last_raw_id = 0")
    assert [r[0] for r in rows] == ["WIN-CHAIN-001", "WIN-KERB-001", "WIN-SPRAY-001"]
    assert {r[1:3] for r in rows} == {("critical", "EXR-20261220-AD01")} and all(r[0] == r[3] for r in rows)
    Detector().run_once()                                         # everything read twice: nothing stored twice
    with psycopg.connect(os.environ["BLUE_DATABASE_URL"]) as conn:
        assert conn.execute("SELECT count(*) FROM blue.detections").fetchone()[0] == 3

