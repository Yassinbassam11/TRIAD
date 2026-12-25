"""Firewall and IDS syslog -> normalized_event (H-06, SRS M05-01).

The aggregator stores each syslog line unchanged as record["message"] (lab/collectors/README.md).
- OPNsense sends RFC 5424 (System > Settings > Logging > Remote, "RFC5424" ticked). One stream holds three programs:
  filterlog (firewall), suricata (IDS alerts) and unbound (DNS queries).
- With that box not ticked (its default, seen in the lab on 20 Dec) it sends the old BSD format, `Dec 20 21:12:06 host
  app[pid]: text`. It is read too, but it has no year, no zone and no fraction: the year comes from the arrival time and
  the time is taken as UTC, the clock of our OPNsense. RFC 5424 stays the setting to use.
- FortiGate sends key=value pairs.
- The kernel's ARP warning `arp: 10.10.20.30 moved from <mac> to <mac> on vtnet1` is the ARP spoofing signal
  (T1557.002, O-02 network scenario): one host's IP suddenly answers from another MAC. It needs the `kernel`
  application in OPNsense's remote logging target (LAB_TOPOLOGY.md section 3, step 5).
- The O-02 attack-runner sends a run marker on the same port (program `triad-runner`, detect/README.md):
  `triad_run start EXR-20261219-NET01 2026-12-19T10:00:00.000Z`. It becomes source "other", action "run_marker",
  event_code run_start / run_end, timed by the time inside the line (the runner's clock, the same as runs.jsonl).
  G-03 drops source "other", so a marker is never an ML window.
A line in another format returns None and stays only in blue.raw_events.
"""

import re
from calendar import isleap
from datetime import datetime, timezone

from blue.normalize.event import clean, ip_or_none, make_event, parse_time, port_or_none

RFC5424 = re.compile(
    r"^<\d{1,3}>1 (?P<ts>\S+) (?P<host>\S+) (?P<app>\S+) \S+ \S+ (?P<sd>-|(?:\[[^\]]*\])+) ?(?P<msg>.*)$")
BSD_SYSLOG = re.compile(
    r"^<\d{1,3}>(?P<ts>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) (?P<host>\S+) (?P<app>[^\s:\[]+)(?:\[\d+\])?: "
    r"(?P<msg>.*)$")
SURICATA = re.compile(
    r"\[(?P<gid>\d+):(?P<sid>\d+):\d+\] (?P<signature>.+?) \[Classification: [^\]]*\] \[Priority: \d+\] "
    r"\{\w+\} (?P<src>[0-9a-fA-F.:]+?):(?P<sport>\d+) -> (?P<dst>[0-9a-fA-F.:]+?):(?P<dport>\d+)")
UNBOUND_QUERY = re.compile(r"info: (?P<client>\S+) (?P<qname>\S+) (?P<qtype>\S+) IN$")
ARP_MOVED = re.compile(r"arp: (?P<ip>[0-9.]+) moved from (?P<old>[0-9a-fA-F:]{17}) to (?P<new>[0-9a-fA-F:]{17}) "
                       r"on (?P<iface>\S+)")
RUN_MARKER = re.compile(r"^triad_run (?P<event>start|end) (?P<run_id>EXR-[0-9]{8}-[A-Z0-9]{3,8}) (?P<when>\S+Z)$")
FORTIGATE_PAIR = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\S+)')
FILTER_ACTION = {"pass": "allow", "block": "deny", "reject": "deny"}
FORTI_ACTION = {"accept": "allow", "close": "allow", "timeout": "allow", "server-rst": "allow",
                "client-rst": "allow", "deny": "deny", "blocked": "deny", "dropped": "deny"}


def short_host(name: str) -> str:
    return name.split(".")[0].upper()


def filterlog_fields(csv_text: str) -> dict:
    """OPNsense filterlog CSV: rule,sub,anchor,tracker,iface,reason,action,dir,ipver, then IPv4 or IPv6 fields."""
    f = csv_text.split(",")
    if len(f) < 9 or f[8] not in ("4", "6"):
        return {}
    src, dst, ports = (18, 19, 20) if f[8] == "4" else (15, 16, 17)
    proto = f[16] if f[8] == "4" else f[12]
    fields = {"action": FILTER_ACTION.get(f[6], f[6] or None), "event_code": "filterlog"}
    if len(f) > dst:
        fields |= {"src_ip": ip_or_none(f[src]), "dst_ip": ip_or_none(f[dst])}
    if proto in ("tcp", "udp") and len(f) > ports + 1:
        fields |= {"src_port": port_or_none(f[ports]), "dst_port": port_or_none(f[ports + 1])}
    return fields


def bsd_time(text: str, collected_at: str | None) -> datetime:
    """'Dec 20 21:12:06' + the arrival time -> UTC, in the year that puts it closest to the arrival (31 Dec / 1 Jan)."""
    arrived = parse_time(collected_at) if collected_at else datetime.now(timezone.utc)
    in_year = [datetime.strptime(f"{year} {text} +0000", "%Y %b %d %H:%M:%S %z")
               for year in (arrived.year - 1, arrived.year, arrived.year + 1)
               if "Feb 29" not in text or isleap(year)]
    if not in_year:
        raise ValueError(f"no such date near {arrived.year}: {text}")
    return min(in_year, key=lambda time: abs(time - arrived))


def parse_opnsense(record: dict, host: str) -> dict | None:
    line = record.get("message")
    if not isinstance(line, str):
        return None
    if match := RFC5424.match(line):
        time = parse_time(match["ts"])
    elif match := BSD_SYSLOG.match(line):
        time = bsd_time(match["ts"], record.get("collected_at"))
    else:
        return None
    common = {"host_id": short_host(match["host"]), "timestamp": time, "raw_log": line}
    app, msg = match["app"], match["msg"]

    if app == "triad-runner":
        marker = RUN_MARKER.match(msg.strip())
        if not marker:
            return None                        # the runner's program name with another text: not guessed
        return make_event(source="other", action="run_marker", event_code=f"run_{marker['event']}",
                          host_id=common["host_id"], timestamp=parse_time(marker["when"]), raw_log=line)

    if app == "filterlog":
        fields = filterlog_fields(msg)
        return make_event(source="opnsense", **fields, **common) if fields else None
    if app == "suricata" and (alert := SURICATA.search(msg)):   # its own notices (start, stop) fall to the last line
        return make_event(
            source="suricata", action="ids_alert", event_code=alert["sid"], rule_name=alert["signature"],
            src_ip=ip_or_none(alert["src"]), dst_ip=ip_or_none(alert["dst"]),
            src_port=port_or_none(alert["sport"]), dst_port=port_or_none(alert["dport"]), **common)
    if app == "unbound" and (query := UNBOUND_QUERY.search(msg)):
        return make_event(source="opnsense", action="dns_query", event_code=query["qtype"],
                          src_ip=ip_or_none(query["client"]), dns_query=query["qname"].rstrip("."), **common)
    if app == "kernel" and (arp := ARP_MOVED.search(msg)):
        # dst_ip = the address whose MAC changed (the impersonated host); both MACs stay in raw_log.
        return make_event(source="opnsense", action="arp_change", event_code="arp_moved", process="kernel",
                          dst_ip=ip_or_none(arp["ip"]), mitre_hint="T1557.002", **common)
    return make_event(source="opnsense", process=app, **common)


def fortigate_time(pairs: dict) -> datetime:
    """eventtime is epoch in s, ms, µs or ns depending on FortiOS version; else date + time (+ tz)."""
    if (epoch := pairs.get("eventtime", "")).isdigit() and len(epoch) >= 10:
        return datetime.fromtimestamp(int(epoch) / 10 ** (len(epoch) - 10), tz=timezone.utc)
    return parse_time(f"{pairs['date']}T{pairs['time']}{pairs.get('tz', '')}")   # no tz = UTC (lab rule)


def parse_fortigate(record: dict, host: str) -> dict | None:
    line = record.get("message")
    if not isinstance(line, str):
        return None
    pairs = {k: v.strip('"') for k, v in FORTIGATE_PAIR.findall(line)}
    if "logid" not in pairs or "date" not in pairs and "eventtime" not in pairs:
        return None
    action = clean(pairs.get("action"))
    if pairs.get("subtype") == "ips":
        action = "ids_alert"
    return make_event(
        source="fortigate", host_id=short_host(pairs.get("devname") or host), timestamp=fortigate_time(pairs),
        raw_log=line, event_code=pairs["logid"], action=FORTI_ACTION.get(action, action),
        src_ip=ip_or_none(pairs.get("srcip")), dst_ip=ip_or_none(pairs.get("dstip")),
        src_port=port_or_none(pairs.get("srcport")), dst_port=port_or_none(pairs.get("dstport")),
        user=clean(pairs.get("user") or pairs.get("srcuser")), rule_name=clean(pairs.get("attack")))
