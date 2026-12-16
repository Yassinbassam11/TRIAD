"""Cisco ASA (and FTD) syslog -> normalized_event (H-04 fallback, D-008; SRS M05-01 second vendor family).

We have no Cisco device in the lab (D-008: ASAv only if hardware allows; EVE notice of 14 Dec, issue #95). This
parser is tested on sample lines written by the team in the message formats of Cisco's ASA syslog message guide,
so in reports it is labelled "simulated" until a real ASA sends to the aggregator (udp/tcp 5516, tag cisco_asa.*).

Line shape, as the aggregator stores it in record["message"] (lab/collectors/README.md):

    <PRI>[timestamp][ device-id] : %ASA-<severity>-<message id>: <text>

The timestamp is optional ("logging timestamp"), in the legacy form 'Dec 14 2026 19:20:01' or the RFC 5424 form
'2026-12-14T19:20:01Z' ("logging timestamp rfc5424"). Without one, Fluent Bit's collected_at is used. A time without
a zone is UTC (lab rule, LAB_SETUP.md P7).

Message IDs with fields we read (the rest become an event with only the message ID, never guessed):
- 106001, 106023, 106100: connections denied or permitted by an ACL (src/dst, ports, ACL name)
- 302013, 302015: connection built; "inbound" means the first address started it, "outbound" the second
- 605004, 605005: management login denied / permitted (user, source)
- 113015: AAA authentication rejected (user, source)
- 733100: threat detection rate exceeded (object name, e.g. Scanning)
"""

import re
from datetime import datetime

from blue.normalize.event import clean, ip_or_none, make_event, parse_time, port_or_none

HEADER = re.compile(
    r"^(?:<\d{1,3}>)?\s*"
    r"(?:(?P<ts>[A-Z][a-z]{2} +\d{1,2} \d{4} \d{2}:\d{2}:\d{2}"
    r"|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)[: ]\s*)?"
    r"(?:(?P<host>[A-Za-z0-9][\w.-]*)\s*:?\s*)?"
    r"%(?:ASA|FTD)-(?P<severity>[0-7])-(?P<id>\d{6}): (?P<text>.*)$")
LEGACY_TIME = "%b %d %Y %H:%M:%S"
DEFAULT_HOST = "ASA"            # when the ASA does not send a device-id (no 'logging device-id hostname')

ADDR = r"[0-9a-fA-F.:]+"
MESSAGES: dict[str, tuple[re.Pattern, str | None]] = {
    "106001": (re.compile(
        rf"Inbound TCP connection denied from (?P<src>{ADDR})/(?P<sport>\d+) to (?P<dst>{ADDR})/(?P<dport>\d+)"),
        "deny"),
    "106023": (re.compile(
        rf"Deny (?P<proto>\S+) src [^:\s]+:(?P<src>{ADDR})(?:/(?P<sport>\d+))? "
        rf"dst [^:\s]+:(?P<dst>{ADDR})(?:/(?P<dport>\d+))?.*? by access-group \"(?P<rule>[^\"]+)\""),
        "deny"),
    "106100": (re.compile(
        rf"access-list (?P<rule>\S+) (?P<verdict>permitted|denied|est-allowed) (?P<proto>\S+) "
        rf"[^/\s]+/(?P<src>{ADDR})\((?P<sport>\d+)\) -> [^/\s]+/(?P<dst>{ADDR})\((?P<dport>\d+)\)"),
        None),
    "302013": (re.compile(
        rf"Built (?P<direction>inbound|outbound) (?P<proto>TCP|UDP) connection \d+ for "
        rf"[^:\s]+:(?P<a>{ADDR})/(?P<aport>\d+) .*?to [^:\s]+:(?P<b>{ADDR})/(?P<bport>\d+)"),
        "allow"),
    "605004": (re.compile(
        rf"Login denied from (?P<src>{ADDR})/(?P<sport>\d+) to [^:\s]+:(?P<dst>{ADDR})/\S+ "
        r"for user \"(?P<user>[^\"]*)\""),
        "logon_failure"),
    "605005": (re.compile(
        rf"Login permitted from (?P<src>{ADDR})/(?P<sport>\d+) to [^:\s]+:(?P<dst>{ADDR})/\S+ "
        r"for user \"(?P<user>[^\"]*)\""),
        "logon_success"),
    "113015": (re.compile(
        rf"AAA user authentication Rejected : reason = (?P<rule>[^:]+?) :.*?user = (?P<user>[^:\s]+) : "
        rf"user IP = (?P<src>{ADDR})"),
        "logon_failure"),
    "733100": (re.compile(r"\[\s*(?P<rule>[^\]]+?)\s*\] drop rate-\d+ exceeded"), "threat_detected"),
}
MESSAGES["302015"] = MESSAGES["302013"]     # same text, UDP
VERDICT = {"permitted": "allow", "est-allowed": "allow", "denied": "deny"}


def asa_time(text: str | None, record: dict) -> datetime:
    if text and text[0].isalpha():
        return datetime.strptime(re.sub(" +", " ", text), LEGACY_TIME)    # no zone: UTC (lab rule)
    if text:
        return parse_time(text)
    return parse_time(record["collected_at"])     # no timestamp on the line: when Fluent Bit received it


def fields_of(message_id: str, text: str) -> dict:
    known = MESSAGES.get(message_id)
    match = known[0].search(text) if known else None
    if not match:
        return {}
    groups = match.groupdict()
    action = known[1] or VERDICT.get(groups.get("verdict", ""))
    src, sport, dst, dport = groups.get("src"), groups.get("sport"), groups.get("dst"), groups.get("dport")
    if "direction" in groups:     # 302013/302015: who started the connection depends on the direction
        first, second = (groups["a"], groups["aport"]), (groups["b"], groups["bport"])
        (src, sport), (dst, dport) = (first, second) if groups["direction"] == "inbound" else (second, first)
    return {"action": action, "src_ip": ip_or_none(src), "dst_ip": ip_or_none(dst), "src_port": port_or_none(sport),
            "dst_port": port_or_none(dport), "user": clean(groups.get("user")), "rule_name": clean(groups.get("rule"))}


def parse_cisco_asa(record: dict, host: str) -> dict | None:
    line = record.get("message")
    match = HEADER.match(line) if isinstance(line, str) else None
    if not match:
        return None
    return make_event(
        source="cisco_asa", host_id=(match["host"] or DEFAULT_HOST).split(".")[0].upper(),
        timestamp=asa_time(match["ts"], record), raw_log=line, event_code=match["id"],
        **{k: v for k, v in fields_of(match["id"], match["text"]).items() if v is not None})
