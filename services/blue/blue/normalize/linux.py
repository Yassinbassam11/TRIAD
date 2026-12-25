"""LNX-APP01 logs -> normalized_event (H-06, SRS M05-03).

Fluent Bit `tail` stores each line as record["log"] (lab/collectors/linux/fluent-bit.conf).
- auth.log and syslog: Ubuntu 24.04 rsyslog format "2026-12-08T10:00:00.123456+00:00 host program[pid]: text".
- audit.log: one line per record type. SYSCALL lines carry the rule key (LAB_SETUP.md section 6); SOCKADDR lines
  carry the address of a `connect` call. Lines of one audit event share the serial in msg=audit(<time>:<serial>).
"""

import re
from datetime import datetime, timezone

from blue.normalize.event import clean, ip_or_none, make_event, parse_time

SYSLOG_LINE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\S+) (?P<host>\S+) (?P<prog>[\w./@()-]+)(?:\[\d+\])?: (?P<msg>.*)$")
AUTH_PATTERNS = [   # (regex, action, mitre_hint)
    (re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"),
     "logon_failure", "T1110"),
    (re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)"), "logon_failure", "T1110"),
    (re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"),
     "logon_success", None),
    (re.compile(r"^\s*(?P<user>\S+) : .*COMMAND=(?P<cmd>.+)$"), "sudo_command", "T1548.003"),
]
AUDIT_LINE = re.compile(r"^type=(?P<type>\w+) msg=audit\((?P<epoch>\d+\.\d+):(?P<serial>\d+)\): (?P<body>.*)$")
AUDIT_PAIR = re.compile(r'(\w+)=("[^"]*"|\S+)')
AUDIT_KEYS = {   # rule key (LAB_SETUP.md section 6) -> (action, mitre_hint)
    "exec": ("process_start", None),
    "sudoers": ("sudoers_change", "T1548.003"),
    "cron": ("cron_change", "T1053.003"),
    "systemd": ("systemd_unit_change", "T1543.002"),
    "privesc": ("setuid_call", "T1548"),
    "outbound": ("network_connect", None),
}
UNSET_AUID = {"4294967295", "unset", "-1"}


def short_host(name: str) -> str:
    return name.split(".")[0].upper()


def parse_syslog_file(record: dict, host: str, source: str) -> dict | None:
    line = record.get("log")
    match = SYSLOG_LINE.match(line) if isinstance(line, str) else None
    if not match:
        return None
    fields = {"process": match["prog"]}
    if source == "linux_auth":
        for pattern, action, hint in AUTH_PATTERNS:
            if found := pattern.search(match["msg"]):
                groups = found.groupdict()
                fields |= {"action": action, "mitre_hint": hint, "user": groups["user"],
                           "src_ip": ip_or_none(groups.get("ip"))}
                if groups.get("cmd"):
                    fields["process"] = groups["cmd"].strip()
                break
    return make_event(source=source, host_id=short_host(match["host"]), timestamp=parse_time(match["ts"]),
                      raw_log=line, **fields)


def parse_auth(record: dict, host: str) -> dict | None:
    return parse_syslog_file(record, host, "linux_auth")


def parse_syslog(record: dict, host: str) -> dict | None:
    return parse_syslog_file(record, host, "linux_syslog")


def sockaddr(hex_text: str) -> tuple[str | None, int | None]:
    """saddr=02000050... (AF_INET): bytes 2-3 port, 4-7 IPv4. Other families (Unix, IPv6) -> (None, None)."""
    try:
        raw = bytes.fromhex(hex_text)
    except ValueError:
        return None, None
    if len(raw) >= 8 and raw[0:2] == b"\x02\x00":
        return ".".join(str(b) for b in raw[4:8]), int.from_bytes(raw[2:4], "big")
    return None, None


def parse_auditd(record: dict, host: str) -> dict | None:
    line = record.get("log")
    match = AUDIT_LINE.match(line) if isinstance(line, str) else None
    if not match:
        return None
    # ENRICHED log format adds names after a \x1d separator (AUID="kali"); keep the first value of each key.
    pairs: dict[str, str] = {}
    for key, value in AUDIT_PAIR.findall(match["body"].replace("\x1d", " ")):
        pairs.setdefault(key, value.strip('"'))
    action, hint = AUDIT_KEYS.get(pairs.get("key", ""), (None, None))
    fields = {"event_code": match["type"], "action": action, "mitre_hint": hint,
              "process": clean(pairs.get("exe")) or clean(pairs.get("comm"))}
    auid = pairs.get("AUID") or pairs.get("auid")
    if auid and auid not in UNSET_AUID:
        fields["user"] = auid
    if match["type"] == "SOCKADDR":
        fields["dst_ip"], fields["dst_port"] = sockaddr(pairs.get("saddr", ""))
        fields["action"] = "socket_address"
    when = datetime.fromtimestamp(float(match["epoch"]), tz=timezone.utc)
    return make_event(source="auditd", host_id=short_host(host), timestamp=when, raw_log=line, **fields)
