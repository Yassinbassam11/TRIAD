"""Pick the parser for a raw record (H-06).

`source` and `host` come from the Fluent Bit tag stored with the record (`<source>.<host>`, see
lab/collectors/README.md). A parser returns None when the record is not in a format it knows; the record then stays
only in blue.raw_events and is counted as unparsed, never guessed. IGNORED means "recognised, not an event".
"""

from collections.abc import Callable

from blue.normalize.cisco import parse_cisco_asa
from blue.normalize.event import Ignored
from blue.normalize.linux import parse_auditd, parse_auth, parse_syslog
from blue.normalize.network import parse_fortigate, parse_opnsense
from blue.normalize.silence import parse_monitor
from blue.normalize.web import parse_web_proxy
from blue.normalize.windows import parse_windows

Parser = Callable[[dict, str], dict | Ignored | None]

PARSERS: dict[str, Parser] = {
    "windows_security": parse_windows,
    "sysmon": parse_windows,
    "opnsense": parse_opnsense,     # filterlog, suricata and unbound share the OPNsense syslog stream
    "suricata": parse_opnsense,
    "fortigate": parse_fortigate,
    "cisco_asa": parse_cisco_asa,   # simulated until a real ASA sends (H-04, D-008)
    "linux_auth": parse_auth,
    "linux_syslog": parse_syslog,
    "auditd": parse_auditd,
    "web_proxy": parse_web_proxy,   # access.json and modsec.json of the Red targets proxy (Y-04)
    "other": parse_monitor,          # only the silence monitor's own rows; anything else stays unrecognised
}


def normalize(source: str, host: str, record: dict) -> dict | Ignored | None:
    parser = PARSERS.get(source)
    return parser(record, host) if parser else None
