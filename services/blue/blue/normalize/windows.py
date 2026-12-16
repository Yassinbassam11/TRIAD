"""Windows Security and Sysmon records -> normalized_event (H-06, SRS M05-02).

Input format: the JSON export of lab/windows/07_export_events.ps1 (tests/fixtures/windows):
    {"@timestamp", "channel", "event_id", "record_id", "computer", "data": {<EventData fields>}}
The Fluent Bit winevtlog format from the DC01 agent is added once a real record has been captured (H-05 in the lab);
until then a record in another shape returns None and stays only in blue.raw_events.

mitre_hint is a hint for the analyst and the rules (O-03), never a detection.
"""

from blue.normalize.event import clean, ip_or_none, json_line, make_event, parse_time, port_or_none

SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"

# event ID -> (action, mitre_hint, field holding the user)
SECURITY = {
    4624: ("logon_success", None, "TargetUserName"),
    4625: ("logon_failure", "T1110", "TargetUserName"),
    4672: ("special_privileges", None, "SubjectUserName"),
    4688: ("process_start", None, "SubjectUserName"),
    4720: ("user_created", "T1136.002", "SubjectUserName"),
    4722: ("user_enabled", None, "SubjectUserName"),
    4728: ("group_member_added", "T1098", "SubjectUserName"),
    4738: ("user_changed", None, "SubjectUserName"),
    4768: ("kerberos_tgt_request", None, "TargetUserName"),
    4769: ("kerberos_service_ticket", None, "TargetUserName"),
    4771: ("kerberos_preauth_failure", "T1110", "TargetUserName"),
    4776: ("ntlm_validation", None, "TargetUserName"),
}
SYSMON = {
    1: ("process_start", None),
    3: ("network_connect", None),
    11: ("file_create", None),
    12: ("registry_object", None),
    13: ("registry_value_set", None),
    14: ("registry_rename", None),
    19: ("wmi_filter", "T1546.003"),
    20: ("wmi_consumer", "T1546.003"),
    21: ("wmi_binding", "T1546.003"),
    22: ("dns_query", None),
}
RC4_HMAC = "0x17"   # weak ticket encryption asked for by Kerberoasting tools
RUN_KEY = "\\CurrentVersion\\Run"


def host_name(computer: str | None, fallback: str) -> str:
    """'DC01.horusmart.lab' -> 'DC01' (asset register uses the short host name)."""
    name = clean(computer) or fallback
    return name.split(".")[0].upper()


def user_name(value) -> str | None:
    """'Administrator@HORUSMART.LAB' -> 'Administrator'; 'HORUSMART\\helpdesk01' stays as it is."""
    text = clean(value)
    return text.split("@")[0] if text else None


def parse_windows(record: dict, host: str) -> dict | None:
    data = record.get("data")
    if not isinstance(data, dict) or "event_id" not in record:
        return None
    code = int(record["event_id"])
    host_id = host_name(record.get("computer"), host)
    common = {"host_id": host_id, "raw_log": json_line(record), "event_code": str(code)}

    if record.get("channel") == SYSMON_CHANNEL:
        action, hint = SYSMON.get(code, (None, None))
        target = data.get("TargetObject") or ""
        if code in (12, 13, 14) and RUN_KEY.lower() in target.lower():
            hint = "T1547.001"
        when = parse_time(data["UtcTime"]) if data.get("UtcTime") else parse_time(record["@timestamp"])
        extra = {}
        if code == 22 and (name := clean(data.get("QueryName"))):   # same form as the Unbound parser (network.py)
            extra["dns_query"] = name.rstrip(".")
        return make_event(
            source="sysmon", timestamp=when, action=action, mitre_hint=hint,
            user=user_name(data.get("User")),
            process=clean(data.get("CommandLine")) or clean(data.get("Image")),
            src_ip=ip_or_none(data.get("SourceIp")), dst_ip=ip_or_none(data.get("DestinationIp")),
            src_port=port_or_none(data.get("SourcePort")), dst_port=port_or_none(data.get("DestinationPort")),
            **extra, **common)

    action, hint, user_field = SECURITY.get(code, (None, None, "SubjectUserName"))
    if code == 4769 and clean(data.get("TicketEncryptionType")) == RC4_HMAC:
        hint = "T1558.003"
    return make_event(
        source="windows_security", timestamp=parse_time(record["@timestamp"]), action=action, mitre_hint=hint,
        user=user_name(data.get(user_field)),
        process=clean(data.get("CommandLine")) or clean(data.get("NewProcessName")) or clean(data.get("ProcessName")),
        src_ip=ip_or_none(data.get("IpAddress")), src_port=port_or_none(data.get("IpPort")),
        **common)
