"""Windows Security and Sysmon records -> normalized_event (H-06, SRS M05-02).

Two input formats:
- the JSON export of lab/windows/07_export_events.ps1 (tests/fixtures/windows):
    {"@timestamp", "channel", "event_id", "record_id", "computer", "data": {<EventData fields>}}
- the live Fluent Bit agent on DC01 (winevtlog input, captured in the lab on 24 Dec 2026). It sends the same values
  without their names, in StringInserts: `from_agent` puts the names back. Its time has whole seconds only.
A record in another shape returns None: the worker stores it in blue.dead_letter.

mitre_hint is a hint for the analyst and the rules (O-03), never a detection.
"""

import re
from datetime import datetime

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
# Names of the StringInserts values, in the order of the event's own template. Taken from the DC01 export in
# tests/fixtures/windows; 4634 and 4776 from the live records; 4625 from Microsoft's description of the event.
_SUBJECT = ("SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId")
_TARGET = ("TargetUserName", "TargetDomainName", "TargetSid")
INSERTS = {
    4624: (*_SUBJECT, "TargetUserSid", "TargetUserName", "TargetDomainName", "TargetLogonId", "LogonType",
           "LogonProcessName", "AuthenticationPackageName", "WorkstationName", "LogonGuid", "TransmittedServices",
           "LmPackageName", "KeyLength", "ProcessId", "ProcessName", "IpAddress", "IpPort"),
    4625: (*_SUBJECT, "TargetUserSid", "TargetUserName", "TargetDomainName", "Status", "FailureReason", "SubStatus",
           "LogonType", "LogonProcessName", "AuthenticationPackageName", "WorkstationName", "TransmittedServices",
           "LmPackageName", "KeyLength", "ProcessId", "ProcessName", "IpAddress", "IpPort"),
    4634: ("TargetUserSid", "TargetUserName", "TargetDomainName", "TargetLogonId", "LogonType"),
    4672: (*_SUBJECT, "PrivilegeList"),
    4688: (*_SUBJECT, "NewProcessId", "NewProcessName", "TokenElevationType", "ProcessId", "CommandLine"),
    4720: (*_TARGET, *_SUBJECT),
    4722: (*_TARGET, *_SUBJECT),
    4728: ("MemberName", "MemberSid", *_TARGET, *_SUBJECT),
    4738: ("Dummy", *_TARGET, *_SUBJECT),
    4768: (*_TARGET, "ServiceName", "ServiceSid", "TicketOptions", "Status", "TicketEncryptionType", "PreAuthType",
           "IpAddress", "IpPort"),
    4769: ("TargetUserName", "TargetDomainName", "ServiceName", "ServiceSid", "TicketOptions", "TicketEncryptionType",
           "IpAddress", "IpPort", "Status"),
    4771: ("TargetUserName", "TargetSid", "ServiceName", "TicketOptions", "Status", "PreAuthType", "IpAddress",
           "IpPort"),
    4776: ("PackageName", "TargetUserName", "Workstation", "Status"),
}
# The same for Sysmon. 1, 11, 12, 13 and 22: compared with the names in the message of all 206 live records of 24 Dec
# (same order). 3, 14, 19, 20 and 21 did not occur there: from Sysmon's own event templates.
# The message text is never read: a line break inside a command could forge another field (review of PR #211).
_PROCESS = ("UtcTime", "ProcessGuid", "ProcessId", "Image")
SYSMON_INSERTS = {
    1: ("RuleName", *_PROCESS, "FileVersion", "Description", "Product", "Company", "OriginalFileName", "CommandLine",
        "CurrentDirectory", "User", "LogonGuid", "LogonId", "TerminalSessionId", "IntegrityLevel", "Hashes",
        "ParentProcessGuid", "ParentProcessId", "ParentImage", "ParentCommandLine", "ParentUser"),
    3: ("RuleName", *_PROCESS, "User", "Protocol", "Initiated", "SourceIsIpv6", "SourceIp", "SourceHostname",
        "SourcePort", "SourcePortName", "DestinationIsIpv6", "DestinationIp", "DestinationHostname",
        "DestinationPort", "DestinationPortName"),
    11: ("RuleName", *_PROCESS, "TargetFilename", "CreationUtcTime", "User"),
    12: ("RuleName", "EventType", *_PROCESS, "TargetObject", "User"),
    13: ("RuleName", "EventType", *_PROCESS, "TargetObject", "Details", "User"),
    14: ("RuleName", "EventType", *_PROCESS, "TargetObject", "NewName", "User"),
    19: ("RuleName", "EventType", "UtcTime", "Operation", "User", "EventNamespace", "Name", "Query"),
    20: ("RuleName", "EventType", "UtcTime", "Operation", "User", "Name", "Type", "Destination"),
    21: ("RuleName", "EventType", "UtcTime", "Operation", "User", "Consumer", "Filter"),
    22: ("RuleName", "UtcTime", "ProcessGuid", "ProcessId", "QueryName", "QueryStatus", "QueryResults", "Image",
         "User"),
}
SYSMON_TIME = re.compile(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+")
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


def from_agent(record: dict) -> dict | None:
    """A Fluent Bit winevtlog record in the shape of the export; None if it does not have the expected fields."""
    code, channel, values = record["EventID"], record.get("Channel"), record.get("StringInserts")
    if not isinstance(code, int) or not isinstance(values, list) or not isinstance(record.get("TimeCreated"), str):
        return None
    if channel == SYSMON_CHANNEL:
        names = SYSMON_INSERTS.get(code, ())          # another event ID: kept as an event, without its fields
        data = dict(zip(names, values, strict=False))
        # Another Sysmon version may put a field in the middle. Then nothing is guessed.
        if names and (len(values) != len(names) or not SYSMON_TIME.fullmatch(str(data["UtcTime"]))):
            return None
    else:
        names = INSERTS.get(code, ())                 # another event ID: kept as an event, without its fields
        if len(values) < len(names):
            return None
        data = dict(zip(names, values, strict=False))   # newer versions only add values at the end
    when = datetime.strptime(record["TimeCreated"], "%Y-%m-%d %H:%M:%S %z")
    return {"@timestamp": when.isoformat(), "channel": channel, "event_id": code, "computer": record.get("Computer"),
            "data": data}


def parse_windows(record: dict, host: str) -> dict | None:
    original = record
    if "EventID" in record and (record := from_agent(record)) is None:
        return None
    data = record.get("data")
    if not isinstance(data, dict) or "event_id" not in record:
        return None
    code = int(record["event_id"])
    host_id = host_name(record.get("computer"), host)
    common = {"host_id": host_id, "raw_log": json_line(original), "event_code": str(code)}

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
