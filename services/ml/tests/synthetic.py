"""Fake events and runs for tests only. Nothing here comes from the lab (D-005). ml/ must never import this."""

from ml.runs import Run, parse_run


def event(second: float, action: str | None = None, src_ip: str | None = "10.10.30.50", host: str = "DC01",
          **fields) -> dict:
    """One normalized event `second` seconds after 10:00:00 on 2026-01-01."""
    minute, rest = divmod(second, 60)
    time = f"2026-01-01T10:{int(minute):02d}:{rest:06.3f}Z"
    return {"event_id": f"EVT-{time}-{action}-{src_ip}-{host}-{sorted(fields.items())}", "timestamp_utc": time,
            "source": "windows_security", "host_id": host, "raw_log": "synthetic",
            "src_ip": src_ip, "action": action, **fields}


def benign_run() -> Run:
    """Every window of it is labelled, whatever its IPs: for tests about features, not labels."""
    return parse_run({
        "run_id": "EXR-20260101-SYN1", "kind": "benign", "scenario": "ad", "variant": False,
        "start_utc": "2026-01-01T10:00:00Z", "end_utc": "2026-01-01T10:05:00Z",
        "attacker_ips": [], "target_hosts": [], "status": "completed",
    })


def mixed_events() -> list[dict]:
    """A spray, Kerberoasting, DNS queries and Linux activity: at least one event for most features."""
    return [
        *(event(i, "logon_failure", user=f"user{i}") for i in range(5)),
        event(20, "logon_success", user="user1", dst_ip="10.10.20.10", dst_port=445),
        event(30, "dns_query", src_ip="10.10.20.20", dns_query="a1b2c3d4.tunnel.example"),
        *kerberoast(40),
        event(70, "sudo_command", src_ip=None, host="LNX-APP01", user="user2"),
        event(71, "process_start", src_ip=None, host="LNX-APP01"),
    ]


def kerberoast(second: float) -> list[dict]:
    """Kerberoasting-like: one account asks for RC4 service tickets for three services in three seconds."""
    return [event(second + i, "kerberos_service_ticket", user="user1", mitre_hint="T1558.003") for i in range(3)]


def run_row(number: int, kind: str = "attack", **changes) -> dict:
    """One line of runs.jsonl: a 5-minute run that starts 10 * number minutes after 10:00:00."""
    attack = kind == "attack"
    minute = 10 * number
    start = f"2026-01-01T{10 + minute // 60}:{minute % 60:02d}:00Z"
    end = f"2026-01-01T{10 + minute // 60}:{minute % 60 + 5:02d}:00Z"
    stages = [{"name": "attack", "technique": "T1110.003", "start_utc": start, "end_utc": end}] if attack else []
    return {"run_id": f"EXR-20260101-R{number:03d}", "kind": kind, "scenario": "ad", "variant": False,
            "start_utc": start, "end_utc": end, "stages": stages,
            "attacker_ips": ["10.10.30.50"] if attack else [], "target_hosts": ["DC01"] if attack else [],
            "status": "completed", **changes}
