"""Turn windows into the feature matrix (G-03, SRS M06-02) and keep labels out of it (DEP-02).

The feature functions never see a whole event. `feature_input` copies the few fields below, so labels, run_id,
attack_stage, raw_log and the source IP cannot reach a feature. Host, destination IP and user values are only
counted as "how many different ones", never used as numbers or categories. mitre_hint is set by the normalizer
from the raw event (e.g. RC4 on a 4769), never from run labels, so a feature may read it.
"""

import math
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from ml.labels import LabelledWindow

FEATURE_COLUMNS = (
    "auth_failure_count", "auth_success_count", "auth_failure_ratio", "auth_failure_max_10s", "auth_failed_users",
    "dns_query_count", "dns_entropy_mean", "dns_entropy_max", "dns_name_length_max", "dns_unique_subdomains",
    "logon_host_count", "dst_ip_count", "dst_port_count",
    "deny_count", "kerberos_ticket_count", "kerberos_rc4_ticket_count",
    "process_start_count", "sudo_count", "cron_change_count", "setuid_count",
)
AUTH_FAILURE = {"logon_failure", "kerberos_preauth_failure"}
KERBEROS_TICKET = {"kerberos_tgt_request", "kerberos_service_ticket"}
SUDO = {"sudo_command", "sudoers_change"}
BURST = timedelta(seconds=10)


class LeakError(ValueError):
    """The matrix does not have exactly the fixed columns: a label or an ID could reach the model."""


@dataclass(frozen=True)
class FeatureInput:
    """Everything a feature is allowed to read from one event."""
    time: datetime
    host: str
    action: str | None
    dst_ip: str | None
    dst_port: int | None
    user: str | None
    dns_name: str | None
    mitre_hint: str | None


@dataclass(frozen=True)
class RowInfo:
    """What is known about a matrix row but must never be a feature."""
    run_id: str
    scenario: str
    variant: bool
    entity: str
    window_start: datetime
    malicious: bool
    stage: str = ""
    technique: str = ""
    label_reason: str = ""


def feature_input(event: dict) -> FeatureInput:
    return FeatureInput(
        time=datetime.fromisoformat(event["timestamp_utc"].replace("Z", "+00:00")), host=event["host_id"],
        action=event.get("action"), dst_ip=event.get("dst_ip"), dst_port=event.get("dst_port"),
        user=event.get("user"), dns_name=event.get("dns_query"), mitre_hint=event.get("mitre_hint"),
    )


def entropy(text: str) -> float:
    """Shannon entropy of the characters, in bits. Encoded data scores higher than normal words."""
    return sum(-n / len(text) * math.log2(n / len(text)) for n in Counter(text).values()) if text else 0.0


def max_burst(times: list[datetime]) -> int:
    """The most events that fall within less than 10 s."""
    ordered, first, best = sorted(times), 0, 0
    for last, moment in enumerate(ordered):
        while moment - ordered[first] >= BURST:
            first += 1
        best = max(best, last - first + 1)
    return best


def window_features(events: Iterable[FeatureInput]) -> dict[str, float]:
    """One value for every name in FEATURE_COLUMNS. A window without events gives all zeros."""
    events = list(events)
    actions = Counter(e.action for e in events)
    failures = [e for e in events if e.action in AUTH_FAILURE]
    successes = actions["logon_success"]
    # Reverse lookups (.arpa) spell an IP address inside the name, so their text is not measured.
    names = [name for e in events if e.action == "dns_query" and e.dns_name
             and not (name := e.dns_name.lower().rstrip(".")).endswith(".arpa")]
    # Entropy of the longest label before the last two: tunnelled data sits in the subdomain, not in "example.com".
    entropies = [entropy(max(name.split(".")[:-2], key=len, default="")) for name in names]
    return {
        "auth_failure_count": len(failures),
        "auth_success_count": successes,
        "auth_failure_ratio": len(failures) / (len(failures) + successes) if failures else 0.0,
        "auth_failure_max_10s": max_burst([e.time for e in failures]),
        "auth_failed_users": len({e.user.lower() for e in failures if e.user}),
        "dns_query_count": actions["dns_query"],
        "dns_entropy_mean": sum(entropies) / len(entropies) if entropies else 0.0,
        "dns_entropy_max": max(entropies, default=0.0),
        "dns_name_length_max": max(map(len, names), default=0),
        "dns_unique_subdomains": len({name for name in names if name.count(".") >= 2}),
        "logon_host_count": len({e.host for e in events if e.action == "logon_success"}),
        "dst_ip_count": len({e.dst_ip for e in events if e.dst_ip}),
        "dst_port_count": len({e.dst_port for e in events if e.dst_port is not None}),
        "deny_count": actions["deny"],
        "kerberos_ticket_count": sum(actions[a] for a in KERBEROS_TICKET),
        "kerberos_rc4_ticket_count": sum(
            e.action == "kerberos_service_ticket" and e.mitre_hint == "T1558.003" for e in events),
        "process_start_count": actions["process_start"],
        "sudo_count": sum(actions[a] for a in SUDO),
        "cron_change_count": actions["cron_change"],
        "setuid_count": actions["setuid_call"],
    }


def check_matrix(columns: Sequence[str], rows: Sequence[Sequence[float]]) -> None:
    """DEP-02 guard. Call it on every matrix before a model sees it."""
    if tuple(columns) != FEATURE_COLUMNS:
        extra, missing = sorted(set(columns) - set(FEATURE_COLUMNS)), sorted(set(FEATURE_COLUMNS) - set(columns))
        raise LeakError(f"columns must equal FEATURE_COLUMNS (extra: {extra}, missing: {missing}, or wrong order)")
    if any(len(row) != len(FEATURE_COLUMNS) for row in rows):
        raise LeakError("a row does not have one value per column")


def build_tables(labelled: Iterable[LabelledWindow]) -> tuple[list[list[float]], list[RowInfo]]:
    """The feature matrix and, in the same order, a separate table with run_id, entity and label."""
    matrix: list[list[float]] = []
    info: list[RowInfo] = []
    for item in labelled:
        values = window_features(map(feature_input, item.window.events))
        check_matrix(tuple(values), [list(values.values())])
        matrix.append(list(values.values()))
        info.append(RowInfo(run_id=item.run_id, scenario=item.scenario, variant=item.variant,
                            entity=item.window.entity, window_start=item.window.start, malicious=item.malicious,
                            stage=item.stage.name if item.stage else "",
                            technique=item.stage.technique if item.stage else "",
                            label_reason=item.reason))
    return matrix, info
