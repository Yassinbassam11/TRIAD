"""Features and the DEP-02 guard (G-03). Synthetic rows only."""

from pathlib import Path

import ml
import pytest
from ml.features import FEATURE_COLUMNS, LeakError, build_tables, check_matrix, feature_input, window_features
from ml.labels import label_windows
from ml.windows import make_windows
from synthetic import attack_run, event, mixed_events

pytestmark = pytest.mark.unit


def features(*events) -> dict:
    return window_features(map(feature_input, events))


def only(values: dict) -> dict:
    """The features that are not zero."""
    return {name: value for name, value in values.items() if value}


def matrix_of(events):
    labelled, _ = label_windows(make_windows(events), [attack_run()])
    return build_tables(labelled)


def test_an_empty_window_gives_every_column_as_zero():
    values = features()
    assert tuple(values) == FEATURE_COLUMNS and not only(values)


def test_authentication_features():
    values = features(
        event(0, "logon_failure", user="Alice"), event(1, "logon_failure", user="alice"),
        event(9.999, "kerberos_preauth_failure", user="bob"), event(10, "logon_failure"),
        event(40, "logon_success"),
    )
    assert only(values) == {"auth_failure_count": 4, "auth_success_count": 1, "auth_failure_ratio": 0.8,
                            "auth_failure_max_10s": 3, "auth_failed_users": 2, "logon_host_count": 1}


def test_dns_features():
    values = features(
        event(0, "dns_query", dns_query="abcd.tunnel.example"), event(1, "dns_query", dns_query="ABCD.tunnel.example."),
        event(2, "dns_query", dns_query="aaaaaaaaaa.example"),
        event(3, "dns_query", dns_query="50.30.10.10.in-addr.arpa"), event(4, "dns_query"),
    )
    assert only(values) == {"dns_query_count": 5, "dns_entropy_mean": pytest.approx(4 / 3),
                            "dns_entropy_max": 2.0, "dns_name_length_max": 19,
                            "dns_unique_subdomains": 1}


def test_lateral_movement_features():
    values = features(
        event(0, "logon_success", host="DC01"), event(1, "logon_success", host="CL01"),
        event(2, "logon_success", host="CL01"), event(3, "logon_failure", host="LNX-APP01"),
        event(4, "allow", dst_ip="10.10.20.10", dst_port=445), event(5, "allow", dst_ip="10.10.20.10", dst_port=88),
    )
    assert (values["logon_host_count"], values["dst_ip_count"], values["dst_port_count"]) == (2, 1, 2)


@pytest.mark.parametrize(("action", "column"), [
    ("deny", "deny_count"), ("kerberos_tgt_request", "kerberos_ticket_count"),
    ("kerberos_service_ticket", "kerberos_ticket_count"), ("process_start", "process_start_count"),
    ("sudo_command", "sudo_count"), ("sudoers_change", "sudo_count"), ("cron_change", "cron_change_count"),
    ("setuid_call", "setuid_count"),
])
def test_each_counted_action(action, column):
    assert only(features(event(0, action))) == {column: 1}


@pytest.mark.parametrize(("action", "hint", "expected"), [
    ("kerberos_service_ticket", "T1558.003", 1), ("kerberos_service_ticket", None, 0),
    ("kerberos_service_ticket", "T1558.004", 0), ("kerberos_tgt_request", "T1558.003", 0),
])
def test_rc4_service_tickets_are_counted(action, hint, expected):
    assert features(event(0, action, mitre_hint=hint))["kerberos_rc4_ticket_count"] == expected


def test_kerberoasting_pattern_reaches_the_matrix():
    matrix, info = matrix_of(mixed_events())
    column = FEATURE_COLUMNS.index("kerberos_rc4_ticket_count")
    assert {row.entity: values[column] for row, values in zip(info, matrix, strict=True)} == {
        "10.10.30.50": 3, "10.10.20.20": 0, "LNX-APP01": 0}


def test_run_id_entity_and_label_are_in_a_separate_table():
    matrix, info = matrix_of(mixed_events())
    check_matrix(FEATURE_COLUMNS, matrix)
    assert len(matrix) == len(info) == 3
    assert {(row.run_id, row.entity, row.malicious) for row in info} == {
        ("EXR-20260101-SYN1", "10.10.30.50", True), ("EXR-20260101-SYN1", "10.10.20.20", False),
        ("EXR-20260101-SYN1", "LNX-APP01", False)}


@pytest.mark.parametrize("column", ["labels", "run_id", "exercise_run_id", "attack_stage", "entity",
                                    "malicious", "mitre_hint"])
def test_dep02_an_added_column_fails(column):
    with pytest.raises(LeakError, match=column):
        check_matrix((*FEATURE_COLUMNS, column), [])


def test_dep02_the_fixed_columns_are_twenty():
    assert len(set(FEATURE_COLUMNS)) == len(FEATURE_COLUMNS) == 20


def test_dep02_wrong_order_or_row_width_fails():
    with pytest.raises(LeakError):
        check_matrix(FEATURE_COLUMNS[::-1], [])
    with pytest.raises(LeakError):
        check_matrix(FEATURE_COLUMNS, [[0.0] * (len(FEATURE_COLUMNS) + 1)])


def test_dep02_labels_ips_and_user_names_do_not_change_the_matrix():
    # The new addresses keep the old sort order, so the rows stay in the same order.
    new_ip = {"10.10.20.10": "192.168.1.10", "10.10.20.20": "192.168.1.20", "10.10.30.50": "192.168.3.50"}
    changed = []
    for original in mixed_events():
        copy = dict(original, raw_log="EXR-20260101-ZZZ9", run_id="EXR-20260101-ZZZ9", attack_stage="exploit",
                    labels={"exercise_run_id": "EXR-20260101-ZZZ9", "attack_stage": "exploit"})
        for name in ("src_ip", "dst_ip"):
            if copy.get(name):
                copy[name] = new_ip[copy[name]]
        if copy.get("user"):
            copy["user"] = "renamed-" + copy["user"]
        changed.append(copy)
    assert len(matrix_of(mixed_events())[0]) == 3   # not two empty matrices
    assert matrix_of(changed)[0] == matrix_of(mixed_events())[0]
    assert feature_input(changed[0]) == feature_input(dict(mixed_events()[0], user="renamed-user0"))


def test_production_code_does_not_import_the_synthetic_data():
    for path in Path(ml.__file__).parent.glob("*.py"):
        assert "synthetic import" not in path.read_text(encoding="utf-8"), path.name
        assert "import synthetic" not in path.read_text(encoding="utf-8"), path.name
