"""O-02 / D-034: the attack-runner's source and target checks and its run log (no attack code involved)."""

import json

import pytest
from blue.attack.guard import Refused, RunLog, check_source, check_target, run_stage

pytestmark = pytest.mark.unit


def _log():
    lines: list[str] = []
    return RunLog(lines.append, run_id="r1"), lines


def test_targets_only_in_victim_segment():
    check_target("10.10.20.10")
    for bad in ("10.10.99.10", "8.8.8.8", "10.10.30.1", "not-an-ip"):
        with pytest.raises(Refused):
            check_target(bad)


def test_acceptance_needs_lab_attack_source():
    check_source("10.10.30.50", "dns_tunnel", "acceptance")
    with pytest.raises(Refused, match="acceptance runs need"):
        check_source("192.168.1.5", "dns_tunnel", "acceptance")


def test_services_host_is_never_a_source():
    for mode in ("acceptance", "convenience"):
        with pytest.raises(Refused, match="never-block"):
            check_source("10.10.99.10", "dns_tunnel", mode)


def test_second_leg_only_for_arp():
    check_source("10.10.20.50", "arp_spoof", "acceptance", arp_leg_enabled=True)
    with pytest.raises(Refused, match="ARP leg is up"):
        check_source("10.10.20.50", "dns_tunnel", "acceptance", arp_leg_enabled=True)
    with pytest.raises(Refused, match="second leg"):
        check_source("10.10.30.50", "arp_spoof", "acceptance")


def test_arp_leg_is_off_by_default():
    with pytest.raises(Refused, match="off by default"):
        check_source("10.10.20.50", "arp_spoof", "acceptance")


def test_while_the_arp_leg_is_up_only_the_arp_stage_runs():
    with pytest.raises(Refused, match="ARP leg is up"):
        check_source("10.10.30.50", "dns_tunnel", "acceptance", arp_leg_enabled=True)


def test_convenience_mode_allows_other_sources_but_unknown_mode_fails():
    check_source("172.18.0.5", "dns_tunnel", "convenience")
    with pytest.raises(Refused, match="unknown mode"):
        check_source("10.10.30.50", "dns_tunnel", "other")


def test_run_stage_logs_start_and_end():
    log, lines = _log()
    calls = []
    assert run_stage("dns_tunnel", "10.10.20.10", "10.10.30.50", "acceptance", lambda s, t: calls.append((s, t)), log)
    assert calls == [("10.10.30.50", "10.10.20.10")]
    assert [json.loads(x)["event"] for x in lines] == ["stage_start", "stage_end"]


def test_run_stage_refusal_does_not_run_the_stage():
    log, lines = _log()
    assert not run_stage("dns_tunnel", "10.10.20.10", "10.10.99.10", "acceptance", lambda s, t: 1 / 0, log)
    ev = json.loads(lines[0])
    assert ev["event"] == "refused" and "never-block" in ev["reason"]


def test_run_stage_logs_error_and_reraises():
    log, lines = _log()

    def boom(source, target):
        raise ValueError("x")

    with pytest.raises(ValueError):
        run_stage("dns_tunnel", "10.10.20.10", "10.10.30.50", "acceptance", boom, log)
    assert [json.loads(x)["event"] for x in lines] == ["stage_start", "stage_error"]
