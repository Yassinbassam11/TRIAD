"""Unit tests for scripts/lab/acceptance.py (H-07 lab acceptance run). No Docker, no lab."""

import importlib.util
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "lab" / "acceptance.py"
spec = importlib.util.spec_from_file_location("acceptance", SCRIPT)
acceptance = importlib.util.module_from_spec(spec)
sys.modules["acceptance"] = acceptance   # dataclasses look the module up by name
spec.loader.exec_module(acceptance)

pytestmark = pytest.mark.unit


def make_run(rehearse=False, answers=()):
    queue = list(answers)
    return acceptance.Run(rehearse=rehearse, env={}, ask=lambda _q: queue.pop(0) if queue else None)


def blank(step_id="S1"):
    return acceptance.Result(step_id, "title", "expected")


def test_parse_soar_takes_the_last_result_line():
    out = "2026-12-15 INFO ACT-1 execute running ...\nACT-20261215-abc contained: effect confirmed on the device\n"
    assert acceptance.parse_soar(out) == ("ACT-20261215-abc", "contained", "effect confirmed on the device")


def test_parse_soar_without_result_line():
    assert acceptance.parse_soar("adapter 'ad' is not configured in .env (configured: none)") is None


def test_parse_rows():
    assert acceptance.parse_rows("opnsense\t3\t3\t0\nlinux_syslog\t1\t1\t0\n\n") == [
        ["opnsense", "3", "3", "0"], ["linux_syslog", "1", "1", "0"]]


@pytest.mark.parametrize("answer, status", [(True, "PASS"), (False, "FAIL"), (None, "SKIP")])
def test_a_person_answer_is_labelled_as_seen_not_measured(answer, status):
    result = acceptance.answer_result(blank(), answer, "Omar")
    assert result.status == status
    if answer is not None:
        assert "not measured" in result.detail


def test_select_steps_and_reject_unknown():
    steps = acceptance.STEPS
    assert [s[0] for s in acceptance.select(steps, "s5, l1")] == ["L1", "S5"]
    assert acceptance.select(steps, None) == steps
    with pytest.raises(SystemExit):
        acceptance.select(steps, "L99")


def test_rehearsal_never_passes_execute(monkeypatch):
    commands = []
    monkeypatch.setattr(acceptance, "sh", lambda command, timeout=120: (commands.append(command) or (0, "")))
    acceptance.soar(make_run(rehearse=True), "block_ip", "10.10.30.50", "--adapter", "opnsense", execute=True)
    acceptance.soar(make_run(rehearse=False), "block_ip", "10.10.30.50", "--adapter", "opnsense", execute=True)
    assert "--execute" not in commands[0]
    assert commands[0][:4] == ["docker", "compose", "exec", "-e"]          # placeholders go to exec, not the CLI
    assert "--execute" in commands[1]
    assert not any("placeholder" in part for part in commands[1])        # the real run uses .env only


def fake_soar(outputs):
    queue = list(outputs)

    def soar(run, *args, execute=False):
        code, out = queue.pop(0)
        return code, out, acceptance.parse_soar(out), 1.5
    return soar


def test_contain_passes_only_with_effect_rollback_and_restore(monkeypatch):
    monkeypatch.setattr(acceptance, "soar", fake_soar([
        (0, "ACT-1 contained: effect confirmed on the device"), (0, "ACT-1 rolled_back: removed")]))
    run = make_run(answers=[True, True])
    result = acceptance.s1(run, blank())
    assert result.status == "PASS"
    assert "opnsense block_ip: command to verified on the device" in run.numbers


def test_contain_fails_when_the_person_saw_no_effect(monkeypatch):
    monkeypatch.setattr(acceptance, "soar", fake_soar([
        (0, "ACT-1 contained: effect confirmed on the device"), (0, "ACT-1 rolled_back: removed")]))
    assert acceptance.s1(make_run(answers=[False, True]), blank()).status == "FAIL"


def test_contain_fails_when_not_verified_and_asks_nothing(monkeypatch):
    monkeypatch.setattr(acceptance, "soar", fake_soar([(1, "ACT-1 failed_containment: device does not show it")]))
    run = make_run(answers=[True, True])
    assert acceptance.s1(run, blank()).status == "FAIL"
    assert run.numbers == {}


def test_contain_skips_an_adapter_missing_from_env(monkeypatch):
    monkeypatch.setattr(acceptance, "soar", fake_soar([(2, "adapter 'ad' is not configured in .env")]))
    assert acceptance.s3(make_run(), blank("S3")).status == "SKIP"


def test_rehearsal_contain_is_a_dry_run_plan(monkeypatch):
    monkeypatch.setattr(acceptance, "soar", fake_soar([(0, "ACT-1 dry_run: would block_ip 10.10.30.50; nothing sent")]))
    result = acceptance.s1(make_run(rehearse=True), blank())
    assert result.status == "DRY" and "dry-run only" in result.detail       # a plan is not a PASS


@pytest.mark.parametrize("code, out, status", [
    (1, "ACT-1 denied: 10.10.20.10 is on the never-block list", "PASS"),
    (0, "ACT-1 contained: effect confirmed on the device", "FAIL"),   # the guard let DC01 through
])
def test_dc01_block_must_be_denied(monkeypatch, code, out, status):
    monkeypatch.setattr(acceptance, "soar", fake_soar([(code, out)]))
    assert acceptance.s5(make_run(), blank("S5")).status == status


def test_render_counts_and_marks_a_rehearsal():
    run = make_run(rehearse=True)
    run.numbers["x"] = "1 s"
    results = [acceptance.Result("L1", "t", "e", "PASS", "a|b"), acceptance.Result("L2", "t", "e", "SKIP"),
               acceptance.Result("S1", "t", "e", "DRY")]
    text = acceptance.render(run, results, "abc123")
    assert "REHEARSAL" in text and "1 PASS, 0 FAIL, 1 DRY, 1 SKIP" in text
    assert "a/b" in text and "- x: 1 s" in text


PIPE_OUT = [["pipeline_silent", "PIPELINE", ""], ["pipeline_resumed", "PIPELINE", ""]]


@pytest.mark.parametrize("events, ok", [
    (PIPE_OUT, True),
    ([["source_silent", "DC01", "T1562.006"], *PIPE_OUT], False),      # per-host event during a cable outage
    ([["pipeline_silent", "PIPELINE", ""]], False),                     # never came back
    ([PIPE_OUT[0], PIPE_OUT[0], PIPE_OUT[1]], False),                   # two pipeline events for one outage
    ([["source_silent", "FGT-LAB", "T1562.006"], *PIPE_OUT], True),    # a quiet firewall is not a heartbeat host
    ([], False),
])
def test_cable_outage_judgement(events, ok):
    assert acceptance.judge_outage(events)[0] is ok


@pytest.mark.parametrize("events, ok", [
    ([["source_silent", "DC01", "T1562.006"], ["source_resumed", "DC01", ""]], True),
    ([["source_silent", "DC01", ""], ["source_resumed", "DC01", ""]], False),          # hint missing
    ([["source_silent", "DC01", "T1562.006"]], False),                                 # never resumed
    ([["source_silent", "DC01", "T1562.006"], ["source_resumed", "DC01", ""], ["pipeline_silent", "PIPELINE", ""]],
     False),
    ([["source_silent", "LNX-APP01", "T1562.006"], ["source_resumed", "LNX-APP01", ""]], False),  # wrong host
])
def test_agent_stop_judgement(events, ok):
    assert acceptance.judge_agent_stop(events, "DC01")[0] is ok


def test_an_empty_last_column_from_psql_is_kept(monkeypatch):
    """Found on the real monitor: pipeline events have no mitre_hint, and losing that column crashed L7 and L9."""
    printed = "pipeline_silent\tPIPELINE\t\npipeline_resumed\tPIPELINE\t\n"
    monkeypatch.setattr(acceptance.subprocess, "run",
                        lambda *a, **k: acceptance.subprocess.CompletedProcess(a, 0, printed, ""))
    events = acceptance.silence_events(make_run(), acceptance.datetime.now(acceptance.timezone.utc))
    assert events == [["pipeline_silent", "PIPELINE", ""], ["pipeline_resumed", "PIPELINE", ""]]
    assert acceptance.judge_outage(events)[0]


@pytest.mark.parametrize("bind, address", [("10.10.99.10", "10.10.99.10"), ("", "127.0.0.1")])
def test_a_rehearsal_sends_to_the_address_the_stack_listens_on(monkeypatch, bind, address):
    monkeypatch.delenv("PLATFORM_BIND_IP", raising=False)
    run = make_run(rehearse=True)
    run.env = {"PLATFORM_BIND_IP": bind}
    assert acceptance.stack_address(run) == address


def test_rollback_runs_even_when_the_run_is_stopped_after_the_block(monkeypatch):
    calls = []

    def soar(run, *args, execute=False):
        calls.append(args)
        out = "ACT-1 contained: effect confirmed" if len(calls) == 1 else "ACT-1 rolled_back: removed"
        return 0, out, acceptance.parse_soar(out), 1.0

    def stop(_question):
        raise KeyboardInterrupt   # Ctrl+C while Omar looks at the attack-runner
    monkeypatch.setattr(acceptance, "soar", soar)
    run = acceptance.Run(rehearse=False, env={}, ask=stop)
    with pytest.raises(KeyboardInterrupt):
        acceptance.s4(run, blank("S4"))
    assert "--rollback" in calls[-1] and "ACT-1" in calls[-1]


def test_s3_uses_a_network_logon_on_dc01_not_a_workstation(monkeypatch):
    questions = []
    monkeypatch.setattr(acceptance, "soar", fake_soar([(0, "ACT-1 contained: ok"), (0, "ACT-1 rolled_back: ok")]))
    run = acceptance.Run(rehearse=False, env={}, ask=lambda q: questions.append(q) or True)
    assert acceptance.s3(run, blank("S3")).status == "PASS"
    assert r"net use \\DC01\IPC$ /user:HORUSMART\helpdesk01 *" in questions[0]
    assert "WS01" not in " ".join(questions)


@pytest.mark.parametrize("reachable, status", [(True, "PASS"), (False, "FAIL")])
def test_s4_checks_lab_mgmt_while_the_host_is_still_isolated(monkeypatch, reachable, status):
    order = []

    def soar(run, *args, execute=False):
        order.append("rollback" if "--rollback" in args else "isolate")
        out = "ACT-1 rolled_back: removed" if "--rollback" in args else "ACT-1 contained: effect confirmed"
        return 0, out, acceptance.parse_soar(out), 1.0

    def tcp(address, port):
        order.append("check")
        return reachable
    monkeypatch.setattr(acceptance, "soar", soar)
    monkeypatch.setattr(acceptance, "tcp", tcp)
    result = acceptance.s4(make_run(answers=[True, True]), blank("S4"))
    assert order == ["isolate", "check", "rollback"]
    assert result.status == status
    assert f"while isolated, lab-mgmt reaches 10.10.20.30:22: {reachable}" in result.detail
