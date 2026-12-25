"""H-07 part 2: AD disable over WinRM, Linux isolation over SSH, and the expiry job, with fake hosts."""

import re

import pytest
from blue.soar.base import Action, AdapterError, Denied, check
from blue.soar.expire import expire
from blue.soar.hosts import MGMT, AdAccountAdapter, LinuxIsolateAdapter, SshRunner, WinrmRunner
from blue.soar.runner import run, undo

pytestmark = pytest.mark.unit
LNX = "10.10.20.30"


class FakeDc01:
    """Answers the three PowerShell templates like DC01 would."""

    host = "10.10.20.10"

    def __init__(self):
        self.enabled = {"helpdesk01": True, "svc_sql": True}
        self.commands: list[str] = []

    def run(self, command):
        self.commands.append(command)
        verb, name = re.match(r"^\(?(\S+) -Identity '([^']+)'", command).groups()
        if name not in self.enabled:
            return 1, f"Cannot find an object with identity: '{name}'"
        if verb == "Get-ADUser":
            return 0, str(self.enabled[name])
        self.enabled[name] = verb == "Enable-ADAccount"
        return 0, ""


class FakeLnx:
    """Tracks whether the TRIAD_ISOLATE jumps are in INPUT and OUTPUT."""

    host = LNX

    def __init__(self, sudo_ok=True, not_isolated=2):       # 2 = what LNX-APP01 answers once the chain is deleted
        self.isolated, self.sudo_ok, self.commands = False, sudo_ok, []
        self.not_isolated = not_isolated

    def run(self, command):
        self.commands.append(command)
        if not self.sudo_ok:
            return 1, "sudo: a password is required"
        if "-I INPUT 1 -j TRIAD_ISOLATE" in command:
            self.isolated = True
        elif "-D INPUT -j TRIAD_ISOLATE" in command:
            self.isolated = False
        elif command.startswith("sudo -n /usr/sbin/iptables -C INPUT"):
            return (0 if self.isolated else self.not_isolated), ""
        return 0, ""


class MemoryLog:
    def __init__(self):
        self.rows = []

    def write(self, action, adapter, step, status, detail):
        self.rows.append((action.action_id, step, status, action.requested_by))


def disable(name):
    return Action("disable_account", name, reason="password spray from 10.10.30.50", requested_by="analyst-omar")


def isolate(ip=LNX):
    return Action("isolate_host", ip, reason="reverse shell on LNX-APP01", requested_by="analyst-omar")


# ---- AD
def test_disable_account_then_enable_again():
    dc = FakeDc01()
    adapter, action = AdAccountAdapter(dc), disable("HORUSMART\\helpdesk01")
    assert run(action, adapter, MemoryLog(), dry_run=False).status == "contained"
    assert dc.enabled["helpdesk01"] is False
    assert dc.commands[0] == "Disable-ADAccount -Identity 'helpdesk01'"
    assert undo(action, adapter, MemoryLog()).status == "rolled_back" and dc.enabled["helpdesk01"] is True


def test_unknown_account_ends_as_failed_containment():
    assert run(disable("nobody"), AdAccountAdapter(FakeDc01()), MemoryLog(), dry_run=False).status == \
        "failed_containment"


def test_protected_account_never_reaches_dc01():
    dc = FakeDc01()
    assert run(disable("da_admin"), AdAccountAdapter(dc), MemoryLog(), dry_run=False).status == "denied"
    assert dc.commands == []


def test_adapter_refuses_odd_names_even_without_the_guard():
    with pytest.raises(AdapterError):
        AdAccountAdapter(FakeDc01()).execute(disable("x'; Remove-ADUser y; '"))


# ---- Linux
def test_isolate_host_then_release():
    lnx = FakeLnx()
    adapter, action = LinuxIsolateAdapter(lnx), isolate()
    assert run(action, adapter, MemoryLog(), dry_run=False).status == "contained" and lnx.isolated
    script = lnx.commands[0]
    assert f"-s {MGMT} -j RETURN" in script and f"-d {MGMT} -j RETURN" in script       # we keep SSH and logs
    assert script.index(f"-s {MGMT}") < script.index("-j DROP")
    assert undo(action, adapter, MemoryLog()).status == "rolled_back" and not lnx.isolated


@pytest.mark.parametrize("status", [1, 2])
def test_missing_rule_or_deleted_chain_means_not_isolated(status):
    """S4, 24 Dec: rollback deleted the chain, `iptables -C` answered 2, and SOAR logged rollback_failed."""
    adapter, action, log = LinuxIsolateAdapter(FakeLnx(not_isolated=status)), isolate(), MemoryLog()
    assert adapter.verify(action) is False
    adapter.execute(action)
    assert adapter.verify(action) is True
    assert undo(action, adapter, log).status == "rolled_back"
    assert log.rows[-1][1:3] == ("rollback", "rolled_back")


@pytest.mark.parametrize("status", [3, 4, 127, 255])
def test_other_iptables_errors_are_still_errors(status):
    adapter, log = LinuxIsolateAdapter(FakeLnx(not_isolated=status)), MemoryLog()
    with pytest.raises(AdapterError):
        adapter.verify(isolate())
    assert undo(isolate(), adapter, log).status == "rollback_failed"


def test_linux_adapter_only_isolates_its_own_host():
    log = MemoryLog()
    assert run(isolate("10.10.20.40"), LinuxIsolateAdapter(FakeLnx()), log, dry_run=False).status == \
        "failed_containment"
    assert ("execute", "error") in [(step, status) for _, step, status, _ in log.rows]


def test_missing_sudo_rule_is_reported_not_ignored():
    assert run(isolate(), LinuxIsolateAdapter(FakeLnx(sudo_ok=False)), MemoryLog(), dry_run=False).status == \
        "failed_containment"


def test_isolating_dc01_is_denied():
    with pytest.raises(Denied):
        check(isolate("10.10.20.10"), LinuxIsolateAdapter(FakeLnx()))


def test_runners_refuse_hosts_outside_the_lab():
    with pytest.raises(ValueError):
        WinrmRunner("192.168.1.10", "u", "p")
    with pytest.raises(ValueError):
        SshRunner("192.168.1.10", "u", "key")


# ---- expiry
def test_expired_actions_are_undone_under_the_same_action_id():
    lnx, log = FakeLnx(), MemoryLog()
    lnx.isolated = True
    rows = [("ACT-1", "isolate_host", LNX, "linux", "analyst-omar", "reverse shell", "INC-1"),
            ("ACT-2", "block_ip", "10.10.30.50", "opnsense", "policy-gate", "spray", None)]   # not configured here
    outcomes = expire(rows, {"linux": LinuxIsolateAdapter(lnx)}, log)
    assert [(o.action_id, o.status) for o in outcomes] == [("ACT-1", "rolled_back")]
    assert log.rows == [("ACT-1", "rollback", "rolled_back", "soar-expiry")] and not lnx.isolated


def test_only_blocks_expire_by_default():
    from argparse import Namespace

    from blue.soar.__main__ import ttl
    assert ttl(Namespace(ttl=None, kind="block_ip")) == 30
    assert ttl(Namespace(ttl=None, kind="disable_account")) is None      # stays until a human re-enables it
    assert ttl(Namespace(ttl=None, kind="isolate_host")) is None
    assert ttl(Namespace(ttl=0, kind="block_ip")) is None                 # --ttl 0 = no expiry


def test_ssh_uses_the_given_known_hosts_file_and_still_refuses_unknown_keys(tmp_path):
    import paramiko

    known = tmp_path / "known_hosts"
    key = paramiko.RSAKey.generate(1024)
    known.write_text(f"10.10.20.30 ssh-rsa {key.get_base64()}\n", encoding="utf-8")
    runner = SshRunner("10.10.20.30", "triad-soar", "/run/soar/triad-soar_ed25519", str(known))
    assert runner.client.get_host_keys().lookup("10.10.20.30") is not None
    assert isinstance(runner.client._policy, paramiko.RejectPolicy)


def test_ssh_with_a_missing_known_hosts_file_fails_at_start(tmp_path):
    with pytest.raises(OSError):
        SshRunner("10.10.20.30", "triad-soar", "key", str(tmp_path / "missing"))


def test_winrm_asks_for_no_progress_messages(monkeypatch):
    """DC01, 24 Dec: progress text on stderr made the answer "False\\r\\n#< CLIXML...", so S3's verify failed."""
    import winrm

    class Session:
        def __init__(self, *_, **__):
            pass

        def run_ps(self, script):
            noise = b"" if script.startswith("$ProgressPreference='SilentlyContinue'; ") else b"#< CLIXML"
            return winrm.Response((b"False\r\n", noise, 0))

    monkeypatch.setattr(winrm, "Session", Session)
    assert WinrmRunner("10.10.20.10", "u", "p").run("(Get-ADUser -Identity 'helpdesk01').Enabled") == (0, "False")
