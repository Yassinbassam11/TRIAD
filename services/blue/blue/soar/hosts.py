"""Host adapters (H-07 part 2, OQ-03): AD account disable over WinRM, Linux host isolation with iptables over SSH.

Both send fixed command templates. The only variable part is the account name, which the guard (base.check) and
the adapter both match against ACCOUNT_NAME, so nothing can be injected into PowerShell or the shell.

Lab one-time setup (README.md in this folder):
- DC01: WinRM on (default on Server 2022), a SOAR account in "Account Operators" (may disable normal users, not admins).
- LNX-APP01: user `triad-soar` with our SSH key and one sudoers line, iptables only:
      triad-soar ALL=(root) NOPASSWD: /usr/sbin/iptables
  The host key goes into the services host's known_hosts first; unknown host keys are refused.
"""

from typing import Protocol

from blue.soar.base import ACCOUNT_NAME, Action, Adapter, AdapterError, account_name, is_lab_device

MGMT = "10.10.99.0/24"      # lab-mgmt stays reachable while a host is isolated (SSH from us, logs to the collector)
CHAIN = "TRIAD_ISOLATE"
IPT = "sudo -n /usr/sbin/iptables"
# Without it DC01 adds progress messages ("Preparing modules") to the answer, and verify() never sees a plain "False".
QUIET = "$ProgressPreference='SilentlyContinue'; "


class CommandRunner(Protocol):
    host: str

    def run(self, command: str) -> tuple[int, str]: ...


class WinrmRunner:
    """PowerShell on DC01 over WinRM (NTLM, message encryption on)."""

    def __init__(self, host: str, username: str, password: str):
        import winrm  # imported here so the rest of Blue does not need pywinrm

        if not is_lab_device(host):
            raise ValueError(f"WinRM host {host} is not a lab address")
        self.host = host
        self.session = winrm.Session(f"http://{host}:5985/wsman", auth=(username, password), transport="ntlm",
                                     message_encryption="always")

    def run(self, command: str) -> tuple[int, str]:
        try:
            result = self.session.run_ps(QUIET + command)
        except Exception as error:   # noqa: BLE001 - pywinrm raises many types; all mean "device not reachable"
            raise AdapterError(f"winrm {self.host}: {error}") from error
        return result.status_code, (result.std_out + result.std_err).decode(errors="replace").strip()


class SshRunner:
    """Shell on LNX-APP01 over SSH with a key; host key must already be known.

    known_hosts: a file with LNX-APP01's host key (LINUX_SSH_KNOWN_HOSTS, /run/soar/known_hosts in blue-soar).
    Without it, the user's own ~/.ssh/known_hosts is used. An unknown host key is always refused."""

    def __init__(self, host: str, username: str, key_path: str, known_hosts: str | None = None):
        import paramiko

        if not is_lab_device(host):
            raise ValueError(f"SSH host {host} is not a lab address")
        self.host, self.username, self.key_path = host, username, key_path
        self.client = paramiko.SSHClient()
        if known_hosts:
            self.client.load_host_keys(known_hosts)   # missing file -> error at start, not a silent trust
        else:
            self.client.load_system_host_keys()
        self.client.set_missing_host_key_policy(paramiko.RejectPolicy())
        self.errors = (paramiko.SSHException, OSError)

    def run(self, command: str) -> tuple[int, str]:
        try:
            self.client.connect(self.host, username=self.username, key_filename=self.key_path, timeout=10)
            _, stdout, stderr = self.client.exec_command(command, timeout=30)   # noqa: S601 - fixed templates only
            status = stdout.channel.recv_exit_status()
            return status, (stdout.read() + stderr.read()).decode(errors="replace").strip()
        except self.errors as error:
            raise AdapterError(f"ssh {self.host}: {error}") from error
        finally:
            self.client.close()


class AdAccountAdapter(Adapter):
    name = "ad"
    kinds = frozenset({"disable_account"})

    def __init__(self, runner: CommandRunner):
        self.runner = runner

    def sam(self, action: Action) -> str:
        name = account_name(action.target)
        if not ACCOUNT_NAME.match(name):           # checked again here: the adapter may be called without the runner
            raise AdapterError(f"not a plain account name: {action.target!r}")
        return name

    def ps(self, command: str) -> str:
        status, output = self.runner.run(command)
        if status != 0:
            raise AdapterError(f"powershell failed ({status}): {output[:300]}")
        return output

    def execute(self, action: Action) -> str:
        self.ps(f"Disable-ADAccount -Identity '{self.sam(action)}'")
        return f"disabled AD account {self.sam(action)}"

    def verify(self, action: Action) -> bool:
        return self.ps(f"(Get-ADUser -Identity '{self.sam(action)}').Enabled") == "False"

    def rollback(self, action: Action) -> str:
        self.ps(f"Enable-ADAccount -Identity '{self.sam(action)}'")
        return f"enabled AD account {self.sam(action)}"


class LinuxIsolateAdapter(Adapter):
    """Isolates the host the SSH runner is connected to: everything dropped except loopback and lab-mgmt."""

    name = "linux"
    kinds = frozenset({"isolate_host"})

    def __init__(self, runner: CommandRunner):
        self.runner = runner

    def sh(self, action: Action, command: str, allowed: tuple[int, ...] = (0,)) -> int:
        if action.target != self.runner.host:
            raise AdapterError(f"this adapter can only isolate {self.runner.host}, not {action.target}")
        status, output = self.runner.run(command)
        if status not in allowed:
            raise AdapterError(f"shell failed ({status}): {output[:300]}")
        return status

    def execute(self, action: Action) -> str:
        script = " && ".join([
            f"({IPT} -N {CHAIN} 2>/dev/null || {IPT} -F {CHAIN})",
            f"{IPT} -A {CHAIN} -i lo -j RETURN", f"{IPT} -A {CHAIN} -o lo -j RETURN",
            f"{IPT} -A {CHAIN} -s {MGMT} -j RETURN", f"{IPT} -A {CHAIN} -d {MGMT} -j RETURN",
            f"{IPT} -A {CHAIN} -j DROP",
            f"({IPT} -C INPUT -j {CHAIN} 2>/dev/null || {IPT} -I INPUT 1 -j {CHAIN})",
            f"({IPT} -C OUTPUT -j {CHAIN} 2>/dev/null || {IPT} -I OUTPUT 1 -j {CHAIN})",
        ])
        self.sh(action, script)
        return f"isolated {action.target}: only loopback and {MGMT} allowed"

    def verify(self, action: Action) -> bool:
        both = f"{IPT} -C INPUT -j {CHAIN} 2>/dev/null && {IPT} -C OUTPUT -j {CHAIN} 2>/dev/null"
        # 1 = the rule is not there, 2 = the whole chain is gone, as after rollback(). Both mean: not isolated.
        return self.sh(action, both, allowed=(0, 1, 2)) == 0

    def rollback(self, action: Action) -> str:
        script = "; ".join([
            f"while {IPT} -D INPUT -j {CHAIN} 2>/dev/null; do :; done",
            f"while {IPT} -D OUTPUT -j {CHAIN} 2>/dev/null; do :; done",
            f"{IPT} -F {CHAIN} 2>/dev/null", f"{IPT} -X {CHAIN} 2>/dev/null", "true",
        ])
        self.sh(action, script)
        return f"removed isolation from {action.target}"
