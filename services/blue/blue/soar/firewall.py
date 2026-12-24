"""Firewall adapters (H-07, OQ-03): OPNsense API and FortiGate REST API.

OPNsense: the address goes into an alias (pf table) that a rule already uses. Lab setup creates once, by hand:
  - alias TRIAD_BLOCK (type Host(s)) + floating rule "block in, all interfaces, source TRIAD_BLOCK", first in order;
  - alias TRIAD_ISOLATE + floating rules that block source/destination TRIAD_ISOLATE except to/from lab-mgmt.
  API user with only the "Diagnostics: PF Table IP addresses" privilege (alias_util is all this adapter calls).
FortiGate: the quarantine ("banned users") monitor API blocks all traffic from the IP and expires by itself.
  REST API admin with a trusted host of 10.10.99.10 only.

Both: the device address must be in the lab (base.is_lab_device). TLS is checked against SOAR_CA_BUNDLE (the
lab CA from scripts/lab/make_lab_certs.py), never switched off.
"""

import os

import httpx

from blue.soar.base import Action, Adapter, AdapterError, is_lab_device

OPNSENSE_ALIAS = {"block_ip": "TRIAD_BLOCK", "isolate_host": "TRIAD_ISOLATE"}


class HttpAdapter(Adapter):
    def __init__(self, base_url: str, *, verify: str | bool = True, transport: httpx.BaseTransport | None = None,
                 **client_options):
        if not is_lab_device(base_url):
            raise ValueError(f"{self.name}: {base_url} is not a lab device address")
        self.client = httpx.Client(base_url=base_url, verify=verify, timeout=10, transport=transport,
                                   **client_options)

    def call(self, method: str, path: str, **kwargs) -> dict:
        try:
            response = self.client.request(method, path, **kwargs)
            response.raise_for_status()
            return response.json()
        except (httpx.HTTPError, ValueError) as error:
            raise AdapterError(f"{self.name} {method} {path}: {error}") from error


class OpnsenseAdapter(HttpAdapter):
    name = "opnsense"
    kinds = frozenset(OPNSENSE_ALIAS)

    def __init__(self, base_url: str, key: str, secret: str, **options):
        super().__init__(base_url, auth=(key, secret), **options)

    def execute(self, action: Action) -> str:
        alias = OPNSENSE_ALIAS[action.kind]
        answer = self.call("POST", f"/api/firewall/alias_util/add/{alias}", json={"address": action.target})
        if answer.get("status") != "done":
            raise AdapterError(f"opnsense refused: {answer}")
        return f"added {action.target} to alias {alias}"

    def verify(self, action: Action) -> bool:
        rows = self.call("GET", f"/api/firewall/alias_util/list/{OPNSENSE_ALIAS[action.kind]}").get("rows", [])
        return any(row.get("ip") == action.target for row in rows)

    def rollback(self, action: Action) -> str:
        alias = OPNSENSE_ALIAS[action.kind]
        self.call("POST", f"/api/firewall/alias_util/delete/{alias}", json={"address": action.target})
        return f"removed {action.target} from alias {alias}"


class FortigateAdapter(HttpAdapter):
    name = "fortigate"
    kinds = frozenset({"block_ip"})

    def __init__(self, base_url: str, token: str, **options):
        super().__init__(base_url, headers={"Authorization": f"Bearer {token}"}, **options)

    def execute(self, action: Action) -> str:
        expiry = (action.ttl_minutes or 0) * 60          # 0 = until removed
        self.call("POST", "/api/v2/monitor/user/banned/add_users",
                  json={"ip_addresses": [action.target], "expiry": expiry})
        return f"quarantined {action.target} for {expiry or 'unlimited'} s"

    def verify(self, action: Action) -> bool:
        results = self.call("GET", "/api/v2/monitor/user/banned").get("results", [])
        return any(entry.get("ip_address") == action.target for entry in results)

    def rollback(self, action: Action) -> str:
        self.call("POST", "/api/v2/monitor/user/banned/clear_users", json={"ip_addresses": [action.target]})
        return f"released {action.target} from quarantine"


def from_env() -> dict[str, Adapter]:
    """Adapters whose settings are filled in .env (OPNSENSE_*, FORTIGATE_*, SOAR_CA_BUNDLE)."""
    verify = os.environ.get("SOAR_CA_BUNDLE") or True
    adapters: dict[str, Adapter] = {}
    if os.environ.get("OPNSENSE_API_KEY"):
        adapters["opnsense"] = OpnsenseAdapter(os.environ["OPNSENSE_URL"], os.environ["OPNSENSE_API_KEY"],
                                               os.environ["OPNSENSE_API_SECRET"], verify=verify)
    if os.environ.get("FORTIGATE_API_TOKEN"):
        adapters["fortigate"] = FortigateAdapter(os.environ["FORTIGATE_URL"], os.environ["FORTIGATE_API_TOKEN"],
                                                 verify=verify)
    return adapters
