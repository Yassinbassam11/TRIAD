import ast
import json
import logging
from pathlib import Path

import pytest
from conftest import RUN_ID
from red import scope
from red.run_id import RUN_ID_PATTERN, validate_run_id
from red.scope import ScopeViolation

pytestmark = pytest.mark.unit

RED_ROOT = Path(__file__).resolve().parents[1] / "red"


@pytest.mark.parametrize("url, ip", [
    ("http://127.0.0.1:3000", "127.0.0.1"),
    ("http://localhost/", "127.0.0.1"),
    ("http://LOCALHOST./", "127.0.0.1"),
    ("http://10.10.10.0/", "10.10.10.0"),
    ("http://10.10.10.20/", "10.10.10.20"),
    ("http://10.10.20.255/", "10.10.20.255"),
    ("https://172.30.0.10/", "172.30.0.10"),
    ("http://juice-shop:3000/rest", "172.30.0.5"),
    ("http://dc01.horusmart.lab/", "10.10.20.10"),
    ("ws://10.10.10.20/socket", "10.10.10.20"),
])
def test_allowed(guard, url, ip):
    assert str(guard.check_url(url).ip) == ip


@pytest.mark.parametrize("url", [
    # public and just outside each range
    "http://8.8.8.8/", "http://0.0.0.0/", "http://127.0.0.2/", "http://10.10.9.255/",
    "http://10.10.11.1/", "http://10.10.21.0/", "http://172.30.1.1/", "http://169.254.169.254/",
    # numeric tricks
    "http://2130706433/", "http://0x7f000001/", "http://0177.0.0.1/", "http://127.1/",
    "http://0xa0a0a14/", "http://134744072/", "http://10.10.10.020/", "http://0x8.0x8.0x8.0x8/",
    # IPv6
    "http://[::1]/", "http://[::ffff:127.0.0.1]/", "http://[::ffff:8.8.8.8]/",
    "http://[2001:4860:4860::8888]/",
    # parser tricks
    "http://10.10.10.5@8.8.8.8/", "http://8.8.8.8@10.10.10.5/", "http://8.8.8.8#@10.10.10.5",
    "http://8.8.8.8\\@10.10.10.5", "http://%38.8.8.8/", "http://10.10.10.5 .8.8.8.8/",
    "http://10.10.10.5\n/", "http://８.８.８.８/",
    # schemes and missing host
    "file:///etc/passwd", "ftp://10.10.10.5/", "gopher://127.0.0.1/", "data:text/html,x",
    "//10.10.10.5/", "/relative/path", "http:///nohost", "",
    # DNS tricks
    "http://example.com/", "http://localhost.evil.test/", "http://mixed.test/", "http://dual.test/",
    "http://empty.test/", "http://unknown.test/", "http://a..b/",
])
def test_blocked(guard, url):
    with pytest.raises(ScopeViolation):
        guard.check_url(url)


def test_localhost_is_not_sent_to_dns(guard, resolver):
    guard.check_url("http://localhost/")
    assert resolver.calls == []


def test_blocked_attempt_is_logged(guard, caplog):
    with caplog.at_level(logging.WARNING), pytest.raises(ScopeViolation):
        guard.check_url("http://8.8.8.8/x", RUN_ID)
    [record] = caplog.records
    assert (record.url, record.host, record.run_id) == ("http://8.8.8.8/x", "8.8.8.8", RUN_ID)
    assert record.reason == "IP address not in allowlist"


def test_allowlist_is_exactly_the_approved_one():
    assert [str(n) for n in scope.ALLOWED_NETWORKS] == [
        "127.0.0.1/32", "10.10.10.0/24", "10.10.20.0/24", "172.30.0.0/24",
    ]
    assert isinstance(scope.ALLOWED_NETWORKS, tuple)
    with pytest.raises(TypeError):
        scope.PINNED_HOSTS["evil"] = None


def imported_modules(path):
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            yield node.module or ""


def test_scope_cannot_read_configuration():
    assert {"os", "dotenv", "json", "yaml", "configparser", "tomllib"}.isdisjoint(
        imported_modules(RED_ROOT / "scope.py"))


def test_only_scope_and_net_can_open_connections():
    """Fails if another Red module builds its own client instead of using red.net."""
    network = {"httpx", "socket", "requests", "aiohttp", "urllib3", "urllib.request",
               "http.client", "websockets", "playwright"}
    for path in RED_ROOT.rglob("*.py"):
        if path.parent.name == "net" or path.name == "scope.py":
            continue
        for module in imported_modules(path):
            assert not any(module == n or module.startswith(n + ".") for n in network), f"{path}: {module}"


@pytest.mark.parametrize("run_id", ["", "EXR-1", "exr-20261215-001", "EXR-20261215-001\n", None])
def test_bad_run_id(run_id):
    with pytest.raises(ValueError):
        validate_run_id(run_id)


def test_run_id_pattern_matches_contract():
    schema = Path(__file__).resolve().parents[3] / "contracts" / "schemas" / "envelope.schema.json"
    contract = json.loads(schema.read_text(encoding="utf-8"))["properties"]["exercise_run_id"]["pattern"]
    assert contract == f"^{RUN_ID_PATTERN.pattern}$"
