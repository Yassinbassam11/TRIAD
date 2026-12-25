"""Web proxy parser (H-06, SRS M01-03). Fixtures are real lines from the Y-04 proxy image (owasp/modsecurity-crs:nginx,
CRS 4.31, DetectionOnly) with lab/proxy/nginx/triad.conf, recorded on 14 Dec 2026 with synthetic requests: a normal
search, a UNION SQL injection, a script-tag XSS, a path traversal nginx refuses (400) and an sqlmap user agent. The
targets were not running, so the proxy answered 502; the WAF checks the request before it is forwarded.
"""

import json
from pathlib import Path

import pytest
from blue.normalize.enrich import AssetEnricher
from blue.normalize.event import IGNORED
from blue.normalize.web import parse_web_proxy, split_address, target_of
from blue.normalize.worker import VALIDATOR, process
from test_normalize_worker import FakeGrc, clock  # same GRC stub and clock as the other worker tests

pytestmark = pytest.mark.unit

FIXTURES = Path(__file__).resolve().parents[3] / "tests" / "fixtures" / "web_proxy"
ACCESS = (FIXTURES / "proxy_access.jsonl").read_text(encoding="utf-8").splitlines()
MODSEC = (FIXTURES / "proxy_modsec.jsonl").read_text(encoding="utf-8").splitlines()


def access(i: int) -> dict:
    return parse_web_proxy({"log": ACCESS[i]}, "access")


def modsec(i: int):
    return parse_web_proxy({"log": MODSEC[i]}, "modsec")


def valid(event: dict) -> dict:
    errors = [e.message for e in VALIDATOR.iter_errors(event)]
    assert not errors, errors
    return event


def test_access_line_becomes_a_request_event_on_the_target():
    event = valid(access(1))                    # the SQL injection request
    assert (event["source"], event["host_id"], event["action"], event["event_code"]) == (
        "web_proxy", "juice-shop", "http_request", "502")
    assert (event["src_ip"], event["dst_ip"], event["dst_port"]) == ("172.17.0.1", "172.30.0.20", 3000)
    assert event["timestamp_utc"] == "2026-12-14T18:58:57.000Z"
    assert event["http_method"] == "GET" and "UNION%20SELECT" in event["url"]
    assert event["raw_log"] == ACCESS[1]


def test_run_id_and_stage_go_only_to_labels():
    assert access(0)["labels"] == {"exercise_run_id": "EXR-20261215-AB1", "attack_stage": "recon"}
    assert access(1)["labels"] == {"exercise_run_id": "EXR-20261215-AB1", "attack_stage": "exploit"}
    assert "labels" not in access(4)            # sqlmap without Red's headers: nothing invented


def test_request_nginx_refused_keeps_empty_fields_empty():
    event = valid(access(3))                     # 400 before nginx parsed the request
    assert (event["host_id"], event["event_code"], event["url"], event["dst_ip"], event["dst_port"]) == (
        "juice-shop", "400", None, None, 8080)


def test_port_picks_the_target_behind_the_proxy():
    assert access(2)["host_id"] == "crapi-web"
    assert [target_of(p) for p in ("8080", "8082", 8088, "9999", None)] == [
        "juice-shop", "assist-llm", "oob-listener", "proxy", "proxy"]


def test_sql_injection_transaction_becomes_a_waf_alert():
    event = valid(modsec(3))
    assert (event["host_id"], event["action"], event["event_code"], event["mitre_hint"]) == (
        "juice-shop", "waf_alert", "942100", "T1190")
    assert event["rule_name"] == "SQL Injection Attack Detected via libinjection"
    assert event["timestamp_utc"] == "2026-12-14T18:58:36.000Z"
    assert event["labels"] == {"exercise_run_id": "EXR-20261215-AB1", "attack_stage": "exploit"}


def test_xss_and_scanner_transactions():
    xss, scanner = valid(modsec(4)), valid(modsec(5))
    assert (xss["host_id"], xss["event_code"], xss["mitre_hint"]) == ("crapi-web", "941100", "T1190")
    assert (scanner["event_code"], scanner["mitre_hint"]) == ("913100", "T1595.002")
    assert "labels" not in scanner


def test_below_crs_threshold_is_ignored_not_dead_lettered():
    # 920350 alone (numeric Host header, on every request to 127.0.0.1) never reaches the anomaly threshold.
    assert [modsec(i) for i in (0, 1, 2)] == [IGNORED, IGNORED, IGNORED]


def test_raw_control_character_in_the_line_does_not_lose_the_attack():
    """ModSecurity left byte 0x03 of a gzip response body unescaped (22 Dec), so the line was not strict JSON."""
    data = json.loads(MODSEC[3])
    data["transaction"]["response"]["body"] = "BINARY"
    line = json.dumps(data).replace("BINARY", "7\x03#")
    assert "\x03" in line
    assert valid(parse_web_proxy({"log": line}, "modsec"))["action"] == "waf_alert"


def changed(i: int, **fields) -> str:
    """A fixture transaction with some top-level transaction fields changed (response code, is_interrupted)."""
    data = json.loads(MODSEC[i])
    for key, value in fields.items():
        if key == "http_code":
            data["transaction"]["response"]["http_code"] = value
        else:
            data["transaction"][key] = value
    return json.dumps(data)


def test_only_a_request_modsecurity_interrupted_is_a_deny():
    # Engine On: ModSecurity stopped the SQL injection itself.
    event = valid(parse_web_proxy({"log": changed(3, http_code=403, is_interrupted=True)}, "modsec"))
    assert (event["action"], event["event_code"]) == ("deny", "942100")


def test_detection_only_403_is_an_alert_not_a_deny():
    # Engine DetectionOnly blocks nothing: CRS saw the attack, the 403 came from the application.
    event = valid(parse_web_proxy({"log": changed(3, http_code=403, is_interrupted=False)}, "modsec"))
    assert event["action"] == "waf_alert"


def test_the_applications_own_403_is_not_a_waf_event():
    """Yassin's review of #99: a crAPI authorization refusal must never look like Blue containment."""
    assert parse_web_proxy({"log": changed(2, http_code=403, is_interrupted=False)}, "modsec") is IGNORED


def test_identical_requests_in_one_second_stay_two_events():
    """Yassin's review of #99: nginx's request_id makes each line unique, so repeated guesses are all counted."""
    base = json.loads(ACCESS[0])
    first, second = ({**base, "request_id": rid} for rid in ("5f1e0c9a", "b72d44e1"))
    ids = {parse_web_proxy({"log": json.dumps(line)}, "access")["event_id"] for line in (first, second)}
    assert len(ids) == 2


def test_labels_come_from_the_headers_not_from_the_url():
    """Yassin's review of #99: ?x-attack-stage=recon in a URL must not set a label."""
    line = {**json.loads(ACCESS[4]), "uri": "/search?x-attack-stage=recon&id=EXR-20261215-ZZZ"}
    assert "labels" not in parse_web_proxy({"log": json.dumps(line)}, "access")
    data = json.loads(MODSEC[3])
    data["transaction"]["request"]["uri"] = "/?x-attack-stage=recon"
    data["transaction"]["request"]["headers"] = {"x-exercise-run-id": "EXR-20261215-AB1"}   # any header case
    assert parse_web_proxy({"log": json.dumps(data)}, "modsec")["labels"] == {"exercise_run_id": "EXR-20261215-AB1"}


@pytest.mark.parametrize("record", [{"log": "not json"}, {"log": "[1, 2]"}, {"message": "{}"}, {"log": 5}])
def test_unknown_format_returns_none(record):
    assert parse_web_proxy(record, "access") is None


def test_changed_format_raises_so_the_worker_dead_letters_it():
    broken = json.loads(MODSEC[3])
    broken["transaction"]["time_stamp"] = "14/12/2026"
    with pytest.raises(ValueError):
        parse_web_proxy({"log": json.dumps(broken)}, "modsec")


@pytest.mark.parametrize("value, expected", [
    ("172.30.0.20:3000", ("172.30.0.20", 3000)),
    ("172.30.0.20:3000, 172.30.0.21:3000", ("172.30.0.21", 3000)),   # nginx retried another upstream
    ("", (None, None)), ("-", (None, None)),
])
def test_split_address(value, expected):
    assert split_address(value) == expected


def test_worker_counts_ignored_lines_apart_from_dead_letters():
    _, now = clock()
    rows = [(1, "web_proxy.modsec", "web_proxy", {"log": MODSEC[0]}),      # below threshold
            (2, "web_proxy.modsec", "web_proxy", {"log": MODSEC[3]}),      # SQL injection
            (3, "web_proxy.access", "web_proxy", {"log": ACCESS[1]}),
            (4, "web_proxy.access", "web_proxy", {"log": "junk"})]
    result = process(rows, AssetEnricher(FakeGrc(), now), 0)
    assert (result.read, result.normalized, result.ignored, len(result.dead)) == (4, 2, 1, 1)
    assert result.dead[0][:3] == (4, "web_proxy", "format not recognised")
    assert {e["host_id"] for _, e in result.events} == {"juice-shop"}


# Real lines from the same proxy image with MODSEC_RULE_ENGINE=On (16 Dec 2026, synthetic requests): the SQL
# injection was blocked by ModSecurity itself (is_interrupted true, 403), and nginx wrote its request_id.
BLOCKING = (FIXTURES / "proxy_modsec_blocking.jsonl").read_text(encoding="utf-8").strip()
ACCESS_WITH_ID = (FIXTURES / "proxy_access_request_id.jsonl").read_text(encoding="utf-8").strip()


def test_real_blocked_request_from_engine_on_is_a_deny():
    event = valid(parse_web_proxy({"log": BLOCKING}, "modsec"))
    assert (event["action"], event["event_code"], event["mitre_hint"]) == ("deny", "942100", "T1190")
    assert event["labels"] == {"exercise_run_id": "EXR-20261216-WAF1", "attack_stage": "exploit"}


def test_real_access_line_with_request_id_parses():
    event = valid(parse_web_proxy({"log": ACCESS_WITH_ID}, "access"))
    assert (event["action"], event["event_code"]) == ("http_request", "403")
    assert '"request_id":"' in event["raw_log"]
