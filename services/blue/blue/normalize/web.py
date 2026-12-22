"""Web proxy logs (nginx + ModSecurity in front of the Red targets, Y-04) -> normalized_event (H-06, SRS M01-03).

The proxy forwarder (lab/collectors/proxy/fluent-bit.conf) sends each log line unchanged as record["log"], with tag
`web_proxy.access` or `web_proxy.modsec`; the part after the dot tells the two files apart.

- access.json: one line per request (lab/proxy/nginx/triad.conf, log_format triad_json) -> action "http_request".
- modsec.json: ModSecurity JSON audit log, one transaction per line. CRS adds a message for every rule that matched,
  including low-severity ones on almost every request (920350 "Host header is a numeric IP address", because Red
  calls 127.0.0.1). We keep a transaction only when CRS itself decided it is an attack: its inbound anomaly score
  passed the threshold (rule 949110), or ModSecurity blocked it. Everything else stays in blue.raw_events.
- deny vs waf_alert: `deny` only when ModSecurity itself interrupted the request (`is_interrupted`, engine On).
  With the engine in DetectionOnly nothing is blocked, so it is `waf_alert` even when the reply was 403. A 403 that
  the application sent on its own (a crAPI authorization refusal) is not a WAF event at all: it stays in the
  access log as an http_request with code 403, never as Blue containment.

host_id is the target behind the proxy port, so enrichment finds the attacked asset (AST-SHOP-WEB, ...), not the proxy.
Run ID and attack stage come from the two headers Red sends (read field by field, never from the URL) and end up
only in labels (DEP-02, event.labels_from_headers).
"""

import json
from datetime import datetime

from blue.normalize.event import (
    IGNORED,
    Ignored,
    clean,
    ip_or_none,
    labels_from_headers,
    make_event,
    parse_time,
    port_or_none,
)

# Proxy port -> target host name, as in lab/proxy/nginx/triad.conf and data/horusmart/assets.yaml.
PORT_TARGETS = {8080: "juice-shop", 8081: "crapi-web", 8082: "assist-llm", 8088: "oob-listener"}
PROXY_HOST = "proxy"
ANOMALY_RULES = {"949110", "949111"}          # CRS: inbound anomaly score exceeded (blocking / detection-only mode)
SUMMARY_RULES = ANOMALY_RULES | {"980130", "980140", "980170"}   # score reports, not attack rules
# CRS attack tag -> ATT&CK hint. Only a hint: detection rules decide the technique.
TAG_TECHNIQUES = {"attack-reputation-scanner": "T1595.002"}
EXPLOIT_TAGS = ("attack-sqli", "attack-xss", "attack-rce", "attack-lfi", "attack-rfi", "attack-injection",
                "attack-fixation", "attack-ssrf", "attack-deserialization", "attack-java", "attack-nodejs")
MODSEC_TIME = "%a %b %d %H:%M:%S %Y"           # 'Mon Dec 14 18:57:44 2026', container clock = UTC


def target_of(port) -> str:
    number = port_or_none(port)
    return PORT_TARGETS.get(number, PROXY_HOST) if number else PROXY_HOST


def split_address(value) -> tuple[str | None, int | None]:
    """nginx $upstream_addr '172.30.0.20:3000' -> ('172.30.0.20', 3000). Retries look like 'a:1, b:2': take the last."""
    text = clean(value)
    if text is None:
        return None, None
    host, _, port = text.split(",")[-1].strip().rpartition(":")
    return ip_or_none(host), port_or_none(port)


def load(record: dict) -> tuple[str, dict] | None:
    line = record.get("log")
    if not isinstance(line, str):
        return None
    try:
        # strict=False: ModSecurity does not escape every control character, so one binary byte in a value would lose
        # the whole line (a gzip response body did, 22 Dec).
        data = json.loads(line, strict=False)
    except json.JSONDecodeError:
        return None
    return (line, data) if isinstance(data, dict) else None


def parse_access(line: str, entry: dict) -> dict | None:
    time = clean(entry.get("time"))
    if time is None:
        return None
    upstream_ip, upstream_port = split_address(entry.get("upstream"))
    return make_event(
        source="web_proxy", host_id=target_of(entry.get("port")), timestamp=parse_time(time), raw_log=line,
        src_ip=ip_or_none(entry.get("client")), dst_ip=upstream_ip,
        dst_port=upstream_port or port_or_none(entry.get("port")),
        action="http_request", event_code=clean(entry.get("status")),
        labels=labels_from_headers(entry.get("run_id"), entry.get("x-attack-stage")),
        http_method=clean(entry.get("method")), url=clean(entry.get("uri")), user_agent=clean(entry.get("user_agent")))


def technique(tags: list[str]) -> str | None:
    if any(tag.startswith(EXPLOIT_TAGS) for tag in tags):
        return "T1190"                         # Exploit Public-Facing Application
    return next((TAG_TECHNIQUES[tag] for tag in tags if tag in TAG_TECHNIQUES), None)


def main_rule(messages: list[dict]) -> dict:
    """The attack rule with the highest severity (CRS: 0 emergency ... 5 notice); summary rules are skipped."""
    attacks = [m.get("details", {}) for m in messages if m.get("details", {}).get("ruleId") not in SUMMARY_RULES]
    return min(attacks, key=lambda d: int(d.get("severity") or 9), default={})


def parse_modsec(line: str, entry: dict) -> dict | Ignored | None:
    transaction = entry.get("transaction")
    if not isinstance(transaction, dict):
        return None
    messages = [m for m in transaction.get("messages") or [] if isinstance(m, dict)]
    blocked = transaction.get("is_interrupted") is True    # ModSecurity itself stopped the request (engine On)
    exceeded = any(m.get("details", {}).get("ruleId") in ANOMALY_RULES for m in messages)
    if not exceeded and not blocked:
        return IGNORED                         # below CRS's threshold, or the application's own 403: raw event only
    rule = main_rule(messages)
    request = transaction.get("request") or {}
    headers = {str(k).lower(): v for k, v in (request.get("headers") or {}).items()}
    tags = [tag for m in messages for tag in m.get("details", {}).get("tags") or []]
    return make_event(
        source="web_proxy", host_id=target_of(transaction.get("host_port")),
        timestamp=datetime.strptime(transaction["time_stamp"], MODSEC_TIME), raw_log=line,
        src_ip=ip_or_none(transaction.get("client_ip")), src_port=port_or_none(transaction.get("client_port")),
        dst_port=port_or_none(transaction.get("host_port")),
        action="deny" if blocked else "waf_alert", event_code=clean(rule.get("ruleId")),
        rule_name=clean(next((m.get("message") for m in messages
                              if m.get("details", {}).get("ruleId") == rule.get("ruleId")), None)),
        mitre_hint=technique(tags), http_method=clean(request.get("method")), url=clean(request.get("uri")),
        labels=labels_from_headers(headers.get("x-exercise-run-id"), headers.get("x-attack-stage")))


def parse_web_proxy(record: dict, host: str) -> dict | Ignored | None:
    """None = not a proxy line we know (dead letter). A malformed field raises, and the worker dead-letters it with
    the error, so a format change is visible instead of silently dropped."""
    loaded = load(record)
    if loaded is None:
        return None
    line, entry = loaded
    if host == "modsec" or "transaction" in entry:
        return parse_modsec(line, entry)
    return parse_access(line, entry)
