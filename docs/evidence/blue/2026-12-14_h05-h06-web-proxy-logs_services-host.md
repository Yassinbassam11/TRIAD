# H-05 / H-06: web proxy logs reach Blue (services host, 14 Dec 2026)

Recorded by Hamza. Branch `feature/411-web-proxy-logs`. Docker Desktop 29.10.1, own Compose project `triadproxy`
(fresh volumes, so the normal `triad` database was not touched). Synthetic requests only; no secrets below.

## Setup

- `docker compose --profile grc --profile blue up -d --build --wait`: postgres, grc-api, blue-api, fluent-bit,
  blue-normalizer, console healthy.
- `docker compose --profile targets up -d --no-deps proxy proxy-forwarder`: the proxy (owasp/modsecurity-crs:nginx,
  CRS 4.31, DetectionOnly) without the targets, so the proxy answers 502 but ModSecurity still checks every request.
  Port 8080 was taken by another local project (MISP), so the proxy was published on 18080/18081 with a one-off
  override file (`ports: !override`); the project files were not changed for this.

## Run 1: requests with Red's headers (X-Exercise-Run-ID EXR-20261214-PRX1)

Requests: a normal search (stage recon), a UNION SQL injection and a script-tag XSS (stage exploit).

- forwarder: `blue-api:8090, HTTP status=202 {"accepted":3,"tag":"web_proxy.access"}` and `{"accepted":4,"tag":"web_proxy.modsec"}`
- normalizer: `read=7 normalized=5 duplicates=0 ignored=2 dead_letter=0 stale_context=False`
  (the 2 ignored are ModSecurity transactions with only rule 920350, below CRS's anomaly threshold)
- `blue.events` (host_id | asset_id | tier | action | event_code | mitre_hint | run ID | stage | rule or URL):

```
juice-shop | AST-SHOP-WEB   | 1 | http_request | 502    | -     | EXR-20261214-PRX1 | recon   | /rest/products/search?q=apple
juice-shop | AST-SHOP-WEB   | 1 | waf_alert    | 942100 | T1190 | EXR-20261214-PRX1 | exploit | SQL Injection Attack Detected via libinjection
juice-shop | AST-SHOP-WEB   | 1 | http_request | 502    | -     | EXR-20261214-PRX1 | exploit | /rest/products/search?q=%27))%20UNION%20SELEC...
crapi-web  | AST-MOBILE-API | 2 | waf_alert    | 941100 | T1190 | EXR-20261214-PRX1 | exploit | XSS Attack Detected via libinjection
crapi-web  | AST-MOBILE-API | 2 | http_request | 502    | -     | EXR-20261214-PRX1 | exploit | /community/api/v2/community/posts?title=%3Csc...
```

GRC enrichment gives the attacked target's asset and tier (not the proxy's), and the run ID and stage are only in
`labels` (DEP-02).

## Run 2: Blue down, forwarder restarted (H-08)

1. `docker stop` blue-api; 3 SQL injection requests with run ID EXR-20261214-PRX2.
2. forwarder: `no upstream connections available to blue-api:8090` ... `failed to flush chunk ..., retry in 9 seconds`.
3. `docker restart` the forwarder while blue-api is still down; then `docker start` blue-api.
4. Result: `http_request 3`, `waf_alert 3` for EXR-20261214-PRX2; `blue.dead_letter` 0 rows. Nothing lost, nothing
   stored twice.

## Run 3: engine On, after Yassin's review (16 Dec 2026)

Same image and `lab/proxy/nginx/triad.conf`, a throwaway container with `MODSEC_RULE_ENGINE=On` (port 18090, removed
afterwards). Synthetic requests with run ID EXR-20261216-WAF1: two normal searches, then one UNION SQL injection.

| Line | ModSecurity | Parser result |
|---|---|---|
| 3 access lines | - | `http_request` (502, 502, 403), each with its own nginx `request_id`, so 3 distinct event IDs |
| normal searches | `is_interrupted` false | IGNORED (below the CRS threshold) |
| SQL injection | `is_interrupted` **true**, 403 | `deny`, rule 942100, T1190, labels from the two headers |

Together with the DetectionOnly lines of run 1 (`is_interrupted` false and rule 949110, so `waf_alert`), this shows
the rule now used: `deny` only when ModSecurity itself interrupted the request; a 403 with no WAF alert is the
application's own answer and is not a WAF event. The blocked line and its access line are now test fixtures
(`proxy_modsec_blocking.jsonl`, `proxy_access_request_id.jsonl`).

## Not covered

- The targets themselves (Juice Shop, crAPI) were not running, so every request is a 502; the WAF part does not
  depend on that. A run on Yassin's laptop with `BLUE_INGEST_HOST=10.10.99.10` needs the lab link (LAB_LINK.md).
- Detection rules on these events are Omar's (O-03/O-04).
