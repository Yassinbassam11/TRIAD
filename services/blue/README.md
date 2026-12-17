# services/blue — CNC 411 Blue Pipeline

Owners: Omar (detection, triage, gate, incidents) · Hamza (collection, normalization, SOAR) · Ganna (ML, dataset, evaluation). Tasks: BLU-01…BLU-09, AI-02, AI-03, QA-02, QA-03, UI-02, DOC-02.

## Planned module layout

```
services/blue/
├── blue/
│   ├── ingest/           BLU-01  /ingest/raw -> Postgres blue.raw_events (H-05; no Redis, D-022)
│   ├── normalize/        BLU-02  parsers/{windows,auditd,suricata,opnsense,fortigate,asa,nginx}.py, enrich.py
│   ├── detect/
│   │   ├── rules/        BLU-04  engine.py + rules/*.yml (Sigma-style subset)
│   │   └── ml/           AI-03   features.py, train.py, infer.py, explain.py (SHAP)
│   ├── triage/           BLU-05  grouping.py, rag.py, narrative.py, validator.py
│   ├── gate/             BLU-06  explanation.py, policy.py (decision table), approvals.py
│   ├── soar/             BLU-07  base.py (execute/verify/rollback), opnsense.py, fortigate.py, cisco.py, winrm_ad.py, linux_nft.py, modsec.py
│   ├── incidents/        BLU-08  lifecycle.py, metrics.py, correlation.py, export.py
│   └── api.py
├── collectors/           BLU-01  Fluent Bit configs per host type
├── scenarios/            BLU-03  attack scripts + manifests (lab only)
├── playbooks/            response playbooks (also RAG context)
├── tests/fixtures/       real-format sample log lines per vendor
├── Dockerfile
└── requirements.txt
```

## Normalizer (H-06)

`blue.raw_events` -> `blue/normalize/` -> `blue.events` (one row per `normalized_event`, `event_id` primary key).

- Parsers: `windows.py` (Security, Sysmon), `network.py` (OPNsense filterlog/Suricata/Unbound in RFC 5424,
  FortiGate), `linux.py` (auth.log, syslog, auditd). A format no parser knows stays only in `blue.raw_events`.
- DNS: `dns_query` comes from OPNsense Unbound and from Sysmon 22 on DC01, in the same form (no trailing dot).
- Export for the ML dataset (G-03): `python scripts/lab/export_events.py --since 2026-12-16T10:00Z --until ...`
  writes `blue.events` as JSON lines, one event per line, ordered by time (`--source` to filter).
- `enrich.py`: `asset_id` and `criticality_tier` from GRC `GET /api/v1/assets/profile`, cached until `valid_until`.
  GRC down or profiles expired -> `stale_context: true` on the event (H-08 then needs approval).
  Loopback addresses (`127.0.0.1`, the Docker web targets) and addresses used by several assets are never matched
  by IP: such events match by hostname or stay without `asset_id`.
- `worker.py`: compose service `blue-normalizer`; cursor in `blue.normalizer_state`; one transaction per batch.
- Reliability (H-08): same `event_id` stored once and counted as duplicate; bad rows go to `blue.dead_letter` with
  the reason (no parser, unknown format, parser error, schema check failed); late events keep their own
  `timestamp_utc` and get `ingested_at`; Postgres or GRC down -> back-off (`triad_common.reliability.retry`).
  See bad rows: `SELECT raw_id, source, reason FROM blue.dead_letter ORDER BY id DESC LIMIT 20;`
- Silence monitor (H-08, `silence.py`, runs in the same worker loop): a watched source that goes quiet becomes a
  `source_silent` event (source `other`, `mitre_hint` T1562.006), and `source_resumed` when it is back. If every
  watched source is quiet at once (the cable or the collector), one `pipeline_silent` / `pipeline_resumed` event is
  written instead of one per host. DC01 and LNX-APP01 send a heartbeat every 60 s and are silent after 3 minutes;
  firewalls (syslog only) after 15. Omar's rules (O-03): R-SILENT-01 turns `source_silent` into a security
  alert (through O-05, no automatic action); R-HEALTH-01 turns `pipeline_silent` into a pipeline-health notice,
  kept out of the detection metrics. Settings
  `SILENCE_*` in `.env` (empty = off). State: `SELECT * FROM blue.silence_state;`

The normalizer sends `BLUE_API_KEY` (`.env`) to GRC as `X-TRIAD-Key`. GRC must list the same key; a wrong key (401)
means no fresh profiles, so events get `stale_context: true`.

Try it with the GRC mock (`GRC_BASE_URL=http://mock-grc:8000` for `blue-normalizer`):

```bash
docker compose --profile blue --profile mocks up -d --build
python scripts/lab/send_test_events.py
docker compose logs blue-normalizer      # read=.. normalized=.. unparsed=..
```