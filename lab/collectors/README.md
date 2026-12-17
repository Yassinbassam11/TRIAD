# lab/collectors — Fluent Bit configs (H-05)

Owner: Hamza. Path of every log (D-007): Fluent Bit → `POST /ingest/raw` on blue-api (port 8090) →
`blue.raw_events` (Postgres, schema `blue`) → normalizer (H-06).

| File | Runs on | Sends |
|---|---|---|
| `aggregator/fluent-bit.conf` | services host, `fluent-bit` service in `docker-compose.yml` (profile `blue`) | OPNsense + Suricata syslog (5514), FortiGate syslog (5515) and Cisco ASA syslog (5516), UDP and TCP |
| `windows/fluent-bit.conf` | DC01 | Security and Sysmon event logs |
| `linux/fluent-bit.conf` | LNX-APP01 | `auth.log`, `syslog`, `audit/audit.log` |
| `proxy/fluent-bit.conf` | next to the Red targets proxy, `proxy-forwarder` service (profiles `targets`, `all`) | proxy `access.json` and ModSecurity `modsec.json` (tags `web_proxy.access`, `web_proxy.modsec`) |

## Rules

- **Tag = `<source>.<host>`.** The first part must be a `source` value of
  `contracts/schemas/normalized_event.schema.json`; the API rejects anything else with 422.
- **No parsing in Fluent Bit.** Records are stored as they arrive; the normalizer owns every vendor format.
- **Token:** every request carries `X-Ingest-Token` = `INGEST_TOKEN` from the services host's `.env`. On the lab
  hosts it is an environment variable, never in a file in git.
- **Heartbeat:** the DC01 and LNX-APP01 agents also send `{"triad_heartbeat": "<host>"}` with tag `other.<host>`
  every 60 s. The normalizer drops it; the silence monitor (H-08) uses it to see that the agent is still running.
- **Sender address:** on Docker Desktop (Windows) UDP syslog arrives from the Docker gateway (`172.31.0.1`), not the
  firewall's IP. The normalizer takes the device from the message (OPNsense host name, FortiGate `devname`).

## Run and test on the services host

```bash
docker compose --profile blue up -d --build --wait
python scripts/lab/send_test_events.py     # synthetic syslog + DC01 fixtures, then events per source
```

## Install on the lab hosts (during H-03 / H-05, while the VM is on `setup-nat`)

- **DC01:** Fluent Bit for Windows (zip) into `C:\TRIAD\fluent-bit`, this folder's `windows/fluent-bit.conf` next to
  it, `setx /M INGEST_TOKEN <value>`, then register it as a service:
  `sc.exe create fluent-bit binpath= "C:\TRIAD\fluent-bit\bin\fluent-bit.exe -c C:\TRIAD\fluent-bit\fluent-bit.conf" start= auto`.
- **LNX-APP01:** the `fluent-bit` package from packages.fluentbit.io, `linux/fluent-bit.conf` as
  `/etc/fluent-bit/fluent-bit.conf`, `INGEST_TOKEN=<value>` in `/etc/default/fluent-bit`, `systemctl restart fluent-bit`.
- **OPNsense / FortiGate:** remote syslog to `10.10.99.10` port 5514 / 5515 (`docs/lab/LAB_TOPOLOGY.md` section 3).
  On OPNsense tick **RFC5424** in the remote logging target: the normalizer reads only that format.

- **Cisco ASA (only if an ASAv ever runs, D-008):** `logging host lab-mgmt 10.10.99.10 udp/5516`,
  `logging device-id hostname`, `logging timestamp`, `logging trap informational`. Until then the parser
  (`services/blue/blue/normalize/cisco.py`) is tested on sample lines only and reported as **simulated**.

Measure the agent's CPU and RAM on DC01 for SRS M05-02 (`Get-Process fluent-bit` during an attack run).

## Web proxy logs (Red targets, Y-04)

Red attacks the web targets only through the proxy (nginx + ModSecurity CRS), so its two logs are where Blue sees
them, with the `X-Exercise-Run-ID` and `X-Attack-Stage` headers Red sends (SRS M01-03).

- `proxy-forwarder` starts with the targets (`python scripts/lab/targets.py up` or `docker compose --profile targets up -d`)
  and reads the `proxy-logs` volume read-only. It is on the `platform` network only, never on `lab_targets`.
- `BLUE_INGEST_HOST` in `.env`: `blue-api` when Blue runs in the same Compose project, `10.10.99.10` when the targets
  run on Yassin's laptop and Blue on the services host. `INGEST_TOKEN` must be the services host's value.
- Read positions and unsent chunks are kept in the `proxy-forwarder-state` volume, so restarts lose nothing; lines
  sent twice are dropped by the normalizer.
- Parsing (`services/blue/blue/normalize/web.py`): every access line becomes an `http_request` event on the target
  behind the proxy port (`juice-shop`, `crapi-web`, `assist-llm`). A ModSecurity transaction becomes a `waf_alert`
  (or `deny` when blocked) only when CRS's own inbound anomaly score passed its threshold (rule 949110); the rest is
  counted as `ignored`, not dead-lettered.
