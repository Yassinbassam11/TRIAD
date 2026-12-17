# data/ — Synthetic Data Only

| Path | Content | Owner |
|---|---|---|
| `horusmart/assets.yaml` | Synthetic enterprise assets tied to lab machines (GRC-01) | Ahmed |
| `horusmart/slas/`, `safeguards.yaml` | Synthetic SLAs and safeguard catalogue (GRC-09, GRC-11) | Ahmed, Hamza |
| `standards/*.yaml` | Control IDs, titles, team summaries — **no copyrighted full text** (D-015) | Ganna, Ahmed |
| `regulations/` | Public regulation texts with source URLs (GDPR, NIST, PDPL translation) | Ahmed |
| `datasets/` | Git-ignored labelled telemetry; commit only small samples + checksums | Ganna |

Never place real personal or corporate data here.

## ML windows (G-03)

- Web proxy events: through Docker Desktop the proxy logs the Docker gateway (e.g. `172.17.0.1`) as the client, not
  Kali. The ML windows therefore group `web_proxy` events by the attacked target (`host_id`). `target_hosts` in
  `runs.jsonl` must name it (`juice-shop`, `crapi-web`), or web attacks are labelled benign. All web traffic to a
  target during an attack run is labelled malicious, including normal requests (label noise).
- Events with source `other` (silence monitor) are pipeline health and make no window.
