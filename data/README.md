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

- Events with source `web_proxy` (no HTTP feature) and `other` (silence monitor) make no window.
- The labelling rule is in `DATASHEET_blue_windows.md`.
