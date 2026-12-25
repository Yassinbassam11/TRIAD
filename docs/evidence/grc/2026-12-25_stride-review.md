# Review of the 39 STRIDE proposals (A-05)

The proposals are the ones in `2026-12-25_stride_real-model-run.md`, numbered in the order of that file (1 to 39).

| Numbers | Assets | Result | How it was decided |
|---|---|---|---|
| 1-16 | AST-SHOP-WEB, AST-MOBILE-API, AST-ASSIST-LLM | all accepted | Ahmed reviewed them, asset by asset |
| 17-20, 22-28, 31-39 | AST-WAF-PROXY, AST-DC01, AST-LNX-APP01, both firewalls | accepted | **Claude recommended; Ahmed confirmed** |
| 21, 29, 30 | AST-WAF-PROXY, AST-LNX-APP01 | rejected | **Claude recommended; Ahmed confirmed** |

**Total: 36 accepted, 3 rejected.**

| Rejected | Reason |
|---|---|
| 21 (denial of service on the web firewall) | Its reason misreads `never_block` as "the firewall never blocks traffic". |
| 29 (denial of service on the Linux server) | Its reason calls a tier 3 asset critical. |
| 30 (information disclosure on the Linux server) | It describes a firewall fault, and its reason misuses `never_block`. |

## Limits

- The decisions were given in the working chat. They were **not** clicked on the Risk register tab, so there are no
  audit-log entries. Accepted threats change no risk score.
- For 17-39 this is a confirmed recommendation, not an independent review. Say so in the report.
- The threats behind 21 and 29 are realistic; only the model's reasons are wrong.
- Claude's observation, not a reviewer decision: no proposal for AST-ASSIST-LLM names prompt injection, so it is missing.
- Many accepted threats are general and would fit most assets. Number 19 was kept although its reason is doubtful.
- This is not an accuracy measure of the model.

## Single points of failure

From `grc/risk/spof.py` on `data/horusmart/assets.yaml` (fixed rules, no model). **All three accepted by Ahmed** on
Claude's recommendation.

| Asset | These also stop |
|---|---|
| AST-WAF-PROXY | AST-SHOP-WEB, AST-MOBILE-API, AST-ASSIST-LLM |
| AST-FW-OPNSENSE | AST-DC01, AST-LNX-APP01 |
| AST-DC01 | AST-LNX-APP01 |

The register records no backups or spares, so every asset that another needs is listed.
