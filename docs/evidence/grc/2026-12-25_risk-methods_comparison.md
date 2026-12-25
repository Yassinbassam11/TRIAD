# Risk methods compared on the same HorusMart risks

- Script: `scripts/risk_methods_evidence.py` (same plug-ins as `GET /internal/v1/risks?method=...`)
- Input: `data/horusmart/risks.yaml` (sha256 b5459a961449), 8 scenarios
- Date: 2026-12-25; likelihood = the estimate in `risks.yaml`, without live updates
- Data: **synthetic**. The ratings are GRC estimates for the fictional HorusMart.
- Scales differ, so **scores cannot be compared between methods**: compare the level and the rank.
- CRAMM and MEHARI are **GRC adaptations** with our own scales, not the published ones. EBIOS RM uses the ANSSI level names with our own score rule. See each file in `grc/risk/methods/`.
- OCTAVE Allegro's score uses impact only; likelihood is not part of it.

## Score and level

| risk | ISO 27005 / NIST 800-30 | OCTAVE Allegro | EBIOS RM | CRAMM (adapted) | MEHARI (adapted) |
|---|---|---|---|---|---|
| RSK-SHOP-WEB-001 | 20 Extreme | 33 High | 12 High | 40 High | 4 Very high |
| RSK-MOBILE-API-001 | 16 Extreme | 31 High | 9 High | 32 Medium | 4 Very high |
| RSK-ASSIST-LLM-001 | 9 Medium | 18 Medium | 4 Low | 18 Medium | 2 Medium |
| RSK-WAF-PROXY-001 | 8 High | 28 Medium | 3 Low | 16 Low | 2 Medium |
| RSK-DC01-001 | 15 High | 38 High | 8 Moderate | 30 Medium | 4 Very high |
| RSK-LNX-APP01-001 | 9 Medium | 16 Medium | 4 Low | 18 Medium | 2 Medium |
| RSK-FW-OPNSENSE-001 | 8 High | 28 Medium | 3 Low | 16 Low | 2 Medium |
| RSK-FW-FORTIGATE-001 | 6 Medium | 14 Low | 2 Low | 12 Low | 1 Low |

## Rank (1 = highest; equal scores share a rank)

| risk | ISO 27005 / NIST 800-30 | OCTAVE Allegro | EBIOS RM | CRAMM (adapted) | MEHARI (adapted) |
|---|---|---|---|---|---|
| RSK-SHOP-WEB-001 | 1 | 2 | 1 | 1 | 1 |
| RSK-MOBILE-API-001 | 2 | 3 | 2 | 2 | 1 |
| RSK-ASSIST-LLM-001 | 4 | 6 | 4 | 4 | 4 |
| RSK-WAF-PROXY-001 | 6 | 4 | 6 | 6 | 4 |
| RSK-DC01-001 | 3 | 1 | 3 | 3 | 1 |
| RSK-LNX-APP01-001 | 4 | 7 | 4 | 4 | 4 |
| RSK-FW-OPNSENSE-001 | 6 | 4 | 6 | 6 | 4 |
| RSK-FW-FORTIGATE-001 | 8 | 8 | 8 | 8 | 8 |

## Where the methods agree and differ

- ISO 27005 / NIST 800-30: highest is RSK-SHOP-WEB-001; 6 different scores for 8 risks.
- OCTAVE Allegro: highest is RSK-DC01-001; 7 different scores for 8 risks.
- EBIOS RM: highest is RSK-SHOP-WEB-001; 6 different scores for 8 risks.
- CRAMM (adapted): highest is RSK-SHOP-WEB-001; 6 different scores for 8 risks.
- MEHARI (adapted): highest is RSK-SHOP-WEB-001, RSK-MOBILE-API-001, RSK-DC01-001; 3 different scores for 8 risks.

Largest difference in rank: 3 places, for RSK-LNX-APP01-001.
