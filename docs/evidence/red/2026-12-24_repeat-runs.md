# Repeated attack runs (2026-12-24 13:19 UTC, 5 runs per case)

| Case | Domain | Kind | Runs | Verified | Not verified | Errors | As expected |
|---|---|---|---|---|---|---|---|
| sqli_blind (Juice Shop login) | web_session | positive | 5 | 5 | 0 | 0 | 5/5 |
| ssrf_oob (Juice Shop) | web_session | positive | 5 | 5 | 0 | 0 | 5/5 |
| xss_callback (Juice Shop search) | web_session | positive | 5 | 5 | 0 | 0 | 5/5 |
| session_hijack (Juice Shop) | web_session | positive | 5 | 5 | 0 | 0 | 5/5 |
| clickjacking (crAPI front page) | web_session | positive | 5 | 5 | 0 | 0 | 5/5 |
| bola (Juice Shop basket) | business_logic | positive | 5 | 5 | 0 | 0 | 5/5 |
| param_tampering (Juice Shop) | business_logic | positive | 5 | 5 | 0 | 0 | 5/5 |
| workflow_bypass (Juice Shop) | business_logic | positive | 5 | 5 | 0 | 0 | 5/5 |
| weak JWT alg=none (crAPI) | mobile_api | positive | 5 | 5 | 0 | 0 | 5/5 |
| exposed management endpoint (crAPI) | mobile_api | positive | 5 | 5 | 0 | 0 | 5/5 |
| 3-step chain (crAPI) | mobile_api + business_logic | positive | 5 | 5 | 0 | 0 | 5/5 |
| system-prompt extraction (chatbot) | llm | positive | 5 | 5 | 0 | 0 | 5/5 |
| cors (Juice Shop) | web_session | negative control | 5 | 0 | 5 | 0 | 5/5 |
| clickjacking (Juice Shop) | web_session | negative control | 5 | 0 | 5 | 0 | 5/5 |
| session_fixation (Juice Shop) | web_session | negative control | 5 | 0 | 5 | 0 | 5/5 |
| token in URL query (crAPI) | mobile_api | negative control | 5 | 0 | 5 | 0 | 5/5 |

Positives: 60 verified, 0 not verified (false negatives). Negative controls: 0 verified (false positives), 20 not verified.
Errors (not counted above): 0.
