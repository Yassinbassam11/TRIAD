# Red defense (CNC 418): questions and short answers

Made from the code and the 418 report on `main` (26 Dec). Ask Yassin to correct anything.
Code is in `services/red/red/`.

## 1. What is the Red agent, in one sentence?
It attacks only our own lab targets (Juice Shop, crAPI, DVWA, our chatbot) and reports **only what it can prove**.
**بالعربي:** بيهاجم اللاب بتاعنا بس، ومبيبلغش غير عن اللي أثبته.

## 2. What does the AI do, and what can it not do?
The planner model only **picks the next action and target** from lists built in code. Code checks the choice again and refuses anything else. It never sets the verdict.
*Code:* `planner/planner.py` (`_decide`), `planner/actions.py`
**بالعربي:** الموديل بيختار بس، مبيحكمش إن الهجوم نجح.

## 3. How do you know a finding is real?
An engine only builds a *candidate*. A deterministic **oracle** judges evidence it collected itself. The **export gate** lets only `VERIFIED` out.
*Code:* `verify/oracle.py`, `verify/export_gate.py`, `verify/oracles/`

## 4. Give examples of oracles.
XSS: the payload runs in a headless browser and calls our listener. SSRF: our listener gets a hit. BOLA: the **victim's marker** appears in the attacker's response, not just status 200. Prompt leak: an exact match of a planted secret word (canary).

## 5. What stops Red from attacking something outside the lab?
A **hard-coded allowlist** in `scope.py`: 127.0.0.1, 10.10.10.0/24, 10.10.20.0/24, 172.30.0.0/24. Never read from config or the model. Checked before every request, including each redirect. It connects to the checked IP, so the name is not looked up again.

## 6. Can I bypass it with `2130706433`, `user@host`, or a DNS name?
No. Numeric forms that are not normal IPv4 are refused, credentials in the URL are refused, and a name is refused if **any** of its addresses is outside the list. IPv6 is refused.
**بالعربي:** ممكن يطلبوا تجرب ده لايف.

## 7. Explain the attack chain.
Three steps on crAPI: (1) a forged `alg: none` token is accepted, (2) read another user's vehicle location (BOLA), (3) read the management user list as a normal user. Each step runs only if the one before was verified.
**Be honest:** the forged token is **not passed** into step 2. The steps are linked by gating and one story.

## 8. How do you stop loops and too many requests?
Step budget, requests-per-second limit, and no exact repeat of an attempt.
**Known bug:** refused or repeated proposals don't use up the budget, so without a step limit the planner kept calling the model (over 65 calls in under a minute).

## 9. What if a WAF blocks you?
On 403 or 429 it switches strategy: wait, change letter case, percent-encode. **Unit tested only**, not used in a real run.

## 10. Did it work on a target it wasn't built for?
On DVWA: clickjacking, session and XSS verified. CORS and SQL injection correctly rejected. SSRF not applicable. Some engines needed changes (made configurable), so don't say "all unmodified".

## 11. How reliable is it?
Repeat runs: 60/60 positive runs verified, 20/20 negative controls stayed clean, on **known** targets.

## 12. What are the outputs and costs?
Finding JSON and SARIF 2.1.0, with CWE, STRIDE, ATT&CK and CVSS. Planner: about 336 tokens and 2 seconds per call with `qwen2.5:1.5b`, cost 0. The chain itself makes **no** model calls.

## Never say
- "The AI finds the vulnerabilities."
- "The planner runs every attack" (only five actions are registered).
- "Red runs as an API server" (it is a one-shot job).
- "It was tested against a real WAF."
