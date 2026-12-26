# Blue defense (CNC 411): questions and short answers

Made from the code and the 411 report on `main` (26 Dec). Ask Omar or Hamza to correct anything.
Code is in `services/blue/blue/`.

## 1. What does Blue do, in one sentence?
It collects logs, turns them into one event format, detects attacks, explains each alert, contains the attack with safety checks, and reports the incident to GRC.
**بالعربي:** لوجز، بعدين توحيد، اكتشاف، شرح، احتواء، تقرير.

## 2. Why normalize the logs?
Different devices name the same thing differently. A firewall block and deny both become `deny`; Windows 4625 and SSH "Failed password" both become `logon_failure`. One rule then works for all. A line no parser knows goes to a **dead-letter** table with the reason.
*Code:* `normalize/`

## 3. How are attacks detected?
**Rules** (Sigma-style YAML) in our own engine. Examples: password spraying = 5+ accounts fail from one address in 120 s; also Kerberoasting (RC4 ticket), sudo abuse, cron, ARP spoofing, DNS tunnelling. Rules **cannot see** the exercise run ID, so they don't know it is a test.
*Code:* `detect/engine.py`, `detect/rules/`
**بالعربي:** الاكتشاف بالقواعد، مش بالـ AI.

## 4. Is machine learning used live?
**No.** It is offline evaluation only. Gradient boosting: precision 1.000, recall 0.714 (10 of 14 attack windows, 0 false alarms). Isolation Forest was much worse.

## 5. Why is accuracy a bad metric here?
Most windows are benign: a model that detects nothing scores 0.913. So we use precision and recall.
**بالعربي:** سؤال متوقع جدًا.

## 6. What does the LLM do? Can it block anything?
It writes a short brief for the analyst, using our own ATT&CK notes (**RAG is used here**, not in GRC). Code checks that every cited event, IP and technique exists. If not, code writes the brief. It can only say `likely_attack` or `needs_review`, and the **gate never reads it**.
*Code:* `triage/brief.py`

## 7. What about prompt injection in a log line?
4 of 5 test cases passed. In the failed one the brief repeated the planted words "approved test". The verdict stayed `needs_review`. The damage is limited because the LLM cannot act.
**بالعربي:** اعترف إنه مش مقاوم بالكامل.

## 8. When is an action automatic?
Only `block_ip`, for 30 minutes, when the victim is Tier 3 or 4, the source is in the allowed list, confidence is at least 0.80, and the asset data is fresh.
**Denied:** a never-block target, or no valid explanation. **Everything else** (disable account, isolate host, Tier 1–2, GRC down) needs a human.
*Code:* `gate/policy.py`

## 9. What if the audit log or GRC is down?
Audit write fails: nothing is sent. GRC data stale: the gate asks a human.

## 10. Did containment work?
Firewall block verified in 2.8 s, account disable 5.8 s. Host isolation **failed once** (the check after rollback read a correct answer as an error), was fixed and passed. Blocking the domain controller was denied. FortiGate was **not run**.
**Limit:** a block stops new connections, not open ones; the attacker's session stayed open 98 s.

## 11. What is the virtual patch? Is the bug fixed?
From a Red SQL injection finding, a tool writes one ModSecurity rule and replays the attack: 200 before, 403 after. The code is **not** fixed, so the incident is `contained`, not `remediated`. It is run by hand.
*Code:* `soar/virtual_patch.py`

## 12. How does Blue report to GRC? What about retries?
One incident record per run and asset, with a **fixed event ID**, so a retry is never counted twice.

## 13. What would get past your detection?
Spraying fewer than 5 accounts in 120 s, Kerberoasting with AES tickets, slow DNS tunnelling.

## Never say
- "The AI detects the attacks."
- "The ML model blocks attackers."
- "These results are our precision and recall in real life" (same scripts, rules written for them).
- "FortiGate was tested in the lab."
