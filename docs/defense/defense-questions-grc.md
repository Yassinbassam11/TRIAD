# GRC defense: questions and short answers

Read the answer, close the file, then say it in your own words. **بالعربي** is only to help you understand.

## 1. What stops the model from inventing a rule?
The model reads one clause at a time and gives a quote with each obligation. Code checks the quote is in that clause **word for word**. If not, it is refused and kept with the reason. Saudi law: 71 kept, 5 refused. It does **not** prove the model understood the rule. **We do not use RAG here.**
*Code:* `services/grc/grc/ingest/obligations.py`
**بالعربي:** الكود بيتأكد إن الجملة موجودة في القانون بالنص.

## 2. "45 obligations met": is the company compliant?
No. "Met" means the model linked the duty to a control we list as implemented, and the link passed the checks. Nobody reviewed the links, no evidence was checked, and the data is synthetic. One general policy control took 46 of the 193 links.
**بالعربي:** ده draft للمراجعة، مش إثبات.

## 3. A verified finding arrives, then "contained". What happens?
Verified: inherent and residual likelihood go to **5** (mobile API: score 16 to 20). Contained: only residual goes back to 4. Remediated: residual goes to 1. Impact never changes. Events are ordered by when they **happened**, not when they arrived.
**بالعربي:** contained مش معناها fixed.

## 4. What are the two BIA rules?
**RTO + WRT ≤ MTD**, and **backup interval ≤ RPO**, checked separately. What-if mobile API: 240 + 120 = 360 ≤ 480 passes; backup every 120 min with RPO 60 fails. The real register of 8 assets passes both.
**بالعربي:** لازم تقول إن الفشل ده what-if.

## 5. Can you approve your own proposal? What if the audit log is down?
No: GRC refuses it (403). The console writes the audit entry **before** sending the action, so if the log is down, nothing happens. Limit: roles are not authenticated; anyone with the GRC key can claim a role.

## 6. How does the optimizer choose, and do you trust it?
Exact **dynamic programming**: at most **one safeguard per risk**, maximum risk reduction within the budget. Tested against brute force. The maths is exact but the **costs and effects are made up by the team**, so it is a recommendation only. 200,000 EGP gives 29 risk points.
**بالعربي:** الحساب صح، بس الأرقام افتراضية.

## 7. How do you find conflicts between laws?
The code does **not** find them. We list 5 candidate article pairs; the CISO reads both quotes and decides. One is a real conflict: sending data abroad, GDPR Art. 45 against Egypt's law Art. 14. One is "not sure", three are undecided.
**بالعربي:** الإنسان هو اللي بيقرر.

## 8. What if the same event arrives twice, or a broken one?
Each event has an event ID. A repeat returns `duplicate` and changes nothing. Input is validated against the contract, and a bad payload is rejected. Red and Blue use separate keys.

## 9. How good is the model? How do you know?
Weak. Gold set of 20 synthetic pairs: expected link found **10 of 15**, right relation type **2 of those 10**. That is why code checks and a person decides. Model: `qwen3.5:4b`, local, so no data leaves the machine.

## 10. What if someone hides instructions inside an uploaded law?
The model can only propose, in a fixed JSON format. It cannot change a score, approve anything or act. A quote must exist in the text. A bad proposal can still pass the quote check, so a person reviews the links.

## 11. What is lost if GRC restarts?
With PostgreSQL, events, regulations, mapping runs and treatments are kept. **Conflict decisions and STRIDE proposals are lost.** An upload or mapping cut off by a restart is marked failed.

## 12. Why five risk methods? Do they agree?
Different organisations use different methods; all five read the same 8 scenarios. Four put the shop SQL injection at the top or tied; OCTAVE Allegro ignores likelihood and puts the domain controller first. CRAMM and MEHARI are our adaptations.

## Never say
- "We use RAG for the mapping."
- "Met means compliant."
- "It was a real lab attack" (our demo events are synthetic).
- "The model decides."

The panel asks about **all three courses**. Ask Yassin, Omar and Hamza for one page each.
