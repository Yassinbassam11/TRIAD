# CNC 419 video script (target 4:45, limit 5:00)

Timings follow `docs/DELIVERABLES.md` section 3. Record each part separately and join them.

| Time | On screen | Say |
|---|---|---|
| 0:00–0:30 | Architecture diagram, then the Assets and BIA tab | "TRIAD's GRC platform is the governance hub. It holds the asset register and publishes asset profiles that the Red and Blue systems read. The AI proposes; fixed code and a person decide." |
| 0:30–1:10 | Regulations tab: open "Upload a regulation", type code UPLOADDEMO, pick the Saudi PDF, press "Upload and read". Cut. Then type SAPDPL below | "I upload a law that was not used to build the system. Reading it takes a long time, so this one I processed earlier. It split the law into 43 clauses and kept 71 duties. A duty is kept only if its quote is in the law word for word. Five were refused." |
| 1:10–1:50 | Mapping view and gaps, then the Conflicts tab | "Each duty is linked to company controls. These links are proposals that a person still has to review, so 'met' is not proof of compliance. For conflicts, a person reads both quotes. I marked sending data abroad, GDPR against Egypt's law, as a real conflict." |
| 1:50–2:15 | Risk register: switch the method | "The same eight scenarios under five risk methods, each showing its working." |
| 2:15–2:40 | Optimizer tab: move the budget | "Given a budget, it picks the controls that reduce the most risk. The costs are estimates." |
| 2:40–3:30 | Assets and BIA with the what-if data, then Sign-off queue | "Two separate rules: recovery time plus work recovery must fit the maximum downtime, and backups must meet the recovery point. This what-if data is synthetic. No treatment happens without a CISO signature, and nobody signs their own proposal." |
| 3:30–4:30 | Send the finding and the incident; risk history; After-action review | "A verified attack raises the risk. Containment lowers what is left, but the weakness is still there. The review compares detection and containment times with our targets." |
| 4:30–4:45 | Summary slide | "Limits: one local model, links not yet reviewed, and these events are demo data, not a lab attack." |

## Before recording

- The recording setup must be running (GRC with the saved results, and the console). The PDF is in Documents\triad-saudi-run.
- Upload as UPLOADDEMO, never as SAPDPL: that would replace the finished results. Restart GRC after a rehearsal upload.
- Do not show a full page of the law. A few short quotes on screen are enough.
- If a lab run exists by then, use it and drop "demo data" from the last line.
- If the 20 links are reviewed, replace "still has to review" with the real result.
- Do not say the mapping uses RAG retrieval. It does not.
