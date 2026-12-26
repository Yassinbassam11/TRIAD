# G-11 (part 1): RAG section for the CNC 419 report

Draft by Ganna. Sources: `services/grc/grc/kb/README.md`, `docs/evidence/grc/kb_retrieval_comparison.md`,
`docs/evidence/grc/kb_retrieval_heldout.md`, `data/standards/*.yaml` (counts), `docs/DECISIONS.md`.
Course-report folder: none existed in the repo, so this file lives in `docs/reports/419/`.
Only public text and our own evidence are used. No licensed standard text is copied.

**Before the final PDF: when Yassin approves D-006** (this note is not part of the report text). Then:
- Remove the "Proposed" wording about D-006 and the qwen3 proposal; state qwen3 as the decided model (and then change the code default in `grc/kb/store.py`).
- Update the `.env.example` limit: it no longer names nomic once `EMBEDDING_MODEL` is changed, so rewrite that bullet.
- Re-check the "Honest limits" bullets and the defense answer 1 against the final D-006 text.
`DECISIONS.md` and `.env.example` are not edited here.

---

## 1. Report text (for "Tools, models and frameworks" and "Engineering decisions, Pillar I")

**Pipeline.** Standards are stored as clauses in `data/standards/*.yaml`. Each clause gets an English row for
embedding (`<ref> <title>` plus text). Egypt PDPL clauses also get a separate Arabic row, because English and Arabic
are never joined in one vector. Rows go through a local embedding model (Ollama, called only through
`triad_common.llm`, D-005) and are saved in a numpy index. `retrieve(question, k, standards)` returns the best
clauses with cosine score, reference, text type and source URL. If a clause file changes, the index is stale and
`retrieve()` refuses to run instead of answering from old data. Retrieval is built and tested on its own: the mapping
engine does not call it.

**Licence-safe knowledge base (D-015).** The base holds 335 clauses: GDPR 121, Egypt PDPL 116, NIST SP 800-53 30,
NIST SP 800-30 27, ISO 27001 20, PCI DSS 12 and ISO 42001 9. GDPR and NIST are public texts with source URLs. The
Egypt PDPL has Arabic text from a public law-firm copy and our own unofficial English translation, labelled as such.
For ISO and PCI we store only the ID, the title and our own one-line summary; code checks this rule.

**Embedding model chosen by measurement (D-006).** The first benchmark (22 clauses, 10 queries) picked
`nomic-embed-text`. Our real knowledge base has Arabic, so we compared it with `qwen3-embedding:0.6b` on 14 written
questions (10 English, 4 Arabic) over all 335 clauses. In the top 5, qwen3 found the right clause for 12 of 14
questions and nomic for 10 of 14. On English alone nomic was better (10/10 against 8/10); on Arabic qwen3 found 4/4
and nomic 0/4. Because we used these 14 questions to choose, we then ran 6 new held-out questions once, with no
tuning afterwards. qwen3 found all 6 in the top 5 and 3 of 6 at rank 1; nomic found 3 of 6. Both sets are small: one
question moves a score by 0.07 (14 questions) or 0.17 (6 questions), so the numbers are indicative, not proof. The
model we propose is therefore qwen3 (1024 dimensions). It costs more memory (1.23 GB against 0.34 GB loaded).

**Arabic.** In the held-out set no Arabic question was at rank 1 (ranks 2, 4, 2), and in the first set one English
question was at rank 9 and another at rank 19. So a caller should not read only the first hit; `k=10` would still miss
the question at rank 19. No service calls `retrieve()` yet, and its default is `k=5`.

**The mapping engine does not use retrieval.** `grc/mapping/propose.py` makes one LLM call per obligation. It sends the
system instructions, the obligation (ID, regulation, clause, quoted text), the whole control catalog (27 controls: ID,
name, description) and a JSON schema that allows only those control IDs and three relation names. Deterministic checks
(`check_links`) then accept or refuse each proposal. Using retrieval to narrow the list is a possible later step.

**Honest limits.**
- The index is numpy files, not pgvector. A pgvector sketch exists but is not built.
- `retrieve()` is not in the GRC container yet: the Dockerfile copies only `data/horusmart`.
- ISO 42001: the main-clause IDs and titles were checked against a public preview's table of contents; the three
  Annex A controls are unverified, and summaries could not be checked against the body text.
- The PDPL text comes from a law-firm copy, not checked against the Official Gazette.
- No cross-encoder re-ranking yet, which differs from the wording of D-013.
- qwen3 is a proposal: D-006 and `.env.example` still say nomic, the code default is still `nomic-embed-text` (qwen3 only through `EMBEDDING_MODEL`), and D-005, D-006, D-013 and D-015 are
  marked "Proposed" in `DECISIONS.md`.
- Current gaps: with qwen3, Q04 (GDPR Art. 28(3)) was at rank 19 and Q05 (NIST AC-2) at rank 9.

---

## 2. Table for the report

Strict scoring (only the primary clause counts). Search over all 335 clauses, no standard filter.

| Question set | Index | recall@1 | recall@5 | recall@10 | MRR |
|---|---|---|---|---|---|
| 14 questions (used to choose) | nomic-embed-text | 0.43 | 0.71 | 0.71 | 0.555 |
| 14 questions (used to choose) | nomic-embed-text + prefix | 0.36 | 0.71 | 0.79 | 0.524 |
| 14 questions (used to choose) | **qwen3-embedding:0.6b** | 0.50 | 0.86 | 0.93 | 0.649 |
| 6 held-out (run once) | nomic-embed-text | 0.50 | 0.50 | 0.50 | 0.508 |
| 6 held-out (run once) | nomic-embed-text + prefix | 0.50 | 0.50 | 0.50 | 0.510 |
| 6 held-out (run once) | **qwen3-embedding:0.6b** | 0.50 | 1.00 | 1.00 | 0.708 |

Caption: Small sets, indicative only. The 14 questions were used to choose the model; the 6 were not, and are now
seen. N02 (held-out) is probably easy because its wording is close to our own ISO 42001 summary.
Source: `docs/evidence/grc/kb_retrieval_comparison.md` and `kb_retrieval_heldout.md`.

---

## 3. Demo narration (about 40 seconds)

"This is the standards knowledge base: 335 clauses from GDPR, the Egypt law, NIST, ISO and PCI. For ISO and PCI we keep only IDs, titles and our own summaries, so no licensed text is stored.

I ask: how long do we have to tell the regulator about a data leak? The system returns the best clauses, each with a score and a source link. The top result is the GDPR notification article.

With the qwen3 model Arabic works too, but the right article is not always first. Uploading an unseen regulation and mapping it to controls is done by Ahmed's mapping engine (A-03, A-04); it does not use this retrieval yet."

(Before recording, check that the top result for the leak question is really GDPR Art. 33(1) on the demo machine. In the
14-question set this question, Q01, was at rank 1 with qwen3. Do not say it in the video if the live run differs.)

---

## 4. Likely oral-defense questions

1. **Why do you propose qwen3, when D-006 chose nomic?**
   The Arabic questions. In the top 5, nomic found 0 of 4 Arabic questions and qwen3 found 4 of 4. On the 6 held-out
   questions, qwen3 found 6 of 6 in the top 5 and nomic 3 of 6. It is still a proposal that Yassin must approve.

2. **What did qwen3 cost you?**
   English: 8 of 10 in the top 5 against 10 of 10 for nomic. Memory: 1.23 GB against 0.34 GB. The vector size grows
   from 768 to 1024, so any pgvector column must be `vector(1024)`.

3. **Are 14 and 6 questions enough?**
   No. One question moves the score by 0.07 on the 14 and by 0.17 on the 6. We call the results indicative. We also
   say the 14 were used to choose the model, which is why we ran 6 held-out questions once and tuned nothing after.

4. **Is the held-out result a fair test?**
   Mostly, with a warning: N02 is probably easy, and the 6 questions are now seen, so they cannot judge a later change.

5. **Why does Arabic never rank 1 in the held-out set?**
   recall@1 is 0 of 3 for Arabic; MRR is 0.417 and all three are in the top 5. We do not know the exact cause. A
   person using retrieval should read more than the first hit. The mapping engine does not depend on it.

6. **Which questions still fail?**
   With qwen3, Q04 (GDPR Art. 28(3)) is at rank 19 and Q05 (NIST AC-2) at rank 9, so they miss the top 5. recall@10
   on the 14 questions is 0.93 (13/14), recall@5 is 0.86 (12/14).

7. **How is the knowledge base licence-safe, and how do you prove it?**
   For ISO 27001 (20), ISO 42001 (9) and PCI DSS (12) we store the ID, title and our own summary, with
   `text_type: summary`; code checks the licence rules (D-015). GDPR, NIST and the PDPL are public texts with source URLs.

8. **What is not finished?**
   The index is numpy, not pgvector; `retrieve()` is not in the GRC container; there is no re-ranker (D-013 text
   differs); the mapping engine does not call `retrieve()`; the PDPL copy is from a law firm; ISO 42001 Annex A titles are unverified.
