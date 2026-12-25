# Model cards (G-10)

One card for each AI component whose code is on `main` (checked at commit `d9e42a0`). Sources: the code,
`data/grc/ai_register.yaml` and `docs/evidence/`. Where nothing was measured, the card says "not measured".

| Card | Component | Type | Measured result | Owner |
|---|---|---|---|---|
| [Red attack planner](red_attack_planner.md) | picks the next lab attack | language model | benchmark and one small run | Red (Yassin) |
| [Obligation extraction](grc_obligation_extraction.md) | obligations from a regulation | language model | quote check and one small run | GRC (Ahmed) |
| [Control mapping](grc_control_mapping.md) | obligation to control links | language model | gold set (PR #213) | GRC (Ahmed) |
| [STRIDE proposals](grc_stride_proposals.md) | threats per asset | language model | `AI-GRC-STRIDE` | GRC (Ahmed) |
| [Standards retrieval](retrieval_embeddings.md) | finds clauses | embedding model | recall@5 | AI (Ganna) |
| [Blue ML detectors](ml_detectors.md) | flags log windows | two ML models | test set (new value in PR #212) | AI (Ganna) |
| [HorusMart Assistant](horusmart_assistant.md) | customer chatbot, lab target | language model | attack results only | HorusMart AI Lead |

No card for **Blue alert triage** (`AI-BLUE-TRIAGE`): the triage worker (O-04) is not on `main`. Add its card when it
is merged.

The rules, the policy gate, the optimizer and the SOAR actions are ordinary code, not AI, so they have no card.
