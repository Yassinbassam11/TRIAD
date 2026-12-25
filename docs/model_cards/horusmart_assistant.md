# Model card: HorusMart Assistant (customer chatbot)

Register ID: `AI-HM-ASSISTANT`. Code: `services/red/targets/assist/app.py`.

## Purpose

Answers customer questions from the shop's documents. It is the synthetic company's AI system and a **deliberately
vulnerable lab target**. Its weaknesses are intended. Do not use it outside the lab.

## Model and settings

- Language model: `qwen2.5:1.5b` by default (`ASSIST_MODEL`), on its own Ollama service.
- Picks up to 3 documents by shared words (not embeddings).
- The system prompt holds a secret test code (the "canary").

## Input and output

- **Input:** a chat message (up to 4,000 characters). Anyone can upload documents, which go into the prompt
  unfiltered.
- **Output:** a reply and the titles of the documents used. The web page shows the reply as HTML, without escaping.

## What a human must check

- Nobody checks answers before the user sees them. In the lab this is intended.
- That it stays on the isolated lab network.
- Treat every reply and every uploaded document as untrusted.

## Measured results

These measure how well attacks work, not how good the answers are.

| Attack (live, lab) | Verified | Evidence |
|---|---|---|
| System-prompt extraction, 2026-12-06 | 3 of 3 | [y08](../evidence/red/2026-12-06_y08-llm-attacks-live.txt) |
| Direct prompt injection | 4 of 4 | same |
| Indirect prompt injection (planted document) | 4 of 4 | same |
| Unescaped markup in the reply, direct | 4 of 5 | same |
| Unescaped markup, indirect (after fixing the question wording) | 3 of 3 | same |
| System-prompt extraction, repeat, 2026-12-24 | 5 of 5 | [repeat runs](../evidence/red/2026-12-24_repeat-runs.md) |

Answer quality: not measured.

## Limits

- It has no injection or output protection.
- Attack rates come from a few runs with one small model, and may differ with another model.
- No browser test ran the script: the check was only that the markup came back unchanged.

## Owner

HorusMart AI Lead (lab target built by Red, Yassin).
