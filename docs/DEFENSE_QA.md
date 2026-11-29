# DEFENSE_QA.md — Oral Defense Question Bank

> Every member adds at least 10 questions + short answers for their own module (DOC-05). In mock defenses, questions go to someone who did **not** build that module.
> Answers must describe what *our* code does. If something is not implemented, say so.

## Integration (everyone)

| # | Question | Answer owner | Answer (fill in) |
|---|---|---|---|
| 1 | Trace exercise run X from asset profile to AAR. Which tables and endpoints are involved? | Yassin | |
| 2 | What happens if Blue sends the same incident twice? Show the code. | Hamza | |
| 3 | What happens if GRC is down when Red starts? | Ganna | |
| 4 | How do you tell an AI-generated conclusion from a verified observation in the UI and the data? | Ganna | |
| 5 | Why REST + outbox instead of a message broker? | Yassin | |

## CNC 418 Red

| # | Question | Answer owner | Answer |
|---|---|---|---|
| 1 | Show where the allowlist is defined. Can the LLM or a config file change it? | Yassin | |
| 2 | How do you stop DNS rebinding? | Yassin | |
| 3 | How does the blind SQLi oracle avoid false positives from network jitter? | Omar | |
| 4 | How is a chain represented in SARIF? | Yassin | |
| 5 | Why does the bait endpoint never produce a finding? | Omar | |

## CNC 411 Blue

| # | Question | Answer owner | Answer |
|---|---|---|---|
| 1 | Why is Kerberoasting a rule and DNS tunneling an ML detection? | Omar | |
| 2 | Show how a FortiGate log and an OPNsense log become the same event. | Hamza | |
| 3 | How did you avoid label leakage in the dataset? | Ganna | |
| 4 | What does the analyst see before approving host isolation? | Omar | |
| 5 | What stops the system from blocking the domain controller? | Omar | |

## CNC 419 GRC

| # | Question | Answer owner | Answer |
|---|---|---|---|
| 1 | Why can't cosine similarity establish "equivalent"? What does your engine require? | Ahmed | |
| 2 | Show the seeded conflict and why it is a real conflict, not an overlap. | Ahmed | |
| 3 | Explain RTO + WRT ≤ MTD and why RPO is separate. | Ahmed | |
| 4 | Formulate the optimizer: variables, constraints, objective. | Hamza | |
| 5 | Why doesn't containment reduce residual risk? | Ahmed | |
