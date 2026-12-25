# Demo menu (optional, for live questions)

`services/red/scripts/demo_menu.py` is a convenience tool for the live Q&A. It is **not a new engineering component**:
it has no attack logic of its own, and it **does not change any claim** in the report or the video script.

```bash
python scripts/lab/targets.py up        # start the targets and wait until healthy
python scripts/lab/targets.py status    # must end with 0 failed
python services/red/scripts/demo_menu.py
```

Needs the packages in `services/red/requirements.txt` and `pytest`, the Playwright browser (`playwright install
chromium`, for XSS) and the chatbot model (`python scripts/lab/targets.py pull-model`, first time only).

Type a number to run one attack, `12` to run all of them with a summary table, `0` to leave.

## What it runs

Each choice starts a new Python process that calls the same function, on the same target, as the lab tests
(`test_web_lab.py`, `test_y07_lab.py`, `test_llm_lab.py`, `test_prompt_injection_lab.py`) and
`scripts/repeat_attacks.py`. It does not run `pytest -k`: those tests group several attacks and do not report the
verdict of each one. The scope guard applies to every request.

## Reading the result

- `VERIFIED`, `REJECTED` and `INCONCLUSIVE` are the oracle's own verdicts; the reason is its observed evidence, cut to
  one line. `ERROR` means the check crashed (for example, the lab is down). It is not a verdict.
- Choices 4 and 10 include a **negative control**, and choice 9 is one. A control is expected **not** to verify.
  On Juice Shop, session fixation is `INCONCLUSIVE` because it sets no cookie before login.
- The chatbot checks (11) use a small random model and can fail on a given run. Say so; do not rerun until it looks good.
- The table's time is the check itself, without Python start-up.
- Runs create accounts and baskets in the targets. `python scripts/lab/targets.py reset` gives fresh ones.

Recorded run: [`2026-12-25_demo-menu-run.md`](../evidence/red/2026-12-25_demo-menu-run.md).
