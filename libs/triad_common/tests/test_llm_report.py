"""Unit tests for the usage summary (G-14, E05-01)."""

import json

import pytest

from triad_common import llm_report
from triad_common.llm_report import cost, load_records, main, percentile, summary

pytestmark = pytest.mark.unit

PRICE = {"per_tokens": 1_000_000,
         "hosted_reference": {"display_name": "Test Model", "input": 2.0, "output": 10.0, "read_on": "2026-01-01",
                              "source_url": "https://example.org/pricing"}}


def record(run_id="R1", module="grc", role="grc", latency=1.0, prompt=1000, output=100, **extra) -> dict:
    return {"kind": "chat", "run_id": run_id, "module": module, "role": role, "model": "local-m", "outcome": "ok",
            "latency_s": latency, "prompt_tokens": prompt, "output_tokens": output, "estimated": False, **extra}


def test_cost_math() -> None:
    assert cost([record(prompt=500_000, output=100_000)], PRICE) == pytest.approx(2.0)  # 0.5*2 + 0.1*10


@pytest.mark.parametrize("ref", [{"input": None, "output": 10.0}, {"input": 2.0, "output": None}, {}])
def test_missing_price_is_na_never_zero(ref) -> None:
    price = {"per_tokens": 1_000_000, "hosted_reference": ref}
    assert cost([record()], price) is None
    text = summary([record()], price, {"R1": ("document", 1)})
    assert text.count("n/a |") == 3  # the run row, the total row and the unit row
    assert "$0" not in text


def test_embeddings_are_not_priced_with_a_chat_model() -> None:
    assert cost([record(kind="embed", role=None)], PRICE) is None


def test_grouping_by_run_module_and_role() -> None:
    rows = summary([record(), record(), record(role="triage", module="blue"), record(run_id="R2"),
                    record(run_id=None)], PRICE).splitlines()
    assert any(r.startswith("| R1 | grc | grc | local-m | 2 | 2000 | 200 |") for r in rows)
    assert any(r.startswith("| R1 | blue | triage | local-m | 1 |") for r in rows)
    assert any(r.startswith("| R2 | grc | grc |") for r in rows)
    assert any(r.startswith("| - | grc | grc |") for r in rows)
    assert any(r.startswith("| **all** |  |  | local-m | 5 | 5000 | 500 |") for r in rows)


def test_percentiles_and_total_latency() -> None:
    values = [float(n) for n in range(1, 21)]
    assert (percentile(values, 50), percentile(values, 95), percentile([], 95)) == (10.0, 19.0, 0.0)
    assert "10.00 / 19.00 / 210.00" in summary([record(latency=v) for v in values], PRICE)


def test_unit_economics_use_only_the_given_count() -> None:
    text = summary([record(), record()], PRICE, {"R1": ("finding", 4), "R9": ("alert", 1)})
    assert "| R1 | finding | 4 | 550 | 0.50 | $0.001500 |" in text  # 2200 tokens, 2 s, $0.006
    assert "| R9 | alert | 1 | n/a | n/a | n/a |" in text
    assert "per unit" not in summary([record()], PRICE)


def test_budget_stops_and_unknown_tokens_are_shown_apart() -> None:
    stop = record(outcome="budget_exceeded", latency=0.0, prompt=None, output=None)
    timeout = record(outcome="timeout", prompt=None, output=None)
    assert "| 1 | 0 | 0 | 1.00 / 1.00 / 1.00 | 0 | 1 | 1 |" in summary([stop, timeout], PRICE)


def test_no_prompt_text_in_the_output(tmp_path, capsys) -> None:
    log = tmp_path / "usage.jsonl"
    leaky = record(run_id="SECRET run text", prompt_text="SECRET", answer="SECRET")
    log.write_text(json.dumps(leaky) + "\nSECRET not json\n[1]\n", encoding="utf-8")
    assert main(["--log", str(log)]) == 0
    out = capsys.readouterr().out
    assert "SECRET" not in out and "2 unreadable line(s) skipped." in out


def test_empty_log_and_missing_log_argument(tmp_path, capsys, monkeypatch) -> None:
    (tmp_path / "empty.jsonl").write_text("", encoding="utf-8")
    assert load_records(tmp_path / "none.jsonl") == ([], 0)
    assert main(["--log", str(tmp_path / "empty.jsonl")]) == 0
    assert "No LLM calls in the log." in capsys.readouterr().out
    monkeypatch.delenv("LLM_USAGE_LOG", raising=False)
    assert main([]) == 2


def two_logs(tmp_path) -> list[str]:
    logs = {"blue.jsonl": record(module="blue", role="triage"), "grc.jsonl": record(prompt=2000)}
    for name, row in logs.items():
        (tmp_path / name).write_text(json.dumps(row) + "\nnot json\n", encoding="utf-8")
    return [str(tmp_path / name) for name in logs]


def test_several_logs_are_combined_and_duplicates_count_once(tmp_path, capsys) -> None:
    blue, grc = two_logs(tmp_path)
    (tmp_path / "copy.jsonl").write_bytes((tmp_path / "grc.jsonl").read_bytes())
    same_again = str(tmp_path / "." / "blue.jsonl")
    assert main(["--log", blue, grc, same_again, "--log", str(tmp_path / "copy.jsonl")]) == 0
    out = capsys.readouterr().out
    assert "| R1 | blue | triage | local-m | 1 | 1000 |" in out
    assert "| R1 | grc | grc | local-m | 1 | 2000 |" in out
    assert "| **all** |  |  | local-m | 2 | 3000 | 200 |" in out
    assert "2 unreadable line(s) skipped." in out


def test_a_missing_file_is_an_error_and_prints_no_report(tmp_path, capsys, monkeypatch) -> None:
    blue, _ = two_logs(tmp_path)
    assert main(["--log", blue, str(tmp_path / "none.jsonl")]) == 2
    captured = capsys.readouterr()
    assert "log file not found" in captured.err and "none.jsonl" in captured.err and not captured.out
    monkeypatch.setenv("LLM_USAGE_LOG", blue)
    assert main([]) == 0
    assert "| **all** |  |  | local-m | 1 |" in capsys.readouterr().out


def test_shipped_price_table_is_complete_or_null() -> None:
    price = json.loads(llm_report.PRICES.read_text(encoding="utf-8"))
    ref = price["hosted_reference"]
    assert ref["source_url"].startswith("https://") and ref["read_on"]
    assert all(ref[k] is None or ref[k] > 0 for k in ("input", "output"))
