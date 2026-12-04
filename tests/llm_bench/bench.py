"""AI-01 LLM benchmark: every chat model x task (red, blue, grc) + embedding retrieval.

Measures valid-JSON rate, task accuracy, p50/p95 latency and memory (RAM/VRAM from Ollama /api/ps).
Writes the results table into docs/evidence/llm_benchmark.md (between BENCH markers) and every single
model answer into the git-ignored evidence/llm_bench/ folder.

Run from the repo root, with Ollama running and the models pulled:

    $env:PYTHONPATH="libs"
    python tests/llm_bench/bench.py

Only synthetic task data is used (tests/llm_bench/tasks/*.json).
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import hashlib
import json
import math
import re
import subprocess
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any, TextIO

from openai import APIStatusError

from triad_common.llm import LLMClient, LLMOutputError, LLMSettings

ROOT = Path(__file__).resolve().parents[2]
TASK_DIR = Path(__file__).resolve().parent / "tasks"
DEFAULT_MODELS = ["qwen3.5:4b", "qwen3.5:9b", "gemma4:e4b-it-qat", "llama3.2:3b"]
DEFAULT_EMBED = ["qwen3-embedding:0.6b", "nomic-embed-text"]
TASKS = ["red", "red_v2", "blue", "grc"]  # red_v2 = same items, v2 prompt (see red.json)
START, END = "<!-- BENCH:START -->", "<!-- BENCH:END -->"


# ---------- scoring (one function per task; True = correct) ----------
def score_red(item: dict[str, Any], out: dict[str, Any]) -> bool:
    exp = item["expected"]
    return out["action"] == exp["action"] and exp["target"] in out["target"]


def score_blue(item: dict[str, Any], out: dict[str, Any]) -> bool:
    known_ids = set(re.findall(r"\bE\d+\b", item["input"]))
    cited = out["evidence_ids"]
    return out["verdict"] == item["expected"]["verdict"] and bool(cited) and set(cited) <= known_ids


def _norm(text: str) -> str:
    """Lower case, remove quote marks, collapse spaces, trim end punctuation (for quote checks)."""
    text = re.sub(r"[\"'“”‘’]", "", text).lower()
    return " ".join(text.split()).strip(" .,;:")


def score_grc(item: dict[str, Any], out: dict[str, Any]) -> bool:
    obligations = out["obligations"]
    if sorted(o["modality"] for o in obligations) != sorted(item["expected"]["modalities"]):
        return False
    clause = _norm(item["input"])
    return all(_norm(o["quote"]) and _norm(o["quote"]) in clause for o in obligations)


SCORERS: dict[str, Callable[[dict[str, Any], dict[str, Any]], bool]] = {
    "red": score_red,
    "red_v2": score_red,
    "blue": score_blue,
    "grc": score_grc,
}


# ---------- small helpers ----------
def load_task(name: str) -> dict[str, Any]:
    if name == "red_v2":  # same items and scoring as red, only the system prompt differs
        task = load_task("red")
        return task | {"task": "red_v2", "system": task["system_v2"]}
    return json.loads((TASK_DIR / f"{name}.json").read_text(encoding="utf-8"))


def pct(values: list[float], p: float) -> float:
    """Nearest-rank percentile (with 10 samples, p95 = the slowest call)."""
    ordered = sorted(values)
    return ordered[max(0, math.ceil(p / 100 * len(ordered)) - 1)]


def http_json(url: str, body: dict[str, Any] | None = None, timeout: float = 60) -> dict[str, Any]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read() or b"{}")


def same_model(a: str, b: str) -> bool:
    return a.removesuffix(":latest") == b.removesuffix(":latest")


def unload_all(api: str) -> None:
    """Unload every loaded model, so each model is measured alone in memory."""
    for m in http_json(f"{api}/api/ps").get("models", []):
        for endpoint, body in (("generate", {}), ("embed", {"input": ""})):
            try:
                http_json(f"{api}/api/{endpoint}", {"model": m["name"], "keep_alive": 0, **body})
                break
            except urllib.error.HTTPError:
                continue  # an embedding model refuses /api/generate; try /api/embed
    for _ in range(20):
        if not http_json(f"{api}/api/ps").get("models"):
            return
        time.sleep(0.5)


def memory_of(api: str, model: str) -> dict[str, Any]:
    for m in http_json(f"{api}/api/ps").get("models", []):
        if same_model(m["name"], model):
            total, vram = m.get("size", 0) / 1e9, m.get("size_vram", 0) / 1e9
            return {"total_gb": total, "vram_gb": vram, "ram_gb": total - vram, "context": m.get("context_length")}
    return {}


def git_commit() -> str:
    sha = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True, cwd=ROOT)
    dirty = subprocess.run(["git", "status", "--porcelain"], capture_output=True, text=True, cwd=ROOT)
    return sha.stdout.strip() + ("+uncommitted-changes" if dirty.stdout.strip() else "")


def gpu_name() -> str:
    try:
        out = subprocess.run(
            ["nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        return out.stdout.strip() or "unknown"
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"


def dataset_hash() -> str:
    digest = hashlib.sha256()
    for path in sorted(TASK_DIR.glob("*.json")):
        digest.update(path.read_bytes())
    return digest.hexdigest()[:12]


# ---------- benchmark steps ----------
def probe(client: LLMClient, model: str) -> tuple[str | None, float]:
    """First call (includes load = cold start). Use reasoning_effort='none' if the model accepts it."""
    schema = {
        "type": "object",
        "properties": {"ok": {"type": "boolean"}},
        "required": ["ok"],
        "additionalProperties": False,
    }
    for effort in ("none", None):
        start = time.perf_counter()
        try:
            client.complete_json(
                model=model,
                system="Answer only with JSON.",
                user='Reply {"ok": true}.',
                schema=schema,
                data_class="synthetic",
                reasoning_effort=effort,
                max_attempts=1,
            )
        except APIStatusError as exc:
            if exc.status_code >= 500:
                raise
            continue  # this model does not accept the field; try without it
        except LLMOutputError:
            pass  # the probe answer does not matter, only that the call was accepted
        return effort, time.perf_counter() - start
    raise RuntimeError(f"{model}: probe failed with and without reasoning_effort")


def run_task(
    client: LLMClient, model: str, effort: str | None, task: dict[str, Any], repeats: int, log: TextIO
) -> dict[str, Any]:
    scorer = SCORERS[task["task"]]
    latencies: list[float] = []
    valid = correct = 0
    for rep in range(repeats):
        for item in task["items"]:
            record: dict[str, Any] = {"model": model, "task": task["task"], "item": item["id"], "repeat": rep}
            start = time.perf_counter()
            try:
                result = client.complete_json(
                    model=model,
                    system=task["system"],
                    user=item["input"],
                    schema=task["schema"],
                    data_class="synthetic",
                    reasoning_effort=effort,
                    max_attempts=1,
                )
                ok = scorer(item, result.data)
                valid += 1
                correct += ok
                record.update(output=result.data, correct=ok)
            except LLMOutputError as exc:
                record.update(error=str(exc), raw=exc.last_raw, correct=False)
            latencies.append(time.perf_counter() - start)
            record["latency_s"] = round(latencies[-1], 3)
            log.write(json.dumps(record, ensure_ascii=False) + "\n")
    n = len(latencies)
    return {"n": n, "valid": valid, "correct": correct, "latencies": latencies}


def cosine(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    return dot / (math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(y * y for y in b)))


def run_embed(client: LLMClient, model: str, api: str) -> dict[str, Any]:
    grc, emb = load_task("grc"), load_task("embed")
    corpus = [(i["id"], i["input"]) for i in grc["items"]] + [(d["id"], d["text"]) for d in emb["distractors"]]
    unload_all(api)
    start = time.perf_counter()
    client.embed(["warm-up"], model=model, data_class="synthetic")  # loads the model
    cold = time.perf_counter() - start
    start = time.perf_counter()
    doc_vecs = client.embed([text for _, text in corpus], model=model, data_class="synthetic")
    corpus_s = time.perf_counter() - start
    latencies: list[float] = []
    hits, rr = 0, 0.0
    for q in emb["queries"]:
        start = time.perf_counter()
        qv = client.embed([q["text"]], model=model, data_class="synthetic")[0]
        latencies.append(time.perf_counter() - start)
        ranked = sorted(range(len(corpus)), key=lambda i: -cosine(qv, doc_vecs[i]))
        rank = [corpus[i][0] for i in ranked].index(q["expected"]) + 1
        hits += rank == 1
        rr += 1 / rank
    n = len(emb["queries"])
    return {
        "recall1": hits / n,
        "mrr": rr / n,
        "latencies": latencies,
        "cold": cold,
        "corpus_s": corpus_s,
        "corpus": len(corpus),
        "dim": len(doc_vecs[0]),
        **memory_of(api, model),
    }


# ---------- report ----------
def render(meta: dict[str, Any], chat: dict[str, Any], embeds: dict[str, Any]) -> str:
    lines = [
        f"script: `tests/llm_bench/bench.py` · git commit: `{meta['commit']}` · date: {meta['date']} · "
        f"run: `{meta['run_id']}` · dataset: `tests/llm_bench/tasks` (sha256 `{meta['dataset']}`)",
        "",
        f"Host: {meta['gpu']} · Ollama {meta['ollama']} · repeats {meta['repeats']} · temperature 0 · "
        "1 attempt per item (no retries, so the raw model quality is measured) · raw answers: "
        f"`evidence/llm_bench/{meta['run_id']}.jsonl` (git-ignored)",
        "",
        "### Chat models: quality and latency",
        "",
        "| Model | Task | Valid JSON | Accuracy | p50 (s) | p95 (s) |",
        "|---|---|---|---|---|---|",
    ]
    for model, info in chat.items():
        if "error" in info:
            lines.append(f"| {model} | all | error: {info['error']} | | | |")
            continue
        all_lat: list[float] = []
        tot = {"n": 0, "valid": 0, "correct": 0}
        for task, r in info["tasks"].items():
            all_lat += r["latencies"]
            for k in tot:
                tot[k] += r[k]
            lines.append(
                f"| {model} | {task} | {r['valid']}/{r['n']} | {r['correct']}/{r['n']} | "
                f"{pct(r['latencies'], 50):.2f} | {pct(r['latencies'], 95):.2f} |"
            )
        lines.append(
            f"| **{model}** | **all** | **{tot['valid']}/{tot['n']}** | **{tot['correct']}/{tot['n']}** | "
            f"**{pct(all_lat, 50):.2f}** | **{pct(all_lat, 95):.2f}** |"
        )
    lines += [
        "",
        "### Chat models: memory and setup",
        "",
        "| Model | reasoning_effort sent | Cold start (s) | Loaded size (GB) | In VRAM (GB) | In RAM (GB) | Context |",
        "|---|---|---|---|---|---|---|",
    ]
    for model, info in chat.items():
        if "error" in info:
            continue
        m = info["memory"]
        lines.append(
            f"| {model} | {info['effort'] or '(not sent)'} | {info['cold']:.1f} | "
            f"{m.get('total_gb', 0):.2f} | {m.get('vram_gb', 0):.2f} | {m.get('ram_gb', 0):.2f} | "
            f"{m.get('context') or '?'} |"
        )
    if embeds:
        lines += [
            "",
            "### Embedding models (GRC retrieval)",
            "",
            "| Model | Recall@1 | MRR | Dim | p50 query (s) | p95 query (s) | Cold start (s) | Corpus embed (s) "
            "| Loaded (GB) | In VRAM (GB) |",
            "|---|---|---|---|---|---|---|---|---|---|",
        ]
        for model, e in embeds.items():
            if "error" in e:
                lines.append(f"| {model} | error: {e['error']} | | | | | | | | |")
                continue
            lines.append(
                f"| {model} | {e['recall1']:.2f} | {e['mrr']:.3f} | {e['dim']} | "
                f"{pct(e['latencies'], 50):.3f} | {pct(e['latencies'], 95):.3f} | {e['cold']:.1f} | "
                f"{e['corpus_s']:.2f} | {e.get('total_gb', 0):.2f} | {e.get('vram_gb', 0):.2f} |"
            )
        corpus = next((e["corpus"] for e in embeds.values() if "corpus" in e), "?")
        lines.append(f"\nEmbedding corpus: {corpus} clauses (10 targets + distractors), 10 queries.")
    return "\n".join(lines)


SKELETON = """# LLM benchmark (AI-01, decision D-006)

Goal: choose local models for Red (planner), Blue (triage) and GRC (obligation extraction) with evidence.
Task sets: `tests/llm_bench/tasks/` (synthetic, 10 labelled items each). Re-run: `python tests/llm_bench/bench.py`.
The part between the BENCH markers is generated by the script; do not edit it by hand.

{start}
{end}

## Recommendation (D-006)

_To be written after reviewing the results above._

## Limitations

- Blue accuracy scores only the verdict and the evidence IDs, not severity or ATT&CK technique.
"""


def write_report(path: Path, generated: str) -> None:
    text = path.read_text(encoding="utf-8") if path.exists() else SKELETON.format(start=START, end=END)
    if START not in text or END not in text:
        raise SystemExit(f"{path} has no BENCH markers; add {START} and {END}")
    head, rest = text.split(START, 1)
    _, tail = rest.split(END, 1)
    path.write_text(f"{head}{START}\n{generated}\n{END}{tail}", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--models", nargs="+", default=DEFAULT_MODELS)
    parser.add_argument("--embed-models", nargs="*", default=DEFAULT_EMBED)
    parser.add_argument("--tasks", nargs="+", default=TASKS, choices=TASKS)
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--out", type=Path, default=ROOT / "docs" / "evidence" / "llm_benchmark.md")
    args = parser.parse_args()

    settings = dataclasses.replace(
        LLMSettings.from_env(), max_attempts=1, reasoning_effort=None, timeout_s=300, max_tokens=1024
    )
    client = LLMClient(settings)
    api = re.sub(r"/v1/?$", "", settings.base_url.rstrip("/"))
    now = dt.datetime.now(dt.UTC)
    meta = {
        "commit": git_commit(),
        "date": now.strftime("%Y-%m-%d %H:%M UTC"),
        "dataset": dataset_hash(),
        "run_id": now.strftime("%Y-%m-%d_llmbench_%H%M%S"),
        "gpu": gpu_name(),
        "repeats": args.repeats,
        "ollama": http_json(f"{api}/api/version").get("version", "?"),
    }
    log_path = ROOT / "evidence" / "llm_bench" / f"{meta['run_id']}.jsonl"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    tasks = {name: load_task(name) for name in args.tasks}

    chat: dict[str, Any] = {}
    with log_path.open("w", encoding="utf-8") as log:
        for model in args.models:
            print(f"== {model}", flush=True)
            try:
                unload_all(api)
                effort, cold = probe(client, model)
                chat[model] = {"effort": effort, "cold": cold, "tasks": {}}
                for name, task in tasks.items():
                    r = run_task(client, model, effort, task, args.repeats, log)
                    chat[model]["tasks"][name] = r
                    print(
                        f"   {name}: valid {r['valid']}/{r['n']}  correct {r['correct']}/{r['n']}  "
                        f"p50 {pct(r['latencies'], 50):.2f}s",
                        flush=True,
                    )
                chat[model]["memory"] = memory_of(api, model)
            except (APIStatusError, RuntimeError, urllib.error.URLError) as exc:
                chat[model] = {"error": f"{type(exc).__name__}: {exc}"[:200]}
                print(f"   ERROR {chat[model]['error']}", flush=True)

    embeds: dict[str, Any] = {}
    for model in args.embed_models:
        print(f"== embed {model}", flush=True)
        try:
            embeds[model] = run_embed(client, model, api)
            print(f"   recall@1 {embeds[model]['recall1']:.2f}  MRR {embeds[model]['mrr']:.3f}", flush=True)
        except (APIStatusError, urllib.error.URLError) as exc:
            embeds[model] = {"error": f"{type(exc).__name__}: {exc}"[:200]}
    unload_all(api)

    write_report(args.out, render(meta, chat, embeds))
    print(f"report: {args.out}\nraw log: {log_path}")


if __name__ == "__main__":
    main()
