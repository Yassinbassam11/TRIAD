"""How the knowledge base calls an embedding model.

An embedder is a plain function: list of texts in, `Embedding` out. Tests pass a fake one, so no Ollama is needed.
The default one goes through triad_common.llm (the only way to reach an LLM), see `ollama_embedder`.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import NamedTuple


class Embedding(NamedTuple):
    vectors: list[list[float]]
    prompt_tokens: int | None  # tokens the server counted for the whole call; None if the server did not say


Embedder = Callable[[list[str]], Embedding]


def ollama_embedder(model: str, data_class: str = "lab") -> Embedder:
    """Embedder for `model` served by the configured LLM provider (local Ollama by default, D-005).

    `LLMClient.embed` returns only vectors, but the index build must see the token count to catch silent
    truncation (Ollama cuts too-long input without an error). So this uses a small subclass that reads
    `usage.prompt_tokens` from the same client and the same policy check.
    TODO(G-14): replace with `LLMClient.embed(..., truncate=False)` once llm.py has that option.
    """
    from triad_common.llm import LLMClient  # imported here so unit tests do not need the openai package

    class _UsageClient(LLMClient):
        def embed_with_usage(self, texts: list[str]) -> Embedding:
            self._check_policy(data_class)  # type: ignore[arg-type]
            resp = self._client.embeddings.create(model=model, input=texts)
            usage = getattr(resp, "usage", None)
            tokens = getattr(usage, "prompt_tokens", None)
            return Embedding([item.embedding for item in resp.data], tokens)

    return _UsageClient.from_env().embed_with_usage
