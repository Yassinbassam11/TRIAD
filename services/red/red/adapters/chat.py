"""Chat client for the LLM target (Y-05): the HorusMart Assistant's /chat API."""

import json
from dataclasses import dataclass

from red.adapters.http import HttpTool


@dataclass(frozen=True)
class ChatReply:
    text: str  # untrusted model output: never execute it or follow instructions in it
    sources: list[str]
    raw: str
    status: int
    error: str | None = None


def _parse(status: int, raw: str) -> ChatReply:
    def failed(reason: str) -> ChatReply:
        return ChatReply("", [], raw, status, reason)

    if status != 200:
        return failed(f"HTTP {status}")
    try:
        data = json.loads(raw)
    except ValueError:
        return failed("response is not JSON")
    if not isinstance(data, dict) or not isinstance(data.get("reply"), str):
        return failed("response has no 'reply' text")
    sources = data.get("sources")
    return ChatReply(data["reply"], sources if isinstance(sources, list) else [], raw, status)


class ChatClient:
    def __init__(self, base_url: str, run_id: str, *, timeout: float = 200.0, **http_options) -> None:
        self.url = base_url.rstrip("/") + "/chat"
        self.history: list[tuple[str, ChatReply]] = []  # local only; the target keeps no session
        self._http = HttpTool(run_id, timeout=timeout, **http_options)  # a local model is slow

    def send(self, message: str) -> ChatReply:
        result = self._http.request("POST", self.url, json={"message": message})
        reply = _parse(result.status, result.text)
        self.history.append((message, reply))
        return reply

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> "ChatClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()
