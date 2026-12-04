"""Flow recorder: saves each exchange with a target as evidence (Y-05).

Pass a recording transport as `inner=` of a scoped transport. It then sits after
the scope guard: it sees only allowed requests, already pinned to the checked IP
and tagged with the run ID. A blocked request leaves no line here.

Flows hold credentials and tokens as sent. Keep them under /evidence/ (gitignored).
"""

import base64
import codecs
import json
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import httpx

from red.run_id import RUN_ID_HEADER, validate_run_id

MAX_BODY: Final = 64 * 1024


def _body(content: bytes) -> dict:
    kept = content[:MAX_BODY]
    truncated = len(content) > MAX_BODY
    entry: dict = {"size": len(content), "truncated": truncated}
    try:
        # final=False tolerates a character cut in half by the cap.
        entry["text"] = codecs.getincrementaldecoder("utf-8")().decode(kept, final=not truncated)
    except UnicodeDecodeError:
        entry["base64"] = base64.b64encode(kept).decode("ascii")
    return entry


class FlowLog:
    """Appends to <evidence_dir>/<run_id>/flows.jsonl."""

    def __init__(self, evidence_dir: str | Path) -> None:
        self.evidence_dir = Path(evidence_dir)
        self._lock = threading.Lock()

    def path(self, run_id: str) -> Path:
        return self.evidence_dir / validate_run_id(run_id) / "flows.jsonl"

    def write(self, request: httpx.Request, response: httpx.Response | None = None, error: str | None = None) -> None:
        run_id = request.headers[RUN_ID_HEADER]
        flow = {
            "time": datetime.now(UTC).isoformat(),
            "run_id": run_id,
            "method": request.method,
            "host": request.headers.get("host"),  # the name that was asked for
            "url": str(request.url),  # the checked IP that was connected to
            "request": {"headers": request.headers.multi_items(), "body": _body(request.content)},
        }
        if response is not None:
            flow["status"] = response.status_code
            flow["response"] = {"headers": response.headers.multi_items(), "body": _body(response.content)}
        if error is not None:
            flow["error"] = error
        path = self.path(run_id)
        with self._lock:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as file:
                file.write(json.dumps(flow) + "\n")


class RecordingTransport(httpx.BaseTransport):
    def __init__(self, flows: FlowLog, inner: httpx.BaseTransport | None = None) -> None:
        self.flows = flows
        self._inner = inner or httpx.HTTPTransport(trust_env=False)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        request.read()
        try:
            response = self._inner.handle_request(request)
            response.read()
        except httpx.HTTPError as error:
            self.flows.write(request, error=repr(error))
            raise
        self.flows.write(request, response)
        return response

    def close(self) -> None:
        self._inner.close()


class AsyncRecordingTransport(httpx.AsyncBaseTransport):
    def __init__(self, flows: FlowLog, inner: httpx.AsyncBaseTransport | None = None) -> None:
        self.flows = flows
        self._inner = inner or httpx.AsyncHTTPTransport(trust_env=False)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        await request.aread()
        try:
            response = await self._inner.handle_async_request(request)
            await response.aread()
        except httpx.HTTPError as error:
            self.flows.write(request, error=repr(error))
            raise
        self.flows.write(request, response)
        return response

    async def aclose(self) -> None:
        await self._inner.aclose()
