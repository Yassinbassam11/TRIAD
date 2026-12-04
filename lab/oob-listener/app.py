"""Out-of-band callback listener (lab only). A hit proves that a target or browser followed an attacker URL.

Any request is recorded. Read hits with GET /hits?token=<unique token you put in the payload>.
"""

import json
from collections import deque
from datetime import UTC, datetime

from fastapi import FastAPI, Request

hits: deque = deque(maxlen=1000)
app = FastAPI(title="TRIAD OOB listener", docs_url=None, redoc_url=None, openapi_url=None)


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.get("/hits")
def read_hits(token: str = "") -> list:
    return [hit for hit in hits if token in json.dumps(hit)]


@app.api_route("/{path:path}", methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
async def record(path: str, request: Request) -> dict:
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) >= 4096:
            break
    hit = {
        "time": datetime.now(UTC).isoformat(),
        "client": request.client.host if request.client else None,
        "method": request.method,
        "path": f"/{path}",
        "query": request.url.query,
        "headers": dict(request.headers),
        "body": body[:4096].decode("utf-8", "replace"),
    }
    hits.append(hit)
    print(json.dumps(hit), flush=True)  # docker logs keeps the JSONL evidence
    return {"status": "recorded"}
