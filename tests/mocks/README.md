# tests/mocks (G-02, owner Ganna)

Mock peer services, so each team can run its own service **alone**, without waiting for the other teams.
They are built on the contracts in `contracts/`, frozen at v1.0.0 (D-025). A later contract change means the mocks follow.

| File | What it does |
|---|---|
| `mock_grc.py` | Fake GRC API (FastAPI). Serves the example asset profile; validates findings and incidents and logs them. |
| `mock_red.py` | CLI. Sends findings to `POST /api/v1/findings` (mock GRC, Blue or GRC). |
| `mock_blue.py` | CLI. Sends incidents to `POST /api/v1/incidents` (mock GRC or GRC). |
| `emitter.py` | Shared sender code for the two CLIs. |
| `contract_check.py` | Loads schemas and examples from `contracts/` and validates documents. |
| `test_mocks.py` | Tests (`pytest tests/mocks`). |

## Setup

```bash
pip install -r tests/mocks/requirements.txt
```

## Run the mock GRC

```bash
cd tests/mocks
uvicorn mock_grc:app --port 8013
# or with Docker:
docker compose --profile mocks up -d mock-grc        # http://localhost:8013
```

| Endpoint | Answer |
|---|---|
| `GET /api/v1/assets/profile[?asset_id=AST-...]` | 200, `contracts/examples/valid/asset_profiles.json` (filtered by `asset_id`) |
| `POST /api/v1/findings` | envelope (`finding.verified` / `finding.updated`) or bare finding |
| `POST /api/v1/incidents` | envelope (`incident.opened` / `incident.updated`) or bare incident |
| `GET /_mock/received` | what was accepted and what was dead-lettered (mock only, not in the contract) |
| `POST /_mock/reset` | clear the memory (mock only) |

POST answers, as in `docs/integration/CONTRACTS.md` section 2:
- **202 `accepted`**: valid, new `event_id`. The mock adds `received_time` and stores it.
- **202 `duplicate`**: the `event_id` was already accepted. Nothing is stored twice.
- **422 `rejected`**: bad JSON, bad envelope, wrong `event_type` for the endpoint, or bad payload. The body lists the errors; the event goes to the dead-letter list.
- A finding whose `exploit_status` is not `verified` is also **422** and dead-lettered, like the real GRC (SRS M01-04).
- A bare payload is wrapped with `source_system: "external"`, `provenance: "deterministic"` (CONTRACTS.md rule 2).

The mock does not check `X-TRIAD-Key` and keeps everything in memory (restart = empty).

## Send test events

```bash
cd tests/mocks
python mock_red.py  --scenario normal|duplicate|malformed|late|chain  [--url http://localhost:8013] [--dry-run]
python mock_blue.py --scenario normal|duplicate|malformed|late        [--url http://localhost:8013] [--dry-run]
```

The default URL is `http://localhost:8013`, or the `TRIAD_MOCK_TARGET_URL` environment variable.

| Scenario | Sends | Receiver must answer |
|---|---|---|
| `normal` | one valid event | 202 accepted |
| `duplicate` | the same event twice (same `event_id`) | 202 accepted, then 202 duplicate |
| `malformed` | envelope with a payload from `contracts/examples/invalid/` | 422 |
| `late` | valid event, `event_time` 15 minutes in the past | 202 accepted |
| `chain` (Red only) | multi-step attack chain finding (`finding_chain.json`) | 202 accepted |

Exit code: **0** = the receiver answered as the contract says, **1** = it did not, **2** = not reachable.
So the CLIs also test **your** receiver. Examples:

```bash
python mock_red.py --scenario malformed --url http://localhost:8002   # Blue must reject it with 422
python mock_blue.py --scenario duplicate --url http://localhost:8003  # GRC must answer "duplicate"
```

From Docker (same image):

```bash
docker compose --profile mocks run --rm mock-grc python mock_red.py --scenario malformed --url http://mock-grc:8000
```

## Who uses what

| Team | Runs alone with |
|---|---|
| Red (418) | `mock_grc` as the receiver for findings + asset profile |
| Blue (411) | `mock_red` to feed findings in; `mock_grc` as the receiver for incidents + asset profile |
| GRC (419) | `mock_red` and `mock_blue` to feed findings and incidents in |

## Open questions

- `late` is not defined in the contracts. Here it means "valid event, `event_time` 15 minutes old; the receiver
  must accept it and order by `event_time`". To confirm with the team in Y-02.
