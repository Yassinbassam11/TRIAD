# blue/incidents — incident manager (O-06)

Owner: Omar. Requirements: SRS M01-05, M07-04, 411-I2, 411-I3, 411-V4.

Compose service `blue-incidents` (port 8000, on the host 8002). It does two things:

- takes Red's findings (`POST /api/v1/findings`);
- every 3 seconds: detections -> incidents -> proposed actions to the gate -> report to GRC.

```
blue.detections -> group -> blue.incidents -> build (record.py) -> POST GRC /api/v1/incidents
                     |                          ^
                     +-> gate (O-05) -> blue-soar (H-07) -> blue.decisions, blue.soar_actions
```

## Rules

- **Grouping:** one incident per exercise run and asset. The strongest alert leads (severity, then confidence, so a
  chain wins); the others are listed as related techniques and indicators.
- **Run ID:** from Red's header for web traffic, from the run markers for lab attacks (`detect/runs.py`).
- **Outside a run:** one incident per asset (`INC-<date>-<nn>`), a new one after 30 quiet minutes. It is handled the
  same and reported to GRC with the run ID `EXR-<date>-LIVE` (UTC date of its first event). Agreed by Yassin and Ahmed on
  22 Dec. There is no start marker, so MTTD counts from the first event of the evidence: leave these incidents out of
  averages over exercise runs.
- **Actions:** each action is proposed once per incident. This service cannot act or approve.
- **Red's findings** are linked by run and asset. They are never used to detect anything.

## Times (CONVENTIONS.md section 6)

| Value | From | To |
|---|---|---|
| MTTD | the run's start marker; without one, the first event of the evidence | first detection raised |
| MTTC | first detection raised | blue-soar saw the block on the device, or the virtual patch blocked the PoC |
| MTTR | first detection raised | all containments rolled back or expired, and no virtual patch in place |

**Say this in the report:** an automatic block ends after its 30-minute timer, so MTTR of such an incident is about 30
minutes by design. It does not measure how fast people recovered the service.

`dry_run` and `denied` are not containment: MTTC stays empty.

A time that would be negative is sent empty, not as 0. Example: a virtual patch made before the alert. The incident is
still `contained`, with the real `contained_at`. Up to 2 seconds early counts as 0, because lab clocks may differ by
that much (preflight P7). So make the patch **after** the alert, for a finding of the same run.

## Reporting to GRC

- The document is checked against the contract before it is sent.
- Every change is one event: `incident.opened` first, then `incident.updated`.
- The event is stored with its ID before the first try. No answer or `503`: the **same** event is sent again later, also
  after a restart. So GRC never counts it twice.
- `401`, `403`, `422`: not repeated. The event goes to `blue.dead_letter`; the next change of the incident is a new event.

## Virtual patch (O-07)

Post the evidence file of `scripts/lab/virtual_patch.py` as it is:

```bash
docker compose exec -T blue-incidents python -c "import os,sys,httpx; print(httpx.post('http://127.0.0.1:8000/internal/v1/virtual-patches', content=sys.stdin.buffer.read(), headers={'X-TRIAD-Key': os.environ['BLUE_API_KEY'], 'Content-Type': 'application/json'}).text)" < docs/evidence/blue/VP-<finding>.json
```

The approval is the name given on the command line. The gate does not handle `virtual_patch`.

After `virtual_patch.py remove`, tell Blue, because the script does not:

```bash
docker compose exec -T blue-incidents python -c "import os,sys,httpx; print(httpx.delete('http://127.0.0.1:8000/internal/v1/virtual-patches/' + sys.argv[1], headers={'X-TRIAD-Key': os.environ['BLUE_API_KEY']}).text)" <finding_id>
```

## What GRC may conclude

| Situation | `residual_status` | `virtual_patch_validation` |
|---|---|---|
| Patch in place, PoC blocked | `contained` | `poc_blocked: true` |
| PoC not blocked, patch rolled back at once | as without the patch | `poc_blocked: false` |
| PoC blocked but normal requests broke, patch rolled back at once | as without the patch | left out |
| Patch removed later | `monitoring` | left out |
| IP block expired, patch still in place | `contained` | `poc_blocked: true` |

- `monitoring` means: something contained this incident before, and nothing does now. A new containment makes it
  `contained` again.
- Versions of one incident reach GRC in order: the next one is sent only after GRC answered the one before.
- `mttr_sec` with `gate.decision: auto` is the block's timer. Do not use it as a recovery time of people.

## Look at incidents

```sql
SELECT incident_id, incident->>'status', incident->>'containment_action', incident->>'mttd_sec', known_to_grc
FROM blue.incidents ORDER BY created_at DESC;
```
