# One web attack from Red's finding to a contained incident (services host, 2026-12-22)

Code: a local merge of #175 to #178 with #121 and #179 to #181 (`fa1e797`), all in one compose stack on Hamza's laptop.

**Real:** Juice Shop 20.5.0 behind the lab proxy (nginx, ModSecurity, CRS in DetectionOnly), Red's blind SQL injection
engine and its verified finding, the log forwarder, normalizer, detection rules, LLM triage (`qwen3.5:4b`), incident
manager, the virtual patch tool, GRC.
**Not covered:** the lab network and its firewalls (everything ran on one laptop, so the attack's source is the Docker
gateway 172.29.0.1), and the approval: the approver's name was typed on the command line.

## Steps

1. Red's engine attacks the login page and writes the finding; it is posted to `blue-incidents` (202).
2. `WEB-WAF-001` raises an alert from the ModSecurity log by itself; `blue-incidents` opens the incident.
3. `scripts/lab/virtual_patch.py apply` installs the patch and replays Red's PoC: login bypass 200 before, 403 after;
   normal logins unchanged (`VP-FND-EXR-20261222-WEB02-001.json`).
4. The patch evidence is posted to `blue-incidents`; the incident becomes `contained` with action `virtual_patch`.
5. GRC answers 202 to every event, and its trace for the run shows incident, detection, containment and asset.

## Result

| Run | Alert after the attack (MTTD) | Contained after the alert (MTTC) | Incident linked to the finding | GRC |
|---|---|---|---|---|
| EXR-20261222-WEB01 | 39.8 s | 18.6 s | yes | 202 |
| EXR-20261222-WEB02 | 1.4 s | 7.8 s | yes | 202 |

- **Why the first run is slow to detect:** the log forwarder had been started seconds before the attack and shipped its
  first lines 37 s later. The second run is the normal case.
- **MTTC is a script's time, not a person's.** The patch command was started as soon as the alert was there.
- Two runs of one attack on one page are an end-to-end check, not a measurement of the system's detection rate.

Both incidents: `2026-12-22_web-run-incidents_services-host.json`.

## Open problem found here

The ModSecurity line of every request for the shop's home page went to `blue.dead_letter` ("format not recognised", 4 of
4 requests, sent by the patch tool as its normal-use check). The attack lines were all read. It
matters, because an attack on such a page could be missed. Cause and fix:
`2026-12-23_h06-real-opnsense-waf-lines_services-host.md`.
