# H-07: S4 repeated in the lab, 25 Dec 2026

S4 (Linux `isolate_host 10.10.20.30`) was FAIL on 24 Dec: the check after the rollback was wrong
([cause and fix](2026-12-24_h07-s4-rollback-check_services-host.md)). That result stays. This is the repeat with the fix.

- **Result: PASS**, action `ACT-1b15e1123d0d`, 17:23 UTC, `scripts/lab/acceptance.py --only S4`.
- `blue-soar` image `sha256:abed4fbc9d20...`: `services/blue/blue/soar/hosts.py` of this branch. The lab checkout was
  `40f84ab`, with `SOAR_ALLOW_EXECUTE=true` only for this test and `false` again after it.
- Wi-Fi was **on** on the services host. This is a containment test and not an attack run (agreed with Omar).
- FortiGate (S2) was not run on this day: it stays SKIP.

| Step in `blue.soar_actions` | UTC | Status | Detail |
|---|---|---|---|
| execute | 17:23:23.606 | running | isolated 10.10.20.30: only loopback and 10.10.99.0/24 allowed |
| verify | 17:23:23.971 | contained | effect confirmed on the device |
| rollback | 17:23:41.956 | rolled_back | removed isolation from 10.10.20.30 |

- Command to verified on the device: 2.6 s, including `docker exec`.
- Seen by Omar and Hamza at the attack-runner: the ping to 10.10.20.30 stopped, and came back after the rollback
  (y/n answers in the script).
- While it was isolated, the services host still reached 10.10.20.30 port 22.
