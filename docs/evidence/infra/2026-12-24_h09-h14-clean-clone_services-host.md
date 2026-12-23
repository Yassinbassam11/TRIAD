# H-09 / H-14: clean clone of `main` on the services host (24 December 2026)

Follows [LAB_SETUP.md](../../lab/LAB_SETUP.md) steps 10.2 to 10.5 with a fresh `git clone` of `main` (`63d51cc`), a new
`.env` from `make_env.py --console-port 8650` and empty volumes (Compose project `triadclean`, removed afterwards).

| Step | Result |
|---|---|
| `make_env.py` | `.env` written, no `change-me` left; it printed only the names |
| `docker compose --profile all config` | valid, 23 services |
| `--profile base`, then `--profile grc --profile blue up -d --build --wait` | exit 0 after 33 s; 7 containers, all with a health check healthy |
| `/healthz` of GRC and Blue | `{"status":"ok","assets":8,...}` and `{"status":"ok"}` |
| `send_test_events.py` | accepted; 358 rows in `blue.events` |
| Console on port 8650 | HTTP 200 |
| `preflight.py` | 17 passed, 0 failed, 3 skipped (targets network, clock, offline check: expected off the lab) |

**Limits**

- Run by Hamza, who wrote the guide. The task asks for **another member**, so that check stays open.
- The base images were already on this laptop and Docker reused its build cache: 33 s is not the time of a first install.
- Not run here: the `llm` profile (tested on 17 December: `2026-12-17_h14-compose-llm_services-host.md`), the Red targets
  and the EVE-NG lab.
