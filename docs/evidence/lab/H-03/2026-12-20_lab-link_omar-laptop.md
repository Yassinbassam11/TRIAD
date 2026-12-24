# H-03 / H-05: lab link test, Omar's laptop (EVE host) ↔ Hamza's laptop (services host), 20 Dec 2026

Recorded by Omar. Follows [LAB_LINK.md](../../../lab/LAB_LINK.md). Times are UTC. No passwords are recorded here.
Outputs were read from screenshots during the session; they are summarised, not pasted.

## What was built

| Where | Setting |
|---|---|
| Omar, VMware Player | EVE VM **Network Adapter 4**, Bridged, "Replicate" off, Configure Adapters: only *Realtek PCIe GbE Family Controller* |
| EVE | new NIC = `eth3`, in bridge `pnet3` (adapters 2 and 3 are the attack-runner legs on `pnet1`/`pnet2`, D-034) |
| EVE lab `TRIAD-Blue` | `lab-mgmt` type **Cloud3**; OPNsense restarted |
| Omar, Windows | `Ethernet`: `ms_tcpip` and `ms_tcpip6` off, `vmware_bridge` on; link Up |
| Hamza, Windows | `lab_link.ps1 -Apply`: `Ethernet` 10.10.99.10/24, no gateway, routes 10.10.10/20/30.0/24 via 10.10.99.1, 2 `TRIAD lab collector` rules |
| Hamza, `.env` | `PLATFORM_BIND_IP=10.10.99.10`, `PREFLIGHT_NTP_SERVER=10.10.20.10` |
| OPNsense OPT3 | pass + log, source 10.10.99.10: → This Firewall TCP 443; → 10.10.20.10 TCP 5985-5986; → 10.10.20.30 TCP 22; → 10.10.20.10 UDP 123; ICMP → OPT3 address (link test only, to be removed). The 10.10.99.2 source of the NTP rule was left out: no FortiGate is built |

Bridge check on EVE after the OPNsense restart: `pnet3` = `eth3` + `vunl0_2_4` (OPNsense vtnet4, OPT3);
`pnet1` = `eth1` + `vunl0_2_2` only, so lab-mgmt and lab-attack stay separate.

## Tests (LAB_LINK §5)

| # | Result | Detail |
|---|---|---|
| L1 | PASS | before the OPT3 rules: ping timed out, but `arp -a` showed 10.10.99.1 = `50-00-00-02-00-04` (EVE node 2, interface 4 = OPNsense vtnet4), so the wire and bridge worked and only the rule was missing; after the rules: replies |
| L2 | skipped | services-host Windows Firewall drops inbound ping by default (not checked); L1 already covers the link |
| L3 | PASS, apart from Wi-Fi | `preflight.py --exercise` at 21:08:36: 11 passed, 2 skipped (no containers yet); **P7 PASS, offset +0.935 s** to DC01; the 2 FAILs are 1.1.1.1 and 8.8.8.8 reachable, because Hamza's Wi-Fi was on |
| L4 | PASS | stack up on 10.10.99.10; `/ingest/stats`: `opnsense` 17 events in 10 min, later 54 and 210 during attack runs |
| L5 | open | Fluent Bit agents on DC01 and LNX-APP01 not installed yet |
| L6 | PASS | from 10.10.99.10: 10.10.99.1:443, 10.10.20.10:5985, 10.10.20.30:22 all `TcpTestSucceeded : True` |
| L7 | open | needs L5 |
| L8 | PASS after a fix | first `ipconfig` showed 169.254.106.83 on `Ethernet`: IPv4 had come back on; unbound again, then `ms_tcpip`/`ms_tcpip6` False, `vmware_bridge` True |

## Run markers (O-02 → blue.raw_events)

Attack runs from Omar's laptop (10.10.30.50) during the test: `EXR-20261220-LNX01` (failed: SSH login as appuser
refused, no attack stage ran), `EXR-20261220-LNX02` (completed), `EXR-20261220-NET01` (completed, 132 tunnel queries).
Route to 10.10.99.10 on the laptop: VMnet1 via 10.10.30.1; TCP 5514 from the laptop to 10.10.99.10: True.

Query on the services host:
`SELECT … FROM blue.raw_events WHERE record::text LIKE '%triad_run%'` → **6 rows**, start and end of all three runs.

| Received (UTC) | Marker time in the message |
|---|---|
| 21:17:13.414 | start LNX01 21:17:14.239 |
| 21:17:17.399 | end LNX01 21:17:17.545 |
| 21:26:22.408 | start LNX02 21:26:22.791 |
| 21:27:04.401 | end LNX02 21:27:05.453 |
| 21:28:35.400 | start NET01 21:28:36.345 |
| 21:30:10.398 | end NET01 21:30:11.065 |

## Findings

1. Markers arrive, but Fluent Bit tags all of port 5514 `opnsense.syslog`, so they count as `opnsense` until H-06
   maps `triad_run` lines to source `other`, action `run_marker`.
2. `sender` for the markers is `udp://172.31.0.1:<port>` (Docker's gateway), not 10.10.30.50. OPNsense rows not
   checked yet.
3. Every marker was stored 0.15–1.05 s *before* the laptop's send time: the services host clock runs behind (P7:
   +0.935 s). Inside the 2 s limit, but half of it; sync the services host to DC01 before exercises.
4. Postgres is published on 10.10.99.10:5432 while bound to the lab address.
5. DC01 was powered off with Stop in EVE at the end of the session (by accident); its health is to be checked on the
   next boot before any run.

## Still to do

L5, L7, remove the ICMP rule after L1–L8, Wi-Fi off on both laptops during exercises.
