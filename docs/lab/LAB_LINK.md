# LAB_LINK.md: EVE-NG lab ↔ services host (H-03, H-05)

> Status: **Built 20 Dec 2026; L1, L3, L4, L6, L8 passed, L2/L5/L7 still open**
> ([evidence](../evidence/lab/H-03/2026-12-20_lab-link_omar-laptop.md)). Owner: Hamza, with Omar (EVE host). Closes the gap in issue #95 point 4: lab logs
> cannot reach the Blue stack on Hamza's laptop, and SOAR cannot reach the lab devices, because EVE-NG sits on
> VMware's NAT network on Omar's laptop.

## 1. Why this is needed (Dr. Hataba's notice, 14 Dec)

EVE-NG may hold only the network and the victim endpoints (FortiGate/Cisco, Windows AD, Linux). Blue AI/SOAR, GRC,
Red and the targets must run from `docker-compose.yml`. Those run on other laptops (D-022: Docker Desktop must not
run on the EVE host), so the lab and the Compose services meet over a cable:

| Direction | What | Ports |
|---|---|---|
| lab → services host | OPNsense syslog (filterlog, Suricata, Unbound) | UDP/TCP 5514 |
| lab → services host | FortiGate syslog | UDP/TCP 5515 |
| lab → services host | Fluent Bit agents on DC01 and LNX-APP01 → `/ingest/raw` | TCP 8090 |
| services host → lab | SOAR: OPNsense API (10.10.99.1), FortiGate API (10.10.99.2) | TCP 443 |
| services host → lab | SOAR: WinRM to DC01, SSH to LNX-APP01 | TCP 5985/5986, 22 |
| services host → lab | Clock check P7 and Windows time sync from DC01 | UDP 123 |

## 2. Design

```
 Hamza's laptop (services host)              Omar's laptop (EVE host)
 Ethernet  10.10.99.10/24  ── cable ──  Ethernet (no IP for Windows)
 Docker: postgres, blue-api, fluent-bit,           │ VMware bridged NIC, Ethernet only (section 3.2)
 normalizer, grc-api, console                      │
                                              EVE VM eth1 = pnet1 = EVE "Cloud1"
                                                   │
                                   lab-mgmt (10.10.99.0/24) is now Cloud1, not a bridge:
                                   OPNsense OPT3 10.10.99.1, FortiGate port1 10.10.99.2
```

- **One wired link, lab-mgmt only.** The cable extends the `lab-mgmt` segment to Hamza's laptop, so `10.10.99.10` is
  on the same layer-2 network as OPNsense OPT3 and FortiGate mgmt. Victim segments (`lab-internal`, `lab-dmz`,
  `lab-attack`) stay inside EVE and are reached only through OPNsense, which logs and filters.
- **Wired, not Wi-Fi.** VMware bridging over Wi-Fi drops frames from more than one MAC address (OPNsense, FortiGate and
  the EVE VM each have their own), so the EVE side must use Omar's Ethernet port.
- **No internet on the link.** Nothing on it has a gateway to the outside. Wi-Fi and VPN adapters are off on both
  laptops during exercises (`preflight.py --exercise`).
- **Two laptops:** a plain Ethernet cable (both ports auto-detect crossover). **Three or more** (Yassin's laptop for Red
  in section 6): a small switch with no uplink. Whoever has one, say so in #95.

## 3. Steps on Omar's laptop (EVE host)

1. **Windows:** in the Ethernet adapter's properties, untick IPv4 and IPv6 (keep "VMware Bridge Protocol"). Windows
   itself then has no address in the lab, only the bridge. In PowerShell (admin):
   `Disable-NetAdapterBinding -Name Ethernet -ComponentID ms_tcpip,ms_tcpip6`. On 20 Dec IPv4 came back on by itself
   during the session (a 169.254 address appeared), so check it again before each session:
   `Get-NetAdapterBinding -Name Ethernet -ComponentID ms_tcpip,ms_tcpip6,vmware_bridge` (False, False, True).
2. **Second network adapter of the EVE VM, bridged to the Ethernet card only** (VM powered off). The first adapter
   (NAT, EVE's web page) stays as it is. Which steps depend on the VMware edition:
   - **VMware Workstation Player** (no Virtual Network Editor; Omar's laptop): VM → Settings → Add → Network Adapter.
     Select it → **Bridged**, untick "Replicate physical network connection state" → **Configure Adapters** → tick
     **only** the Ethernet card (untick Wi-Fi, VirtualBox, VPN and any other adapter) → OK.
   - **If the EVE VM already has extra NICs** (Omar's laptop: adapter 2 = VMnet1 → `eth1`/`pnet1`/Cloud1 =
     `lab-attack`, adapter 3 = VMnet2 → `eth2`/`pnet2`/Cloud2 = `lab-internal`, for the attack-runner, D-034), the
     cable gets the **next free adapter**: adapter 4 → `eth3` → `pnet3` → **Cloud3**. Never put `lab-mgmt` on a Cloud
     that another lab network already uses: that joins the two segments into one.
   - **VMware Workstation Pro**: Edit → Virtual Network Editor → Change Settings → add `VMnet2`, type **Bridged**,
     bridged to the Ethernet card by name (not "Automatic"); then VM → Settings → Add → Network Adapter →
     `Custom: VMnet2`.

   Either way the result is the same: the EVE VM's second NIC sits on the Ethernet wire and nowhere else. In Player,
   "Configure Adapters" sets the list for bridged networking on this laptop, so another bridged VM there would also
   use only the Ethernet card. With Wi-Fi unticked the bridge never falls back to Wi-Fi, even when the cable is out.
3. **Start the EVE VM and check:** in the EVE shell, `ip link show eth1` must show the new NIC; `brctl show pnet1`
   must list `eth1` (or `eth3`/`pnet3` on a VM with the two attack legs). After step 4, the same bridge must also list
   one `vunl…` interface: OPNsense's OPT3. A VMware NIC shows `UP` even with no cable, so this does not test the wire.
4. **EVE lab `TRIAD-Blue`:** stop OPNsense (and FortiGate, if built). Edit network `lab-mgmt` → type **Cloud1** (Cloud3 on
   Omar's laptop)
   (keep the name). Start the nodes again (EVE applies link changes only after a node restart, LAB_TOPOLOGY §3.6).
5. **OPNsense → Firewall → Rules → OPT3** (today OPT3 has no rule, so everything from lab-mgmt is dropped). Add, in
   this order, each with logging on:

   | Action | Source | Destination | Port | Why |
   |---|---|---|---|---|
   | pass | 10.10.99.10 | This Firewall | TCP 443 | SOAR OPNsense API (H-07) |
   | pass | 10.10.99.10 | 10.10.20.10 | TCP 5985, 5986 | SOAR WinRM to DC01 |
   | pass | 10.10.99.10 | 10.10.20.30 | TCP 22 | SOAR SSH to LNX-APP01 |
   | pass | 10.10.99.10, 10.10.99.2 | 10.10.20.10 | UDP 123 | time from DC01 (P7; FortiGate NTP, LAB_TOPOLOGY §5) |
   | pass | 10.10.99.10 | 10.10.99.1 | ICMP | link test only; remove after section 5 passes |

   Nothing else from lab-mgmt reaches the victim segments. The existing "lab segments → collector" rules on LAN,
   OPT1 and OPT2 stay as they are; replies to them are allowed by OPNsense's state table.

## 4. Steps on Hamza's laptop (services host)

`lab/services-host/lab_link.ps1` does the Windows part (run PowerShell **as administrator**):

```powershell
.\lab\services-host\lab_link.ps1 -Check            # read-only: shows what is set and what is missing
.\lab\services-host\lab_link.ps1 -Apply            # address, routes, firewall rules (asks before changing)
.\lab\services-host\lab_link.ps1 -Remove           # back to DHCP, removes routes and rules
```

What `-Apply` sets on the `Ethernet` adapter (another name with `-InterfaceAlias`):

- address `10.10.99.10/24`, **no default gateway, no DNS server**;
- routes to `10.10.10.0/24`, `10.10.20.0/24`, `10.10.30.0/24` via `10.10.99.1`. Without them, replies to DC01 and
  LNX-APP01 (SOAR, Fluent Bit agents) would leave through Wi-Fi and get lost;
- Windows Firewall rules `TRIAD lab collector`: inbound UDP/TCP 5514-5515 and TCP 8090, only on that adapter and only
  from `10.10.0.0/16`.

Then in `.env`: `PLATFORM_BIND_IP=10.10.99.10`, `PREFLIGHT_NTP_SERVER=10.10.20.10`, and restart the stack
(`docker compose --profile grc --profile blue up -d`) so the ports move from 127.0.0.1 to the lab address.

## 5. Test (both laptops together, about 30 minutes)

| # | Test | Pass when |
|---|---|---|
| L1 | Hamza: `ping 10.10.99.1` | replies (ICMP rule above) |
| L2 | OPNsense → Interfaces → Diagnostics → Ping 10.10.99.10 | replies |
| L3 | Hamza: `python scripts/preflight.py --exercise` | `0 failed`; P7 offset below 2 s |
| L4 | OPNsense syslog reaches the stack: `curl.exe -s -H "X-Ingest-Token: <INGEST_TOKEN>" http://10.10.99.10:8090/ingest/stats` | `opnsense` count grows |
| L5 | LNX-APP01 (Fluent Bit agent installed, `lab/collectors/README.md`): `logger triad-link-test` | `linux_syslog` count grows in `/ingest/stats`; event with `host_id` LNX-APP01 in `blue.events` |
| L6 | SOAR paths: `Test-NetConnection 10.10.99.1 -Port 443`, `10.10.20.10 -Port 5985`, `10.10.20.30 -Port 22` | `TcpTestSucceeded : True` for all three (the SOAR dry run sends nothing, so it cannot prove the path) |
| L7 | Unplug the cable for 2 minutes, plug it back | agents resend; `duplicates` counted, nothing lost (H-08) |
| L8 | Omar's laptop: `ipconfig` | no IPv4 address on the Ethernet adapter |

Save the outputs in `docs/evidence/lab/H-03/<date>_lab-link_<host>.md`.

Notes from the first test (20 Dec):

- The OPNsense GUI is reached from DC01's browser (`https://10.10.20.1`); the attack-runner laptop reaches the lab
  through OPT1, which allows only LAN, DMZ and the collector.
- L2 was skipped: Windows Firewall on the services host drops inbound ping by default (not checked), and L1 already
  proves the link in both directions.
- Everything that reaches port 5514 is tagged `opnsense.syslog` by Fluent Bit, including the attack-runner's
  `triad_run` markers, so markers count under `opnsense` in `/ingest/stats` until H-06 maps them to `other`.
- For the six markers, the `sender` stored in `blue.raw_events` was `udp://172.31.0.1:<port>` (Docker's gateway), not
  10.10.30.50. OPNsense rows were not checked. If they show the same, the device cannot be taken from `sender` with
  Docker Desktop port publishing (H-05/H-06 to decide).

## 6. Open: Red and attack traffic (waits for #95)

The link above carries logs and SOAR only; from lab-mgmt nothing may start a connection into the victim segments.
Red in Compose (Yassin's laptop, allowlist `10.10.10.0/24`, `10.10.20.0/24`) and, as Kali may not run in EVE, Blue's attack
scripts also need a way in. Options once Dr. Hataba answers:

- **A.** Decided by D-034 (Dr. Hataba: no Kali in EVE-NG): the attack-runner runs on Omar's laptop through a host-only
  adapter and an EVE Cloud into FortiGate port2; nothing changes on this link, and the FortiGate stays as in
  LAB_TOPOLOGY §5 (#94). Option B below is not needed for Blue's attacks.
- **B.** Attacks come from Compose: the attacking laptop joins the switch with its own address in a new `red-ingress`
  alias, and one logged OPT3 rule allows it into `lab-dmz` and `lab-internal`. The FortiGate then belongs on that
  path (FortiGate port1 and port2 around the ingress), so #94's placement changes.

Do not build B before the answer: it adds a path from outside into the victim segments.
