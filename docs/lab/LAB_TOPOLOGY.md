# Blue lab topology in EVE-NG (H-03)

> Owner: Hamza, with Omar (EVE host). Status: **plan** for the upload session; DC01 is already built (see
> `docs/evidence/infra/2026-12-07_dc01-scripts_omar-laptop.md`). IP plan: [LAB_SETUP.md](LAB_SETUP.md) section 4.
> Image folders: [EVE_IMAGES.md](EVE_IMAGES.md).

EVE lab: `TRIAD-Blue` on Omar's laptop. EVE VM budget: 16 GB RAM.

## 1. Networks (EVE "bridge" networks, no cloud)

| EVE network | Segment | Gateway |
|---|---|---|
| `lab-internal` | 10.10.20.0/24 | 10.10.20.1 (OPNsense) |
| `lab-attack` | 10.10.30.0/24 | 10.10.30.1 (OPNsense) |
| `lab-dmz` | 10.10.10.0/24 | 10.10.10.1 (OPNsense) |
| `lab-mgmt` | 10.10.99.0/24 | 10.10.99.1 (OPNsense) |
| `runner-edge` | no IP: **Cloud1** (host-only adapter of Omar's laptop, the attack-runner) ↔ FortiGate port2; exists only once the FortiGate is built (section 5; D-034). Until then `lab-attack` itself is the Cloud1 network | — |
| `setup-nat` | EVE NAT cloud | **only during installs**; deleted before any exercise (LAB_SETUP rule 1) |

## 2. Nodes

| Node | Image | vCPU / RAM | NICs | Address |
|---|---|---|---|---|
| DC01 | `winserver-2022` | 2 / 4 GB | e0 → lab-internal | 10.10.20.10 (built) |
| OPNsense | `opnsense-26.7` | 1 / 3 GB | see section 3 | .1 on each segment (built 14 Dec) |
| LNX-APP01 | `linux-ubuntu-24.04.5` | 1 / 1.5 GB | e0 → lab-internal | 10.10.20.30 (built 14 Dec) |
| ~~Kali~~ | not used (D-034, Dr. Hataba: no Kali in EVE-NG). The attack-runner runs on Omar's laptop: leg 1 on Cloud1 (`lab-attack` today, `runner-edge` with the FortiGate), leg 2 on Cloud2 / lab-internal (ARP stage only) | — | 10.10.30.50, 10.10.20.50 |
| FortiGate | `fortinet-FGT-v7.4.14` | 1 / 2 GB (trial limit) | see section 5 (H-04) | mgmt 10.10.99.2 |

Total about 12.5 GB of the 16 GB. OPNsense needs 3 GB, not 2 GB: with all ET Open rules loaded, Suricata
took memory to 90 % of 2 GB (14 Dec); with 3 GB it settles at about 60-65 %.

**Why the attack-runner has a second leg on lab-internal:** ARP spoofing (network scenario, O-02) only works inside one layer-2
segment, so the runner plays a compromised internal machine on its second leg. 10.10.20.50 is new in the IP plan; GRC's asset
register (A-01) should list it.

## 3. OPNsense

| Interface | EVE link | Address | Notes |
|---|---|---|---|
| WAN (vtnet0) | `setup-nat` | DHCP | only for the install, updates and the Suricata rule download; then unlinked |
| LAN (vtnet1) | lab-internal | 10.10.20.1/24 | |
| OPT1 (vtnet2) | lab-attack | 10.10.30.1/24 | |
| OPT2 (vtnet3) | lab-dmz | 10.10.10.1/24 | |
| OPT3 (vtnet4) | lab-mgmt | 10.10.99.1/24 | collector 10.10.99.10 (services host) |

Settings:

1. **Firewall rules:** lab-attack → lab-internal and lab-dmz: allow (the scenarios need it). Every lab segment →
   10.10.99.10 ports 5514, 5515 (syslog) and 8090 (Fluent Bit agents): allow. Anything else to lab-mgmt: block.
   No rule to the internet once WAN is unlinked. Aliases `collector` (10.10.99.10) and `collector_ports`
   (5514, 5515, 8090) keep the rules short. LAN already has "Default allow LAN to any": the collector pass and the
   lab-mgmt block must sit **above** it (first match wins). Check with `pfctl -sr | grep vtnet1` in the shell.
   Log the scenario and block rules, not the collector rules (logging those would loop once logs are forwarded).
2. **Suricata:** Services → Intrusion Detection: enabled, IDS mode (not IPS), interfaces LAN and OPT1, ET Open rules
   downloaded while WAN is linked, EVE JSON log on.
3. **DNS logging:** Unbound with query logging on. DC01 forwards outside names to 10.10.20.1, so every lookup that
   leaves the domain (for example DNS tunnelling) is logged on OPNsense.
4. **Time:** NTP server DC01 (10.10.20.10), iburst. DC01 must announce itself as a reliable source
   (`lab/windows/01_dc_prepare.ps1`), or ntpd shows it as "Not Considered".
5. **Remote logging:** System → Settings → Logging → Remote: 10.10.99.10 UDP 5514,
   applications `filter` (filterlog), `suricata` and `resolver` (unbound). Unbound is added so the
   DNS query log reaches the pipeline (DNS tunnelling rule, O-03). Used from H-05.
6. **Install notes (14 Dec):** choose UFS; the installer wants 3 GB RAM. After the install, move
   `cdrom.iso` out of the image folder so the node boots from disk. EVE applies a link change only after the node
   restarts: power OPNsense off, delete the WAN link, start it again.

## 4. LNX-APP01 (Ubuntu)

1. Install from the ISO with e0 linked to `setup-nat` (DHCP), OpenSSH on, no snaps.
2. Copy `lab/linux/setup_lnx_app01.sh` in (`scp` from EVE while on NAT, or the data-CD way in `lab/windows/README.md` §0.1).
3. `sudo bash setup_lnx_app01.sh packages`. Shut down, move e0 from `setup-nat` to `lab-internal`, boot, then
   `sudo bash setup_lnx_app01.sh configure` (sets 10.10.20.30 on that one NIC).
4. `sudo bash setup_lnx_app01.sh verify`: auditd rules loaded, time source DC01, `PASS: no internet`.
5. Shut down and commit the disk (`EVE_IMAGES.md` §3).

Notes (14 Dec): boot the standard kernel (not HWE). On NAT the VM gets a 192.168.253.x address, so `scp` works
straight from Omar's laptop. `verify` shows `PASS: no internet` only after OPNsense's WAN is unlinked (until then the
lab reaches the internet through OPNsense). Step 5 was not needed: the VM was installed in `TRIAD-Blue` itself.
Do not run `do-release-upgrade`: the script accepts only 24.04.

The Linux scenario's target settings (user and misconfiguration) come from O-02 (Omar); they are not in this script.

## 5. FortiGate (H-04)

**Placement: a virtual wire between the attack-runner and lab-attack.** The FortiGate sits on the runner's attack link like a cable
with a firewall in it: no IP address changes anywhere, the attack-runner keeps 10.10.30.50 with gateway 10.10.30.1 (D-034), and every
attack from 10.10.30.50 goes through the FortiGate first and then through OPNsense. So each run leaves logs from two
vendors (SRS M05-01), and the SOAR FortiGate driver (H-07, quarantine API) can cut the attack-runner off. The runner's second leg on
lab-internal (ARP spoofing) does not pass the FortiGate; that is expected. This leg is **disabled by default** and enabled only during the ARP stage: while it is up the laptop is directly on 10.10.20.x and traffic bypasses both firewalls, so connectivity tests such as `ping 10.10.20.30` run with it off (D-034). On Omar's laptop the first leg is a VMware
host-only adapter (VMnet1) set to 10.10.30.50/24 (gateway 10.10.30.1): EVE VM adapter 2 → `eth1` → `pnet1` →
**Cloud1** (LAB_LINK.md step 2, 20 Dec evidence).

**Today (no FortiGate):** the EVE network `lab-attack` *is* of type Cloud1, so the runner and OPNsense OPT1 (vtnet2)
share one segment. That is right without a FortiGate, but it is why the FortiGate cannot simply be added next to it:
with port2 and port3 both on that same Cloud1 segment, the two ends of the wire would be joined (a layer-2 loop) and
attacks could reach OPNsense without passing the FortiGate.

**With the FortiGate, the runner side and the OPNsense side must be two different EVE networks:**

| Port | EVE link | Address | Use |
|---|---|---|---|
| port1 | `setup-nat` once (trial activation), then `lab-mgmt` (Cloud3) | DHCP, then 10.10.99.2/24 | GUI/API/SSH, syslog source |
| port2 | `runner-edge`: the network of type **Cloud1** (today named `lab-attack`, renamed) | none | attack-runner side of the wire |
| port3 | `lab-attack`: a **new plain bridge** network (not a Cloud) | none | OPNsense side of the wire |
| OPNsense OPT1 (vtnet2) | moved from the Cloud1 network to the new bridge `lab-attack` | 10.10.30.1/24 (unchanged) | gateway of the attack segment |

Re-linking, in this order, with OPNsense and the FortiGate stopped:
1. Rename the Cloud1 network from `lab-attack` to `runner-edge`.
2. Add a bridge network `lab-attack` and move OPNsense vtnet2 onto it.
3. Link FortiGate port2 to `runner-edge` and port3 to `lab-attack`.
4. Check on the EVE shell that `brctl show pnet1` lists `eth1` and the FortiGate's port2 only, with no OPNsense
   interface, so the only path from 10.10.30.50 to 10.10.30.1 is through the FortiGate.

No address changes anywhere. Until the FortiGate exists, leave the Cloud1 network linked to OPNsense as it is.

Steps (on Omar's laptop, together on a call):

1. **Trial activation (only internet moment):** port1 on `setup-nat`, boot, log in as `admin` and set a new
   password (keep it out of the repo). In the GUI, activate the free permanent trial with the FortiCloud account.
   Run `get system status` and note the licence line and its limits; the trial is small, so check that it allows the
   three ports and two policies below. Then shut down, move port1 to `lab-mgmt`, and delete the `setup-nat` link.
2. **Base settings (CLI):**

   ```
   config system global
       set hostname "fortigate"            # A-01 asset register and the normalizer use devname
       set timezone <UTC from the list>    # logs carry eventtime; the normalizer stores UTC
   end
   config system interface
       edit "port1"
           set mode static
           set ip 10.10.99.2 255.255.255.0
           set allowaccess ping https ssh
           set alias "mgmt"
       next
   end
   config router static
       edit 1
           set gateway 10.10.99.1          # only for NTP to DC01 through OPNsense
           set device "port1"
       next
   end
   config system ntp
       set ntpsync enable
       set type custom
       config ntpserver
           edit 1
               set server "10.10.20.10"
           next
       end
   end
   ```

3. **Virtual wire and policies:** a pair `vwp-attack` with members port2 and port3, then two policies,
   port2 → port3 and port3 → port2, source/destination `all`, service `ALL`, action accept, **log all sessions**
   (`set logtraffic all`). Accepting everything is on purpose: the FortiGate is here to see and log, and to block
   only when SOAR quarantines an address.
4. **Syslog to the services host (port 5515, LAB_SETUP §7):**

   ```
   config log syslogd setting
       set status enable
       set server "10.10.99.10"
       set port 5515
       set mode udp
       set format default                  # key=value lines: the parser in services/blue/blue/normalize/network.py
   end
   ```

5. **API user for SOAR (H-07):** a REST API admin `soar` with trusted host 10.10.99.10/32 only, and an admin profile
   that can read and change user quarantine (the driver calls `/api/v2/monitor/user/banned`). Generate the token
   with `execute api-user generate-key soar` and put it in the services host's `.env` as `FORTIGATE_API_TOKEN`
   (never in the repo). Export the FortiGate's HTTPS certificate for `SOAR_CA_BUNDLE`; the API check fails if the
   certificate does not name 10.10.99.2, so make a certificate for that address if the default one does not.
6. **OPNsense:** allow 10.10.99.2 → 10.10.20.10 UDP 123 (NTP) on OPT3; the rest of lab-mgmt stays as in section 3.
7. **Check:** from the attack-runner (10.10.30.50), `curl http://10.10.10.20` or an `nmap` of DC01: the FortiGate shows the sessions in
   Log & Report → Forward Traffic, and (once H-05 runs) `fortigate.syslog` rows reach `blue.raw_events`. Then save a
   new `clean-baseline`.

To confirm on the device (not checked yet): the exact trial limits, that the trial allows a virtual wire pair, and
the admin profile setting that allows the quarantine API. If the trial does not allow the virtual wire, the fallback
is to log only (FortiGate on `lab-mgmt` with syslog from a test policy) and say so in the report.

**Cisco ASA (H-04, second vendor option):** no ASAv in EVE (the CML-Free licence keeps it inside CML). If time allows,
a parser for ASA syslog tested on labelled sample logs, stated as such in the report.

## 6. Done when (H-03 acceptance)

| Check | Where |
|---|---|
| Every node boots and reaches its gateway; `setup-nat` deleted | EVE topology |
| P3: `ping 8.8.8.8` fails from the attack-runner and LNX-APP01 | Omar's laptop with Wi-Fi off, LNX-APP01 console |
| P7: clocks within 2 s of DC01 | `chronyc tracking`, `w32tm /query /status` |
| Each scenario run once from the attack-runner leaves logs | DC01 Security/Sysmon, LNX-APP01 `audit.log` + `auth.log`, OPNsense Suricata + Unbound logs |
| `clean-baseline` copy of the EVE VM taken while off | Omar's laptop |

Evidence goes to `docs/evidence/infra/` with the date and host in the file name.
