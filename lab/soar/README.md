# lab/soar: files the blue-soar service needs (H-07)

`blue-soar` mounts `SOAR_SECRETS_DIR` (default `lab/soar/secrets/`) read-only at `/run/soar`. Git ignores the
`secrets/` folder: nothing in it is ever committed. Put these files there on the services host:

| File | What | Setting in `.env` |
|---|---|---|
| `triad-soar_ed25519` | private SSH key of the `triad-soar` user on LNX-APP01 (`ssh-keygen -t ed25519`; only the public key goes to LNX-APP01) | `LINUX_SSH_KEY_PATH=/run/soar/triad-soar_ed25519` |
| `known_hosts` | LNX-APP01's host key, in PowerShell: `ssh-keyscan -t ed25519 10.10.20.30 \| Out-File -Encoding ascii lab\soar\secrets\known_hosts` (not `>`, which writes UTF-16 there), then compare the fingerprint with the one shown on LNX-APP01's console. Until then keep an empty file: without it `blue-soar` does not start, and empty means every host key is refused | `LINUX_SSH_KNOWN_HOSTS=/run/soar/known_hosts` |
| `lab-ca.pem` | the lab CA certificate from `python scripts/lab/make_lab_certs.py`, which also writes one web certificate per device for 10.10.99.1 and 10.10.99.2 (import those on OPNsense and the FortiGate, then delete their `.key` files here). The devices' own self-signed certificates do not name their IP address, so the TLS check would fail with them | `SOAR_CA_BUNDLE=/run/soar/lab-ca.pem` |

The OPNsense key and secret, the FortiGate token and the WinRM password stay in `.env`, typed in by hand (Omar at the
cable meeting, `docs/lab/ACCEPTANCE_RUN.md`).
