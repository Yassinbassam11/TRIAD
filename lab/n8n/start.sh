#!/bin/sh
# Start n8n with the flow and credentials of this folder (H-13). The secrets come from .env through compose; they are
# written to a file only for the import, and n8n stores them encrypted.
set -eu
umask 077
node -e '
const e = process.env;
for (const name of ["N8N_RELAY_KEY", "N8N_ENCRYPTION_KEY", "APPROVAL_FORM_USER", "APPROVAL_FORM_PASSWORD"])
  if (!e[name]) { console.error(name + " is not set in .env"); process.exit(1); }
console.log(JSON.stringify([
  { id: "triadRelayKey001", name: "TRIAD relay key", type: "httpHeaderAuth",
    data: { name: "X-N8N-Key", value: e.N8N_RELAY_KEY } },
  { id: "triadFormLogin01", name: "TRIAD analyst", type: "httpBasicAuth",
    data: { user: e.APPROVAL_FORM_USER, password: e.APPROVAL_FORM_PASSWORD } },
]));' > /tmp/credentials.json
n8n import:credentials --input=/tmp/credentials.json
rm /tmp/credentials.json
n8n import:workflow --input=/flow/approval.json
n8n publish:workflow --id=triadApproval001
unset N8N_RELAY_KEY APPROVAL_FORM_PASSWORD
exec n8n start
