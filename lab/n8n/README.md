# lab/n8n: approval form in n8n (H-13, optional)

Owner: Hamza. Decision: D-030. Requirement: M07-02. A second way to answer an approval request; the SOC Analyst page
(O-08) stays the main one, and nothing depends on n8n.

```text
blue-gate (O-05)  <--poll, answer-->  blue-approval-relay  <--webhook, answer-->  n8n
 decides, never-block list             what an answer means                       shows the form and waits
                                              ^
                                        analyst's browser, http://127.0.0.1:8095
```

| Step | Who | What |
|---|---|---|
| 1 | gate | an action on a Tier 1/2 asset waits as `pending` |
| 2 | relay | reads the queue every 3 s and posts each new request to the n8n webhook |
| 3 | n8n | returns the form link, shows the form behind a password and waits `APPROVAL_TIMEOUT_MINUTES` (10) |
| 4 | n8n | sends `approve`, `reject` or `timeout` to the relay |
| 5 | relay | `timeout` becomes `rejected`; it answers the gate, which writes the audit log and calls blue-soar |

## Start

```powershell
docker compose --profile grc --profile blue --profile n8n up -d --build --wait
```

Open `http://127.0.0.1:8095` on the services host, choose a request and sign in with `APPROVAL_FORM_USER` and
`APPROVAL_FORM_PASSWORD` from `.env`. An `.env` from before H-13 needs the five lines of the block "Approval form in n8n"
in `.env.example`, with random values for the `change-me` ones. The profile is not part of `all`. n8n needs about 0.7 GB
of memory, so leave it out when the whole lab runs with the AI models.

## Why n8n decides nothing (D-030)

- The flow has four nodes: webhook, respond, wait, HTTP request. No IF, Switch or Code node; a test checks it.
- Tiers, the never-block list and the drivers stay in `blue/gate` and `blue/soar`. A `deny` never reaches n8n.
- n8n does not get the gate's key. Its own key is valid only at the relay, and only for a request that is waiting now.
- If n8n or the relay is down, the request stays pending: nothing is done, and the SOC page still works.
- If the SOC page answers first, the form's answer is refused (409).

## Isolation

- Image pinned by version and digest; telemetry, update checks, templates and community nodes off; no cloud nodes.
- n8n is only on the internal network `workflow`: no internet, no way to the gate, no host port. The relay passes on
  only `/form-waiting/<number>`, with its own page rules, so the page loads nothing from the internet.
- `start.sh` writes the secrets from `.env` into n8n's encrypted credentials at every start. The JSON has only their names.
- The editor is off, so n8n needs no account. To look at the flow, import `approval.json` into any n8n.

## Limits

- One analyst account for the form (synthetic, like the console's users). The audit log shows this account.
- A timeout is logged as actor `approval-timeout`, with the role `soc_analyst`, because the gate accepts only that role.
- After a restart of the relay a request gets a second form. The first answer counts, also the timeout of the old
  form, so a request can be rejected early but never approved by itself.
- n8n could be tricked into sending `approve` if somebody controls its container. The gate's own rules still hold.
