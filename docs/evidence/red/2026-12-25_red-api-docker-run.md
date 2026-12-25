# `red-api` in Docker, 25 December 2026 (Y-13)

Code: `main` at `1c98b08`. Windows 11, Docker Desktop. Compose project `triadclean-red` (deviation: separate name and empty
volumes, so no test data reaches the `triad` database). `.env` of the repository folder, values not printed. Docker build
cache was present.

## Verdict: build PASS, run FAIL

| Step | Result |
|---|---|
| `docker compose --profile targets --profile base up -d --wait` | pass, targets healthy |
| `docker compose --profile red build red-api` | **pass** |
| `docker compose --profile red up --exit-code-from red-api red-api` | **fail**, exit 1, `httpx.ConnectError: Connection refused` |
| second run with `grc-api` healthy (deviation, see below) | **fail**, exit 1, same error |

`--exit-code-from` was added to the `up` command to get the exit code.

The second run added `grc-api` from the open fix branch `fix/419-grc-api-docker-start` (PR #229), because `grc-api` on
`main` crash-loops in Docker. A working GRC did not change the result.

## Cause

The traceback ends in `chain.run_chain(http, base_url=CRAPI)`, before anything is sent to GRC. `services/red/red/lab.py`
sets `CRAPI = "http://127.0.0.1:8081"`. That address is the proxy port published on the host. Inside the `red-api`
container, `127.0.0.1` is the container itself, where nothing listens.

So the image builds, but the container cannot run the attack chain. The export to GRC was not reached. No finding was
produced. Running the script on the host was not repeated here. A fix needs an in-lab address for the container that the
scope guard already allows (`172.30.0.0/24`), and still through the proxy. That is not done.

## Output of `red-api`, first run

```text
red-api-1  | Traceback (most recent call last):
red-api-1  |   File "/usr/local/lib/python3.12/site-packages/httpx/_transports/default.py", line 101, in map_httpcore_exceptions
red-api-1  |     yield
red-api-1  |   File "/usr/local/lib/python3.12/site-packages/httpx/_transports/default.py", line 250, in handle_request
red-api-1  |     resp = self._pool.handle_request(req)
red-api-1  |            ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
red-api-1  |   File "/usr/local/lib/python3.12/site-packages/httpcore/_sync/connection_pool.py", line 256, in handle_request
red-api-1  |     raise exc from None
red-api-1  |   File "/usr/local/lib/python3.12/site-packages/httpcore/_sync/connection_pool.py", line 236, in handle_request
red-api-1  |     response = connection.handle_request(
red-api-1  |                ^^^^^^^^^^^^^^^^^^^^^^^^^^
red-api-1  |   File "/usr/local/lib/python3.12/site-packages/httpcore/_sync/connection.py", line 101, in handle_request
red-api-1  |     raise exc
red-api-1  |   File "/usr/local/lib/python3.12/site-packages/httpcore/_sync/connection.py", line 78, in handle_request
red-api-1  |     stream = self._connect(request)
red-api-1  |              ^^^^^^^^^^^^^^^^^^^^^^
red-api-1  |   File "/usr/local/lib/python3.12/site-packages/httpcore/_sync/connection.py", line 124, in _connect
red-api-1  |     stream = self._network_backend.connect_tcp(**kwargs)
red-api-1  |              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
red-api-1  |   File "/usr/local/lib/python3.12/site-packages/httpcore/_backends/sync.py", line 207, in connect_tcp
red-api-1  |     with map_exceptions(exc_map):
red-api-1  |          ^^^^^^^^^^^^^^^^^^^^^^^
red-api-1  |   File "/usr/local/lib/python3.12/contextlib.py", line 158, in __exit__
red-api-1  |     self.gen.throw(value)
red-api-1  |   File "/usr/local/lib/python3.12/site-packages/httpcore/_exceptions.py", line 14, in map_exceptions
red-api-1  |     raise to_exc(exc) from exc
red-api-1  | httpcore.ConnectError: [Errno 111] Connection refused
red-api-1  |
red-api-1  | The above exception was the direct cause of the following exception:
red-api-1  |
red-api-1  | Traceback (most recent call last):
red-api-1  |   File "/app/scripts/export_chain_to_grc.py", line 132, in <module>
red-api-1  |     main()
red-api-1  |   File "/app/scripts/export_chain_to_grc.py", line 128, in main
red-api-1  |     sys.exit(run(sys.argv[1:]))
red-api-1  |              ^^^^^^^^^^^^^^^^^
red-api-1  |   File "/app/scripts/export_chain_to_grc.py", line 99, in run
red-api-1  |     result = chain.run_chain(http, base_url=CRAPI)
red-api-1  |              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
red-api-1  |   File "/app/red/domains/web/chain_leaked_token_bola_admin.py", line 87, in run_chain
red-api-1  |     step1 = check_weak_jwt(http, base_url=base)
red-api-1  |             ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
red-api-1  |   File "/app/red/domains/web/token_checks.py", line 190, in check_weak_jwt
red-api-1  |     _signup(http, base, email)
red-api-1  |   File "/app/red/domains/web/token_checks.py", line 59, in _signup
red-api-1  |     result = http.request(
red-api-1  |              ^^^^^^^^^^^^^
red-api-1  |   File "/app/red/adapters/http.py", line 45, in request
red-api-1  |     response = self._client.request(
red-api-1  |                ^^^^^^^^^^^^^^^^^^^^^
red-api-1  |   File "/usr/local/lib/python3.12/site-packages/httpx/_client.py", line 825, in request
red-api-1  |     return self.send(request, auth=auth, follow_redirects=follow_redirects)
red-api-1  |            ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
red-api-1  |   File "/usr/local/lib/python3.12/site-packages/httpx/_client.py", line 914, in send
red-api-1  |     response = self._send_handling_auth(
red-api-1  |                ^^^^^^^^^^^^^^^^^^^^^^^^^
red-api-1  |   File "/usr/local/lib/python3.12/site-packages/httpx/_client.py", line 942, in _send_handling_auth
red-api-1  |     response = self._send_handling_redirects(
red-api-1  |                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
red-api-1  |   File "/usr/local/lib/python3.12/site-packages/httpx/_client.py", line 979, in _send_handling_redirects
red-api-1  |     response = self._send_single_request(request)
red-api-1  |                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
red-api-1  |   File "/usr/local/lib/python3.12/site-packages/httpx/_client.py", line 1014, in _send_single_request
red-api-1  |     response = transport.handle_request(request)
red-api-1  |                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
red-api-1  |   File "/app/red/net/http.py", line 53, in handle_request
red-api-1  |     return self._inner.handle_request(_pinned(request, target, self.run_id, self.attack_stage))
red-api-1  |            ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
red-api-1  |   File "/usr/local/lib/python3.12/site-packages/httpx/_transports/default.py", line 249, in handle_request
red-api-1  |     with map_httpcore_exceptions():
red-api-1  |          ^^^^^^^^^^^^^^^^^^^^^^^^^
red-api-1  |   File "/usr/local/lib/python3.12/contextlib.py", line 158, in __exit__
red-api-1  |     self.gen.throw(value)
red-api-1  |   File "/usr/local/lib/python3.12/site-packages/httpx/_transports/default.py", line 118, in map_httpcore_exceptions
red-api-1  |     raise mapped_exc(message) from exc
red-api-1  | httpx.ConnectError: [Errno 111] Connection refused
```

## Output of `red-api`, second run (last lines)

```text
red-api-1  |     response = transport.handle_request(request)
red-api-1  |                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
red-api-1  |   File "/app/red/net/http.py", line 53, in handle_request
red-api-1  |     return self._inner.handle_request(_pinned(request, target, self.run_id, self.attack_stage))
red-api-1  |            ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
red-api-1  |   File "/usr/local/lib/python3.12/site-packages/httpx/_transports/default.py", line 249, in handle_request
red-api-1  |     with map_httpcore_exceptions():
red-api-1  |          ^^^^^^^^^^^^^^^^^^^^^^^^^
red-api-1  |   File "/usr/local/lib/python3.12/contextlib.py", line 158, in __exit__
red-api-1  |     self.gen.throw(value)
red-api-1  |   File "/usr/local/lib/python3.12/site-packages/httpx/_transports/default.py", line 118, in map_httpcore_exceptions
red-api-1  |     raise mapped_exc(message) from exc
red-api-1  | httpx.ConnectError: [Errno 111] Connection refused
red-api-1 exited with code 1
```
