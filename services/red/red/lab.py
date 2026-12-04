"""Lab target base URLs (Y-04 proxy ports), so that traffic shows up in the proxy log.

A convenience only: the scope guard still checks every request.
"""

from typing import Final

JUICE_SHOP: Final = "http://127.0.0.1:8080"
CRAPI: Final = "http://127.0.0.1:8081"
ASSIST_CHAT: Final = "http://127.0.0.1:8082"
OOB_LISTENER: Final = "http://127.0.0.1:8088"
# Address a TARGET container reaches, for an SSRF callback it must fetch itself. 127.0.0.1
# would be the target's own loopback, so the lab-internal address is used instead. In scope
# via 172.30.0.0/24. The proxy maps 127.0.0.1:8088 -> this same listener for our own lookups.
OOB_LISTENER_INTERNAL: Final = "http://172.30.0.50:8080"
