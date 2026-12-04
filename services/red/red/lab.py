"""Lab target base URLs (Y-04 proxy ports), so that traffic shows up in the proxy log.

A convenience only: the scope guard still checks every request.
"""

from typing import Final

JUICE_SHOP: Final = "http://127.0.0.1:8080"
CRAPI: Final = "http://127.0.0.1:8081"
ASSIST_CHAT: Final = "http://127.0.0.1:8082"
OOB_LISTENER: Final = "http://127.0.0.1:8088"
