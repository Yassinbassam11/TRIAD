"""Y-06: the reflected-XSS payload carries the token and beacon (browser run is the lab test)."""

from urllib.parse import quote

import pytest
from red.domains.web.xss_callback import build_search

pytestmark = pytest.mark.unit

BASE = "http://127.0.0.1:8080"
LISTENER = "http://127.0.0.1:8088"


def test_payload_beacons_the_listener_with_the_token():
    url, payload = build_search(BASE, LISTENER, "tabc123")
    assert "/xss/tabc123" in payload
    assert "onerror=" in payload  # runs a real JS handler, not just HTML injection


def test_search_url_carries_the_encoded_payload():
    url, payload = build_search(BASE, LISTENER, "tabc123")
    assert url.startswith(f"{BASE}/#/search?q=")
    assert quote(payload) in url
