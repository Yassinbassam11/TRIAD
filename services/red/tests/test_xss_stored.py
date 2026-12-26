"""Y-09 (standalone addition): the stored-XSS payload carries the token and beacon (browser
run is the lab test) -- same split as test_xss_callback.py."""

import pytest
from red.domains.web import xss_stored

pytestmark = pytest.mark.unit

LISTENER = "http://127.0.0.1:8088"


def test_entry_carries_the_beacon_with_the_token():
    fields, payload = xss_stored.build_guestbook_entry(LISTENER, "tabc123")
    assert "/xss/tabc123" in payload
    assert "<script>" in payload  # a real tag, not just an escaped string


def test_entry_fields_carry_the_message_and_a_name():
    fields, payload = xss_stored.build_guestbook_entry(LISTENER, "tabc123", name="probe")
    assert fields["txtName"] == "probe"
    assert fields["mtxMessage"] == payload
    assert fields["btnSign"] == "Sign Guestbook"
