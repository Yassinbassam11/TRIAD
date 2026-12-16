"""H-06 part 3: GRC asset enrichment and the raw_events -> events batch logic (no database needed)."""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
import yaml
from blue.normalize.enrich import AssetEnricher, fetch_profiles, profile_address
from blue.normalize.worker import process
from jsonschema import Draft202012Validator

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parents[3]
VALIDATOR = Draft202012Validator(
    json.loads((ROOT / "contracts/schemas/normalized_event.schema.json").read_text(encoding="utf-8")))
PROFILES = json.loads((ROOT / "contracts/examples/valid/asset_profiles.json").read_text(encoding="utf-8"))
BEFORE_EXPIRY = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)      # example valid_until: 21:00 that day
DC01_RECORD = json.loads((ROOT / "tests/fixtures/windows/DC01_h03-verify_security.jsonl")
                         .read_text(encoding="utf-8").splitlines()[0])
FILTERLOG = ('<134>1 2026-12-08T10:00:00.120Z opnsense.horusmart.lab filterlog 1 - - '
             "96,,,b7e1,vtnet2,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,10.10.30.50,10.10.20.30,51234,22,0,S,1,,64240,,")


class FakeGrc:
    def __init__(self, response=PROFILES):
        self.response, self.calls = response, 0

    def __call__(self):
        self.calls += 1
        if isinstance(self.response, Exception):
            raise self.response
        return self.response


def clock(start=BEFORE_EXPIRY):
    moments = {"now": start}
    return moments, lambda: moments["now"]


def test_dc01_event_gets_tier_1_asset():
    moments, now = clock()
    rows = [(7, "windows_security.dc01", "windows_security", DC01_RECORD)]
    result = process(rows, AssetEnricher(FakeGrc(), now), after=6)
    (raw_id, event), = result.events
    assert (raw_id, event["asset_id"], event["criticality_tier"], event["stale_context"]) == (7, "AST-DC01", 1, False)
    assert VALIDATOR.is_valid(event)
    assert (result.read, result.normalized, result.dead, result.last_raw_id) == (1, 1, [], 7)


def test_firewall_event_matches_the_destination_ip():
    _, now = clock()
    event = process([(1, "opnsense.syslog", "opnsense", {"message": FILTERLOG})], AssetEnricher(FakeGrc(), now), 0)
    assert event.events[0][1]["asset_id"] == "AST-LNX-APP01"


def test_unparsed_and_broken_rows_go_to_dead_letter():
    _, now = clock()
    rows = [(1, "opnsense.syslog", "opnsense", {"message": "junk"}),
            (2, "windows_security.dc01", "windows_security", {"event_id": "x", "data": {}}),   # int() fails
            (3, "legacy.misc", "legacy", {"log": "x"})]   # every API source has a parser now; safety net
    result = process(rows, AssetEnricher(FakeGrc(), now), 0)
    assert (result.read, result.normalized, result.last_raw_id) == (3, 0, 3)
    assert [(raw_id, reason.split(':')[0]) for raw_id, _, reason, _ in result.dead] == [
        (1, "format not recognised"), (2, "parser error"), (3, "no parser for source legacy")]


def test_profiles_are_cached_until_valid_until():
    moments, now = clock()
    grc = FakeGrc()
    enricher = AssetEnricher(grc, now)
    for _ in range(3):
        enricher.refresh()
    assert grc.calls == 1
    moments["now"] = BEFORE_EXPIRY + timedelta(hours=10)                     # past valid_until
    enricher.refresh()
    assert grc.calls == 2


def test_grc_down_keeps_cached_profiles_and_marks_stale():
    moments, now = clock()
    grc = FakeGrc()
    enricher = AssetEnricher(grc, now)
    enricher.refresh()
    grc.response = httpx.ConnectError("grc-api down")
    moments["now"] = BEFORE_EXPIRY + timedelta(hours=10)
    event = process([(1, "windows_security.dc01", "windows_security", DC01_RECORD)], enricher, 0).events[0][1]
    assert (event["asset_id"], event["stale_context"]) == ("AST-DC01", True)
    calls = grc.calls
    enricher.refresh()                                                      # no retry within RETRY
    assert grc.calls == calls


def test_no_profiles_at_all_is_stale_without_asset():
    _, now = clock()
    enricher = AssetEnricher(FakeGrc(httpx.ConnectError("down")), now)
    event = process([(1, "windows_security.dc01", "windows_security", DC01_RECORD)], enricher, 0).events[0][1]
    assert (event["asset_id"], event["stale_context"]) == (None, True)
    assert VALIDATOR.is_valid(event)


def test_profile_address():
    assert profile_address("10.10.20.10") == "10.10.20.10"
    assert profile_address("http://shop.lab.horusmart:3000") == "shop.lab.horusmart"

@pytest.mark.parametrize("key, sent", [("blue-key", "blue-key"), ("", None)])
def test_profiles_are_requested_with_blues_own_key(key, sent):
    seen = {}

    def grc(request):
        seen["path"], seen["key"] = request.url.path, request.headers.get("X-TRIAD-Key")
        return httpx.Response(200, json=PROFILES)

    body = fetch_profiles("http://grc-api:8000/", key, transport=httpx.MockTransport(grc))
    assert seen == {"path": "/api/v1/assets/profile", "key": sent} and body == PROFILES


def grc_answering(status: int):
    """A fetch function whose GRC always answers with this HTTP status."""
    def fetch():
        return fetch_profiles("http://grc-api:8000", "wrong", transport=httpx.MockTransport(
            lambda request: httpx.Response(status, json={"detail": "error"})))
    return fetch


def test_refused_key_counts_as_grc_unavailable_and_says_so(caplog):
    enricher = AssetEnricher(grc_answering(401), lambda: BEFORE_EXPIRY)
    with caplog.at_level("WARNING", logger="blue.normalize.enrich"):
        assert enricher.enrich({"host_id": "DC01"})["stale_context"] is True
    assert "rejected our X-TRIAD-Key (401)" in caplog.text and "BLUE_API_KEY" in caplog.text
    assert "unavailable" not in caplog.text  # a wrong key is not reported as an outage


def test_grc_outage_is_not_reported_as_a_wrong_key(caplog):
    enricher = AssetEnricher(grc_answering(503), lambda: BEFORE_EXPIRY)
    with caplog.at_level("WARNING", logger="blue.normalize.enrich"):
        assert enricher.enrich({"host_id": "DC01"})["stale_context"] is True
    assert "GRC asset profiles unavailable" in caplog.text
    assert "X-TRIAD-Key" not in caplog.text

REGISTER = yaml.safe_load((ROOT / "data/horusmart/assets.yaml").read_text(encoding="utf-8"))["assets"]


@pytest.mark.parametrize("event, asset", [
    ({"host_id": "kali", "dst_ip": "127.0.0.1"}, None),                  # was AST-ASSIST-LLM (tier 3)
    ({"host_id": "ws01", "src_ip": "127.0.0.1"}, None),                  # loopback on a host not in the register
    ({"host_id": "proxy", "dst_ip": "127.0.0.1"}, "AST-WAF-PROXY"),      # hostname still matches first
    ({"host_id": "juice-shop", "src_ip": "127.0.0.1"}, "AST-SHOP-WEB"),
    ({"host_id": "kali", "dst_ip": "10.10.20.10"}, "AST-DC01"),          # real lab addresses still match
])
def test_loopback_never_picks_an_asset_by_ip(event, asset):
    enriched = AssetEnricher(lambda: {"profiles": REGISTER}, lambda: BEFORE_EXPIRY).enrich(event)
    assert enriched.get("asset_id") == asset


def test_an_address_shared_by_two_profiles_is_not_matched(caplog):
    profiles = [{"asset_id": "AST-A", "hostname": "a", "ip_or_url": "http://10.10.10.20:8080", "criticality_tier": 1},
                {"asset_id": "AST-B", "hostname": "b", "ip_or_url": "http://10.10.10.20:8081", "criticality_tier": 3},
                {"asset_id": "AST-C", "hostname": "c", "ip_or_url": "10.10.20.30", "criticality_tier": 2}]
    enricher = AssetEnricher(lambda: {"profiles": profiles}, lambda: BEFORE_EXPIRY)
    assert enricher.enrich({"host_id": "x", "dst_ip": "10.10.10.20"}).get("asset_id") is None
    assert enricher.enrich({"host_id": "x", "dst_ip": "10.10.20.30"})["asset_id"] == "AST-C"
    assert "10.10.10.20 is used by AST-A, AST-B" in caplog.text
