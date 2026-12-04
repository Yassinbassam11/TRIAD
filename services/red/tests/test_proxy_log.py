import pytest
from conftest import RUN_ID
from red.adapters.proxy_log import ProxyEntry, entries_for_run, parse_access_log

pytestmark = pytest.mark.unit

# One line in the triad_json format of lab/proxy/nginx/triad.conf (Y-04).
LINE = (
    '{"time":"2026-12-15T10:00:00+00:00","run_id":"%s","client":"172.29.0.1",'
    '"port":"8080","host":"127.0.0.1:8080","method":"GET","uri":"/rest/products/search?q=a",'
    '"status":200,"bytes":512,"request_time":0.012,"user_agent":"python-httpx/0.28.1"}'
)


def test_parse_filter_and_skip_broken_lines():
    lines = [LINE % RUN_ID, "", "not json", '{"time":"x"}', "[1]", (LINE % RUN_ID)[:40], LINE % ""]
    entries = parse_access_log(lines)
    assert len(entries) == 2
    assert entries_for_run(entries, RUN_ID) == [ProxyEntry(
        "2026-12-15T10:00:00+00:00", RUN_ID, 8080, "127.0.0.1:8080", "GET", "/rest/products/search?q=a", 200,
    )]
