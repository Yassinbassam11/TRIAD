"""`sqli_generic` live, against a real target it was never hand-fitted to: Juice Shop's own
product search (`/rest/products/search?q=...`), a different SQLi surface than `sqli_blind`
covers (the login field). Confirmed by hand before writing this test:

    curl "http://127.0.0.1:8080/rest/products/search?q=apple'"
    -> 500, "Error: SQLITE_ERROR: near \"'\": syntax error"
    curl "http://127.0.0.1:8080/rest/products/search?q=%27))--"  vs  ?q=apple
    -> 34158 bytes vs 1617 bytes

Run: docker compose --profile red up -d   (wait for juice-shop healthy)
     TRIAD_LAB=1 pytest services/red -m lab
"""

import os

import pytest
from red.adapters.http import HttpTool
from red.domains.web import sqli_generic
from red.lab import JUICE_SHOP

pytestmark = [
    pytest.mark.lab,
    pytest.mark.slow,
    pytest.mark.skipif(os.environ.get("TRIAD_LAB") != "1", reason="needs the lab: set TRIAD_LAB=1"),
]


def test_generic_probe_finds_the_real_search_sqli_on_juice_shop():
    with HttpTool("EXR-20261225-LAB") as http:
        finding = sqli_generic.run(http, base_url=JUICE_SHOP, path="/rest/products/search?q=apple")
    assert finding is not None, "the generic probe did not verify the known search SQLi"
    assert finding.candidate.cwe_id == "CWE-89"
    print(f"\nsqli_generic verdict={finding.verdict.value} title={finding.candidate.title!r}")


def test_generic_probe_finds_nothing_on_the_static_front_page():
    """Negative control: the Angular shell at `/` has no server-rendered form and no query
    string -- discovery should find nothing to test, not invent a finding."""
    with HttpTool("EXR-20261225-LAB") as http:
        finding = sqli_generic.run(http, base_url=JUICE_SHOP, path="/")
    assert finding is None
