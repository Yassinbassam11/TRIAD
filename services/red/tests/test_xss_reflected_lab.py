"""`xss_reflected` live, against DVWA's own XSS (Reflected) page. Confirmed by hand before
writing this test (logged in, security=low):

    ?name=<script>alert(1)</script>
    -> response body contains "Hello <script>alert(1)</script>" verbatim, no HTML-encoding.

See test_sqli_error_based_lab.py for how to run this from a container."""

import os

import pytest
from red.adapters.http import HttpTool
from red.domains.web import dvwa_auth, xss_reflected

DVWA = xss_reflected.DVWA_INTERNAL

pytestmark = [
    pytest.mark.lab,
    pytest.mark.slow,
    pytest.mark.skipif(os.environ.get("TRIAD_LAB") != "1", reason="needs the lab: set TRIAD_LAB=1"),
]


def test_reflected_probe_finds_the_real_xss_on_dvwa():
    with HttpTool("EXR-20261226-LAB") as http:
        assert dvwa_auth.login_and_set_security_low(http, DVWA), "DVWA login/security setup failed"
        finding = xss_reflected.run(http, base_url=DVWA)
    assert finding is not None, "the reflected probe did not verify the known DVWA xss"
    assert finding.candidate.cwe_id == "CWE-79"
    print(f"\nxss_reflected verdict={finding.verdict.value} title={finding.candidate.title!r}")
