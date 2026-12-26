"""`sqli_error_based` live, against DVWA's own SQL Injection page (MariaDB backend, a different
database than Juice Shop's SQLite). Confirmed by hand before writing this test:

    curl ".../vulnerabilities/sqli/?id=1'&Submit=Submit"  (logged in, security=low)
    -> "You have an error in your SQL syntax; ... MariaDB ..."

DVWA has no published host port (docs/evidence/red/2026-12-24_unseen-target-dvwa.md), so this
must run from inside a container on the lab_targets network, e.g.:

    docker compose --profile red build red-api
    docker run --rm --network triad_lab_targets -v <repo>/services/red/red:/app/red \
        -v <repo>/services/red/tests:/app/tests -e TRIAD_LAB=1 --entrypoint python \
        triad-red-api:latest -m pytest tests/test_sqli_error_based_lab.py -m lab -v
"""

import os

import pytest
from red.adapters.http import HttpTool
from red.domains.web import dvwa_auth, sqli_error_based

DVWA = sqli_error_based.DVWA_INTERNAL

pytestmark = [
    pytest.mark.lab,
    pytest.mark.slow,
    pytest.mark.skipif(os.environ.get("TRIAD_LAB") != "1", reason="needs the lab: set TRIAD_LAB=1"),
]


def test_error_based_probe_finds_the_real_sqli_on_dvwa():
    with HttpTool("EXR-20261226-LAB") as http:
        assert dvwa_auth.login_and_set_security_low(http, DVWA), "DVWA login/security setup failed"
        finding = sqli_error_based.run(http, base_url=DVWA)
    assert finding is not None, "the error-based probe did not verify the known DVWA sqli"
    assert finding.candidate.cwe_id == "CWE-89"
    print(f"\nsqli_error_based verdict={finding.verdict.value} title={finding.candidate.title!r}")
