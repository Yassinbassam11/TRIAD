"""`xss_stored` live, against DVWA's own guestbook (XSS Stored). Confirmed by hand before
writing this module and this test (logged in, security=low): a POSTed `<script>` comment comes
back unescaped on a later, independent GET of the same page -- real persistence, not just a
single echo.

Two addresses only matter inside the container this runs in (no host-published DVWA or OOB
listener port -- see docs/evidence/red/2026-12-24_unseen-target-dvwa.md): `base_url` is DVWA's
own lab-internal address (the module's default), and `listener` must be the lab-internal OOB
listener address, because the scoped browser's requests are re-sent by this same process, not
by Chromium's own network stack (see `xss_callback.py`'s own docstring for why) -- so they go
wherever THIS process can reach, same as every other request here.

See test_sqli_error_based_lab.py for how to run this from a container (same one, but this test
also needs Playwright/Chromium, already baked into the red-api image)."""

import asyncio
import os

import pytest
from red.domains.web import xss_stored

OOB_LISTENER_INTERNAL = "http://172.30.0.50:8080"

pytestmark = [
    pytest.mark.lab,
    pytest.mark.slow,
    pytest.mark.skipif(os.environ.get("TRIAD_LAB") != "1", reason="needs the lab: set TRIAD_LAB=1"),
]


def test_stored_probe_finds_the_real_persistent_xss_on_dvwa():
    run_id = "EXR-20261226-LAB"
    finding = asyncio.run(xss_stored.run(run_id, listener=OOB_LISTENER_INTERNAL))
    assert finding is not None, "the stored probe did not verify the known DVWA persistent xss"
    assert finding.candidate.cwe_id == "CWE-79"
    print(f"\nxss_stored verdict={finding.verdict.value} title={finding.candidate.title!r}")
