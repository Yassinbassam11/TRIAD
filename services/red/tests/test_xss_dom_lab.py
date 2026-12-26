"""`xss_dom` live, against DVWA's own XSS (DOM) page -- the one variant that cannot be proven
by `HttpTool` alone (see the module docstring: the vulnerable code is a client-side script that
reads `document.location.href` itself and `document.write`s it, unescaped; an HTTP client only
ever sees that static script text, no matter the `default=` value sent). Proven here the same
way `xss_stored.py`'s persistence claim is: a real browser, a real OOB listener hit.

See test_xss_stored_lab.py for why the lab-internal OOB listener address is required here."""

import asyncio
import os

import pytest
from red.domains.web import xss_dom

OOB_LISTENER_INTERNAL = "http://172.30.0.50:8080"

pytestmark = [
    pytest.mark.lab,
    pytest.mark.slow,
    pytest.mark.skipif(os.environ.get("TRIAD_LAB") != "1", reason="needs the lab: set TRIAD_LAB=1"),
]


def test_dom_probe_finds_the_real_dom_xss_on_dvwa():
    run_id = "EXR-20261226-LAB"
    finding = asyncio.run(xss_dom.run(run_id, listener=OOB_LISTENER_INTERNAL))
    assert finding is not None, "the DOM probe did not verify the known DVWA dom-xss"
    assert finding.candidate.cwe_id == "CWE-79"
    print(f"\nxss_dom verdict={finding.verdict.value} title={finding.candidate.title!r}")
