"""Clickjacking check (Y-06): framing headers on an HTML page. Targets Juice Shop by default."""

from red.adapters.http import HttpTool
from red.lab import JUICE_SHOP
from red.verify.export_gate import keep
from red.verify.oracle import Candidate, VerifiedFinding
from red.verify.oracles.framing import FramingOracle


def _candidate(url: str) -> Candidate:
    return Candidate(
        domain="web_session",
        title="Page can be framed by another site (clickjacking)",
        cwe_id="CWE-1021",
        stride_category="Tampering",
        mitre_technique_id="T1190",
        target=url,
        severity="low",
    )


def run(http: HttpTool, *, base_url: str = JUICE_SHOP, path: str = "/") -> VerifiedFinding | None:
    url = base_url.rstrip("/") + path
    result = http.request("GET", url)
    verdict, proof = FramingOracle(result, requests=[{"method": "GET", "path": path}]).judge()
    return keep(_candidate(url), verdict, proof)
