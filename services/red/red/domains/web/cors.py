"""CORS misconfiguration check (Y-06). Targets Juice Shop by default."""

from red.adapters.http import HttpTool
from red.lab import JUICE_SHOP
from red.verify.export_gate import keep
from red.verify.oracle import Candidate, VerifiedFinding
from red.verify.oracles.cors import CorsOracle

# Only ever sent as a header value. `.invalid` never resolves (RFC 2606).
EVIL_ORIGIN = "https://evil.invalid"
DEFAULT_PATH = "/rest/user/whoami"


def _candidate(url: str) -> Candidate:
    return Candidate(
        domain="web_session",
        title="CORS reflects any origin with credentials",
        cwe_id="CWE-942",
        stride_category="Information Disclosure",
        mitre_technique_id="T1190",
        target=url,
        severity="high",
    )


def run(http: HttpTool, *, base_url: str = JUICE_SHOP, path: str = DEFAULT_PATH) -> VerifiedFinding | None:
    url = base_url.rstrip("/") + path
    result = http.request("GET", url, headers={"Origin": EVIL_ORIGIN})
    verdict, proof = CorsOracle(
        result, EVIL_ORIGIN, requests=[{"method": "GET", "path": path, "note": f"Origin: {EVIL_ORIGIN}"}],
    ).judge()
    return keep(_candidate(url), verdict, proof)
