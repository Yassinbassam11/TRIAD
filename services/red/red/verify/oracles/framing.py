"""Framing oracle (Y-06): may another site put this page in a frame (clickjacking)?

Browser rules, in order: if an enforced CSP has `frame-ancestors`, it decides and
X-Frame-Options is ignored. Otherwise X-Frame-Options DENY or SAMEORIGIN protects; anything
else (missing, ALLOW-FROM, a typo) does not. Content-Security-Policy-Report-Only never blocks.

This proves the headers allow framing. It does not prove that a click does harm.
"""

from red.adapters.http import HttpResult
from red.verify.oracle import Oracle, Proof, Verdict

# Sources that let any site frame the page.
OPEN_SOURCES = frozenset({"*", "http:", "https:", "http://*", "https://*"})
SAFE_XFO = frozenset({"deny", "sameorigin"})


def _frame_ancestors(csp: str) -> list[list[str]]:
    """Source list of every `frame-ancestors` directive. Commas separate policies."""
    found = []
    for policy in csp.split(","):
        for directive in policy.split(";"):
            words = directive.lower().split()
            if words and words[0] == "frame-ancestors":
                found.append(words[1:])
                break  # a repeated directive in one policy is ignored
    return found


def _is_protected(csp: str, xfo: str) -> bool:
    ancestors = _frame_ancestors(csp)
    if ancestors:
        # All policies apply, so one restrictive list is enough. An empty list means 'none'.
        return any(not OPEN_SOURCES.intersection(sources) for sources in ancestors)
    return bool(SAFE_XFO.intersection(value.strip().lower() for value in xfo.split(",")))


class FramingOracle(Oracle):
    name = "framing_headers"

    def __init__(self, result: HttpResult, *, requests: list[dict] | None = None) -> None:
        self._result = result
        self._requests = requests or []

    def judge(self) -> tuple[Verdict, Proof]:
        expected = "a 200 HTML page with no frame-ancestors or X-Frame-Options that blocks other sites"
        content_type = self._result.headers.get("content-type", "")
        csp = self._result.headers.get("content-security-policy", "")
        xfo = self._result.headers.get("x-frame-options", "")
        observed = (
            f"status={self._result.status} content-type={content_type!r} "
            f"x-frame-options={xfo!r} content-security-policy={csp[:300]!r}"
        )
        if self._result.status != 200 or not content_type.lower().startswith("text/html"):
            verdict = Verdict.INCONCLUSIVE  # not a page a user could be tricked into clicking
        elif _is_protected(csp, xfo):
            verdict = Verdict.REJECTED
        else:
            verdict = Verdict.VERIFIED
        return verdict, Proof(self.name, expected, observed, self._requests)
