"""Token-handling oracles (Y-07, item 4): weak JWT signing, token-in-URL, and an exposed
backend endpoint. Each judges from evidence the engine gathered itself, never a flag it set.

All three share one shape: a baseline call that must NOT already return the real account's
data (so the endpoint is not simply open to anyone), and an attempt call that must succeed
AND return the expected caller's own claim -- a bare 200 or a generic-looking body is not
enough, since that could just mean the endpoint allows anonymous access regardless of what
we sent. The baseline is judged by whether it leaked the real claim, not by its status code:
a real target may refuse with 401, 403, or even an unrelated 404 from an unauthenticated
code path, and any of those is a valid "did not already work" baseline.
"""

from collections.abc import Callable

from red.adapters.http import HttpResult
from red.verify.oracle import Oracle, Proof, Verdict

ExtractClaim = Callable[[HttpResult], object]
ExtractRecords = Callable[[HttpResult], object]


class AlgNoneJwtOracle(Oracle):
    """Weak JWT signing: does the server accept a re-signed `alg: none` token with no
    signature at all, as if it still proved who the caller is?
    """

    name = "jwt_alg_none_accepted"

    def __init__(
        self, baseline_result: HttpResult, forged_result: HttpResult, *,
        expected_claim: object, extract_claim: ExtractClaim, requests: list[dict] | None = None,
    ) -> None:
        self._baseline = baseline_result
        self._forged = forged_result
        self._expected = expected_claim
        self._extract = extract_claim
        self._requests = requests or []

    def judge(self) -> tuple[Verdict, Proof]:
        baseline_claim = self._extract(self._baseline) if self._baseline.status == 200 else None
        claim = self._extract(self._forged) if self._forged.status == 200 else None
        expected = (
            "an unauthenticated request does not already return the real account's data, "
            "but a token re-signed with header alg=none and no signature does"
        )
        observed = (
            f"baseline(no token): status={self._baseline.status} claim={baseline_claim!r}; "
            f"forged(alg=none): status={self._forged.status} claim={claim!r} expected={self._expected!r}"
        )
        proven = baseline_claim != self._expected and claim == self._expected
        verdict = Verdict.VERIFIED if proven else Verdict.REJECTED
        return verdict, Proof(self.name, expected, observed, self._requests)


class TokenInUrlOracle(Oracle):
    """Token-in-URL: does the server authenticate a request carrying the SAME token in the
    URL query string instead of the Authorization header?

    A query-string token travels in places a header never does: access logs, browser
    history, referrer headers, shared proxy caches. The baseline (no token anywhere) must not
    already leak the real claim, so the query-string placement is what the server accepts.
    """

    name = "token_in_query_string_accepted"

    def __init__(
        self, baseline_result: HttpResult, query_result: HttpResult, *,
        expected_claim: object, extract_claim: ExtractClaim, requests: list[dict] | None = None,
    ) -> None:
        self._baseline = baseline_result
        self._query = query_result
        self._expected = expected_claim
        self._extract = extract_claim
        self._requests = requests or []

    def judge(self) -> tuple[Verdict, Proof]:
        baseline_claim = self._extract(self._baseline) if self._baseline.status == 200 else None
        claim = self._extract(self._query) if self._query.status == 200 else None
        expected = (
            "an unauthenticated request does not already return the real account's data, "
            "but one carrying the same token in the URL query string does"
        )
        observed = (
            f"baseline(no token): status={self._baseline.status} claim={baseline_claim!r}; "
            f"query-string token: status={self._query.status} claim={claim!r} expected={self._expected!r}"
        )
        proven = baseline_claim != self._expected and claim == self._expected
        verdict = Verdict.VERIFIED if proven else Verdict.REJECTED
        return verdict, Proof(self.name, expected, observed, self._requests)


class ExposedEndpointOracle(Oracle):
    """Exposed backend endpoint: does a management/admin endpoint return real records to a
    caller holding only an ordinary, non-admin account's own token?
    """

    name = "exposed_management_endpoint"

    def __init__(
        self, result: HttpResult, *, extract_records: ExtractRecords, requests: list[dict] | None = None,
    ) -> None:
        self._result = result
        self._extract = extract_records
        self._requests = requests or []

    def judge(self) -> tuple[Verdict, Proof]:
        records = self._extract(self._result) if self._result.status == 200 else None
        count = len(records) if isinstance(records, list) else None
        expected = "a management endpoint returns no records to a caller without admin rights"
        observed = f"status={self._result.status} record_count={count!r}"
        verdict = Verdict.VERIFIED if isinstance(count, int) and count > 0 else Verdict.REJECTED
        return verdict, Proof(self.name, expected, observed, self._requests)
