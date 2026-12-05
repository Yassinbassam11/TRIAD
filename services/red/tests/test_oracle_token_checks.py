"""Y-07: the token-handling oracles verify only when the baseline did NOT already leak the
real account's claim AND the attempt did -- judged by what each response's body actually
contains, not by status code (a real target may refuse with 401, 403, or an unrelated 404)."""

import pytest
from red.adapters.http import HttpResult
from red.verify.oracle import Verdict
from red.verify.oracles.token_checks import AlgNoneJwtOracle, ExposedEndpointOracle, TokenInUrlOracle

pytestmark = pytest.mark.unit

EMAIL = "victim@horusmart.lab"


def result(status: int) -> HttpResult:
    return HttpResult(status=status, headers={}, text="", url="http://x", elapsed_ms=0.0)


class TestAlgNoneJwtOracle:
    def judge(self, baseline_status, baseline_claim, attempt_status, claim):
        claims = {}
        baseline = result(baseline_status)
        attempt = result(attempt_status)
        claims[id(baseline)] = baseline_claim
        claims[id(attempt)] = claim
        return AlgNoneJwtOracle(
            baseline, attempt, expected_claim=EMAIL, extract_claim=lambda r: claims.get(id(r)),
        ).judge()

    def test_baseline_without_the_claim_and_forged_token_with_it_is_verified(self):
        verdict, proof = self.judge(401, None, 200, EMAIL)
        assert verdict is Verdict.VERIFIED
        assert EMAIL in proof.observed

    def test_an_unusual_baseline_status_code_does_not_block_verification(self):
        # A real target may refuse with something other than 401/403 (e.g. a 404 from an
        # unauthenticated code path); what matters is that it did not leak the real claim.
        verdict, _ = self.judge(404, None, 200, EMAIL)
        assert verdict is Verdict.VERIFIED

    def test_baseline_already_leaking_the_claim_cannot_verify(self):
        # If the endpoint already returns the real data with no token, the forged token proves nothing.
        verdict, _ = self.judge(200, EMAIL, 200, EMAIL)
        assert verdict is Verdict.REJECTED

    def test_forged_token_rejected_means_the_server_checked_the_signature(self):
        verdict, _ = self.judge(401, None, 401, None)
        assert verdict is Verdict.REJECTED

    def test_forged_token_returning_someone_elses_claim_cannot_verify(self):
        verdict, _ = self.judge(401, None, 200, "someone-else@horusmart.lab")
        assert verdict is Verdict.REJECTED


class TestTokenInUrlOracle:
    def judge(self, baseline_status, baseline_claim, query_status, claim):
        claims = {}
        baseline = result(baseline_status)
        query = result(query_status)
        claims[id(baseline)] = baseline_claim
        claims[id(query)] = claim
        return TokenInUrlOracle(
            baseline, query, expected_claim=EMAIL, extract_claim=lambda r: claims.get(id(r)),
        ).judge()

    def test_baseline_without_the_claim_and_query_token_with_it_is_verified(self):
        verdict, _ = self.judge(401, None, 200, EMAIL)
        assert verdict is Verdict.VERIFIED

    def test_baseline_already_leaking_the_claim_cannot_verify(self):
        verdict, _ = self.judge(200, EMAIL, 200, EMAIL)
        assert verdict is Verdict.REJECTED

    def test_query_string_token_rejected_is_not_a_finding(self):
        verdict, _ = self.judge(401, None, 401, None)
        assert verdict is Verdict.REJECTED


class TestExposedEndpointOracle:
    def judge(self, status, records):
        return ExposedEndpointOracle(result(status), extract_records=lambda r: records).judge()

    def test_non_empty_record_list_from_a_200_is_verified(self):
        verdict, proof = self.judge(200, [{"user": {"email": "a@x"}}, {"user": {"email": "b@x"}}])
        assert verdict is Verdict.VERIFIED
        assert "record_count=2" in proof.observed

    def test_rejected_status_is_not_a_finding(self):
        verdict, _ = self.judge(403, None)
        assert verdict is Verdict.REJECTED

    def test_empty_record_list_is_not_a_finding(self):
        verdict, _ = self.judge(200, [])
        assert verdict is Verdict.REJECTED

    def test_unparseable_body_is_not_a_finding(self):
        verdict, _ = self.judge(200, None)
        assert verdict is Verdict.REJECTED
