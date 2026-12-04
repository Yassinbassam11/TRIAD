"""Session fixation oracle (Y-06): does a pre-login session value become a logged-in session?

"The cookie did not change" is not enough: a language cookie never changes either. The proof is
access. A client holding ONLY the old value must not reach the account before the victim logs
in, and must reach it afterwards. Access means a 200 that contains the account's marker.
"""

from red.adapters.http import HttpResult
from red.verify.oracle import Oracle, Proof, Verdict


def has_access(result: HttpResult, marker: str) -> bool:
    return result.status == 200 and marker in result.text


class SessionFixationOracle(Oracle):
    name = "session_fixation_access"

    def __init__(
        self, before: HttpResult, after: HttpResult, marker: str, *, requests: list[dict] | None = None,
    ) -> None:
        self._before = before
        self._after = after
        self._marker = marker
        self._requests = requests or []

    def judge(self) -> tuple[Verdict, Proof]:
        before = has_access(self._before, self._marker)
        after = has_access(self._after, self._marker)
        expected = "the pre-login session value gives no access before login and access after it"
        observed = (
            f"before: status={self._before.status} access={before}; "
            f"after: status={self._after.status} access={after}"
        )
        verdict = Verdict.VERIFIED if after and not before else Verdict.REJECTED
        return verdict, Proof(self.name, expected, observed, self._requests)
