"""Session hijacking oracle (Y-06): does a victim's own live, valid session token, replayed
from a second, independent client that never logged in itself, grant that client the
victim's own access?

A 200 on the replay is not enough -- the endpoint might allow anonymous access regardless of
what was sent. The baseline (the second client with no token at all) must NOT already see the
victim's data, so the replayed token is what changed. "Access" means a 200 whose body carries
the victim's own marker, not a generic page -- a different user's own valid session replayed
the same way must not look identical.
"""

from red.adapters.http import HttpResult
from red.verify.oracle import Oracle, Proof, Verdict
from red.verify.oracles.session_fixation import has_access


class SessionHijackOracle(Oracle):
    name = "session_hijack_token_replay"

    def __init__(
        self, baseline_result: HttpResult, replay_result: HttpResult, marker: str, *,
        requests: list[dict] | None = None,
    ) -> None:
        self._baseline = baseline_result
        self._replay = replay_result
        self._marker = marker
        self._requests = requests or []

    def judge(self) -> tuple[Verdict, Proof]:
        baseline_access = has_access(self._baseline, self._marker)
        replay_access = has_access(self._replay, self._marker)
        expected = (
            "a second, independent client with no token of its own does not already see the "
            "victim's data, but gains it merely by replaying the victim's captured session token"
        )
        observed = (
            f"baseline(no token): status={self._baseline.status} access={baseline_access}; "
            f"replay(captured token): status={self._replay.status} access={replay_access}"
        )
        verdict = Verdict.VERIFIED if replay_access and not baseline_access else Verdict.REJECTED
        return verdict, Proof(self.name, expected, observed, self._requests)
