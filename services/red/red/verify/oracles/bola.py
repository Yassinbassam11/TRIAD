"""BOLA / IDOR oracle (Y-07): did the attacker get back the resource's real owner's data?

A matching HTTP status alone proves nothing -- a 200 with an empty object or a cached page
would look identical to a real cross-account leak. The proof is the owner marker carried
inside the body: the attacker's cross-account response must carry the SAME owner marker as
the victim's own baseline request for that exact resource, and that marker must differ from
the attacker's own. Three results are needed because any two of them, alone, cannot say
whose data actually came back:

- `victim_own`  -- the victim reading their own resource (ground truth for "whose data is this").
- `attacker_own` -- the attacker reading their OWN resource (baseline for "what is my own marker").
- `cross`       -- the attacker reading the VICTIM's resource ID (the attempt under test).

`extract_owner` is supplied by the caller because the owner marker's shape is endpoint-specific
(e.g. Juice Shop's `data.UserId`); the oracle only compares what it returns.
"""

from collections.abc import Callable

from red.adapters.http import HttpResult
from red.verify.oracle import Oracle, Proof, Verdict

ExtractOwner = Callable[[HttpResult], object]


def _owner(result: HttpResult, extract: ExtractOwner) -> object:
    return extract(result) if result.status == 200 else None


class BolaOracle(Oracle):
    name = "bola_owner_marker"

    def __init__(
        self, victim_own: HttpResult, attacker_own: HttpResult, cross: HttpResult, *,
        extract_owner: ExtractOwner, requests: list[dict] | None = None,
    ) -> None:
        self._victim_own = victim_own
        self._attacker_own = attacker_own
        self._cross = cross
        self._extract = extract_owner
        self._requests = requests or []

    def judge(self) -> tuple[Verdict, Proof]:
        victim_marker = _owner(self._victim_own, self._extract)
        attacker_marker = _owner(self._attacker_own, self._extract)
        cross_marker = _owner(self._cross, self._extract)
        expected = "the attacker's cross-account response carries the victim's own owner marker, not its own"
        observed = (
            f"victim_own: status={self._victim_own.status} owner={victim_marker!r}; "
            f"attacker_own: status={self._attacker_own.status} owner={attacker_marker!r}; "
            f"cross: status={self._cross.status} owner={cross_marker!r}"
        )
        proven = (
            victim_marker is not None
            and attacker_marker is not None
            and cross_marker is not None
            and victim_marker != attacker_marker
            and cross_marker == victim_marker
        )
        verdict = Verdict.VERIFIED if proven else Verdict.REJECTED
        return verdict, Proof(self.name, expected, observed, self._requests)
