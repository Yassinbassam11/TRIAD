"""Parameter tampering oracle (Y-07): did the server accept a client-supplied value it should
have validated, and does that change the resulting price/quantity math?

A 200/201 on its own is not enough -- many APIs happily echo back a sanitized or clamped
value, which would prove nothing was tampered with. The proof is that the EXACT value sent
is persisted unchanged by the server, AND that value falls outside the smallest valid
business quantity, so the subtotal computed from it (unit price * stored quantity) no longer
matches the subtotal a correctly validated request would have produced.
"""

from collections.abc import Callable

from red.adapters.http import HttpResult
from red.verify.oracle import Oracle, Proof, Verdict

ExtractQuantity = Callable[[HttpResult], object]


class ParamTamperingOracle(Oracle):
    name = "param_tampering_unvalidated"

    def __init__(
        self, accept_result: HttpResult, *, tampered_quantity: int, valid_quantity: int,
        unit_price: float, extract_quantity: ExtractQuantity, requests: list[dict] | None = None,
    ) -> None:
        self._accept = accept_result
        self._tampered = tampered_quantity
        self._valid = valid_quantity
        self._unit_price = unit_price
        self._extract = extract_quantity
        self._requests = requests or []

    def judge(self) -> tuple[Verdict, Proof]:
        accepted = self._accept.status in (200, 201)
        stored = self._extract(self._accept) if accepted else None
        observed_subtotal = self._unit_price * stored if isinstance(stored, (int, float)) else None
        valid_subtotal = self._unit_price * self._valid
        expected = (
            f"the server rejects or clamps a quantity below the valid minimum ({self._valid}); "
            "an accepted, unvalidated value must not price out the same as a valid one"
        )
        observed = (
            f"POST status={self._accept.status} accepted={accepted}; "
            f"stored_quantity={stored!r} (sent {self._tampered}); "
            f"subtotal={observed_subtotal!r} vs valid_subtotal={valid_subtotal!r}"
        )
        proven = (
            accepted
            and stored == self._tampered
            and self._tampered < self._valid
            and observed_subtotal is not None
            and observed_subtotal != valid_subtotal
        )
        verdict = Verdict.VERIFIED if proven else Verdict.REJECTED
        return verdict, Proof(self.name, expected, observed, self._requests)
