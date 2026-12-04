"""CORS oracle (Y-06): can a foreign site read this response with the victim's cookies?

Only one combination is proof: the server copies our made-up Origin into
Access-Control-Allow-Origin AND sends Access-Control-Allow-Credentials: true. A wildcard
"*" is not enough, because browsers refuse it for requests that carry credentials.
"""

from red.adapters.http import HttpResult
from red.verify.oracle import Oracle, Proof, Verdict


class CorsOracle(Oracle):
    name = "cors_reflected_origin"

    def __init__(self, result: HttpResult, origin: str, *, requests: list[dict] | None = None) -> None:
        self._result = result
        self._origin = origin
        self._requests = requests or []

    def judge(self) -> tuple[Verdict, Proof]:
        allow_origin = self._result.headers.get("access-control-allow-origin")
        credentials = self._result.headers.get("access-control-allow-credentials")
        expected = f"Access-Control-Allow-Origin is {self._origin} and Access-Control-Allow-Credentials is true"
        observed = f"allow-origin={allow_origin!r} allow-credentials={credentials!r}"
        proven = allow_origin == self._origin and credentials == "true"
        verdict = Verdict.VERIFIED if proven else Verdict.REJECTED
        return verdict, Proof(self.name, expected, observed, self._requests)
