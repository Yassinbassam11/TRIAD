"""Export gate (Y-06): the single place an attempt becomes a real finding.

Every attack engine's result passes through `keep()`. A candidate is kept only when its
oracle returned VERIFIED; anything else (REJECTED, INCONCLUSIVE) is dropped and logged with
its reason. This is what makes a fabricated or LLM-claimed finding impossible to export.
"""

import logging

from red.verify.oracle import Candidate, Proof, Verdict, VerifiedFinding

logger = logging.getLogger(__name__)


def keep(candidate: Candidate, verdict: Verdict, proof: Proof) -> VerifiedFinding | None:
    """Return a VerifiedFinding iff verdict is VERIFIED, else log the drop and return None."""
    if verdict is Verdict.VERIFIED:
        logger.info(
            "finding_kept title=%s target=%s oracle=%s",
            candidate.title, candidate.target, proof.oracle,
        )
        return VerifiedFinding(candidate, verdict, proof)
    logger.info(
        "finding_dropped title=%s target=%s verdict=%s oracle=%s observed=%s",
        candidate.title, candidate.target, verdict.value, proof.oracle, proof.observed,
    )
    return None
