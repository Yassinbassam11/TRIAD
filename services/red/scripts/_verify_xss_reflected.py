import asyncio
import sys

sys.path.insert(0, "services/red")
sys.path.insert(0, "libs")

from red.domains.web import xss_reflected_juice_shop
from red.scope import ScopeGuard


async def main():
    r = await xss_reflected_juice_shop.run("EXR-20261226-VCHK1", guard=ScopeGuard())
    if r is None:
        print("RESULT: NOT VERIFIED")
    else:
        print(f"RESULT: VERIFIED\ntitle: {r.candidate.title}\nverdict: {r.verdict}\nproof: {r.proof.observed}")


asyncio.run(main())
