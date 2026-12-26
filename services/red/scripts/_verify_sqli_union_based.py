import sys

sys.path.insert(0, "services/red")
sys.path.insert(0, "libs")

from red.adapters.http import HttpTool
from red.domains.web import sqli_union_based_juice_shop

with HttpTool("EXR-20261226-VCHK4") as http:
    r = sqli_union_based_juice_shop.run(http)
    if r is None:
        print("RESULT: NOT VERIFIED")
    else:
        print(f"RESULT: VERIFIED\ntitle: {r.candidate.title}\nverdict: {r.verdict}\nproof: {r.proof.observed}")
