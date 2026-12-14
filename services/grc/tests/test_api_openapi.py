"""Our API matches the frozen contract (A-02.7, contracts/openapi.json, D-025): same paths, methods and query names."""
from __future__ import annotations

import json

import pytest

pytest.importorskip("fastapi")
from grc.api.app import create_app  # noqa: E402
from grc.contracts import find_contracts_dir  # noqa: E402

GRC_TAGS = {"API-01", "API-03", "API-04", "GRC"}  # GRC's endpoints in CONTRACTS.md section 2; approvals is Blue's
METHODS = {"get", "post", "put", "patch", "delete"}


def operations(spec: dict, only_api_v1: bool = True) -> dict[tuple[str, str], dict]:
    """(METHOD, path) -> operation, for every operation in an OpenAPI document."""
    return {(method.upper(), path): op for path, ops in spec["paths"].items() for method, op in ops.items()
            if method in METHODS and (path.startswith("/api/v1/") or not only_api_v1)}


CONTRACT = json.loads((find_contracts_dir() / "openapi.json").read_text(encoding="utf-8"))
CONTRACT_GRC = {key: op for key, op in operations(CONTRACT).items() if GRC_TAGS & set(op.get("tags", []))}
OURS = operations(create_app().openapi())


@pytest.mark.contract
def test_contract_lists_the_four_grc_endpoints():
    assert set(CONTRACT_GRC) == {("GET", "/api/v1/assets/profile"), ("POST", "/api/v1/findings"),
                                 ("POST", "/api/v1/incidents"), ("GET", "/api/v1/trace/{exercise_run_id}")}


@pytest.mark.contract
@pytest.mark.parametrize("key", sorted(CONTRACT_GRC))
def test_every_grc_contract_endpoint_exists(key):
    assert key in OURS, f"{key} is in contracts/openapi.json but not in the GRC API"


@pytest.mark.contract
def test_no_endpoint_outside_the_contract():
    extra = set(OURS) - set(CONTRACT_GRC)
    assert not extra, f"not in contracts/openapi.json (needs a contract-change PR): {sorted(extra)}"


@pytest.mark.contract
@pytest.mark.parametrize("key", sorted(CONTRACT_GRC))
def test_query_parameter_names_match(key):
    def names(op: dict) -> set[str]:
        return {p["name"] for p in op.get("parameters", []) if p.get("in") == "query"}

    assert names(OURS[key]) == names(CONTRACT_GRC[key])
