import pytest
from red.planner.actions import default_actions

pytestmark = pytest.mark.unit


def test_default_registry_has_the_wired_engines():
    actions = default_actions()
    assert set(actions) == {
        "check_cors", "check_clickjacking", "run_leaked_token_bola_admin_chain",
        "run_sqli_login_bypass", "run_sqli_generic_probe",
    }
    for spec in actions.values():
        assert spec.description  # the LLM needs this to choose sensibly
        assert callable(spec.run)
