import httpx
import pytest
from red.report.sender import Reporter, SendResult, build_envelope

pytestmark = pytest.mark.unit

FINDING = {
    "finding_id": "FND-1", "exercise_run_id": "EXR-20261215-001", "target_asset": "AST-1",
    "title": "x", "cwe_id": "CWE-1", "stride_category": "Tampering", "mitre_technique_id": "T1190",
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "exploit_status": "verified",
    "verified_poc": {"oracle": "o", "requests": [], "expected": "a", "observed": "b"},
}


def test_envelope_has_the_required_fields_and_the_finding_as_payload():
    env = build_envelope(FINDING)
    for field in ("event_id", "event_type", "schema_version", "source_system", "event_time", "provenance",
                  "payload"):
        assert field in env
    assert env["event_type"] == "finding.verified"
    assert env["exercise_run_id"] == "EXR-20261215-001"
    assert env["correlation"]["finding_id"] == "FND-1"
    assert env["payload"] == FINDING


def test_envelope_validates_against_the_real_envelope_schema():
    import json
    from pathlib import Path

    from jsonschema import Draft202012Validator
    schema_path = Path(__file__).resolve().parents[3] / "contracts" / "schemas" / "envelope.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(build_envelope(FINDING))


def test_grc_and_blue_receive_the_same_finding_id_and_event_id():
    seen = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append((str(request.url), request.read()))
        return httpx.Response(202, json={"status": "accepted"})

    reporter = Reporter(
        grc_url="http://127.0.0.1:8003", blue_url="http://127.0.0.1:8002", triad_key="k",
        inner=httpx.MockTransport(handle),
    )
    results = reporter.send_finding(FINDING)
    assert [r.ok for r in results] == [True, True]
    assert [r.target for r in results] == ["grc", "blue"]
    import json as jsonlib
    bodies = [jsonlib.loads(body) for _, body in seen]
    assert bodies[0]["event_id"] == bodies[1]["event_id"]
    assert bodies[0]["correlation"]["finding_id"] == bodies[1]["correlation"]["finding_id"] == "FND-1"
    assert {url.rstrip("/") for url, _ in seen} == {
        "http://127.0.0.1:8003/api/v1/findings", "http://127.0.0.1:8002/api/v1/findings",
    }


def test_run_id_header_is_sent():
    captured = {}

    def handle(request: httpx.Request) -> httpx.Response:
        captured["run_id"] = request.headers.get("X-Exercise-Run-ID")
        captured["key"] = request.headers.get("X-TRIAD-Key")
        return httpx.Response(202)

    reporter = Reporter("http://127.0.0.1:8003", "http://127.0.0.1:8002", "secret-key",
                         inner=httpx.MockTransport(handle))
    reporter.send_finding(FINDING)
    assert captured["run_id"] == "EXR-20261215-001"
    assert captured["key"] == "secret-key"


def test_a_422_from_one_target_does_not_stop_the_other():
    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(422) if ":8003" in str(request.url) else httpx.Response(202)

    reporter = Reporter("http://127.0.0.1:8003", "http://127.0.0.1:8002", "k",
                         inner=httpx.MockTransport(handle))
    grc_result, blue_result = reporter.send_finding(FINDING)
    assert grc_result == SendResult("grc", 422, False)
    assert blue_result.ok is True


def test_send_to_blue_false_skips_blue_and_needs_no_blue_url():
    seen = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(202, json={"status": "accepted"})

    reporter = Reporter(grc_url="http://127.0.0.1:8003", triad_key="k", inner=httpx.MockTransport(handle))
    results = reporter.send_finding(FINDING, send_to_blue=False)
    assert [r.target for r in results] == ["grc"]
    assert seen == ["http://127.0.0.1:8003/api/v1/findings"]


def test_send_to_blue_true_without_blue_url_is_a_caller_error():
    reporter = Reporter(grc_url="http://127.0.0.1:8003", triad_key="k")
    with pytest.raises(ValueError, match="blue_url"):
        reporter.send_finding(FINDING)


def test_body_tells_accepted_apart_from_duplicate():
    replies = iter([
        httpx.Response(202, json={"status": "accepted"}), httpx.Response(202, json={"status": "duplicate"}),
    ])

    def handle(request: httpx.Request) -> httpx.Response:
        return next(replies)

    reporter = Reporter(grc_url="http://127.0.0.1:8003", triad_key="k", inner=httpx.MockTransport(handle))
    first, = reporter.send_finding(FINDING, send_to_blue=False)
    second, = reporter.send_finding(FINDING, send_to_blue=False)
    assert (first.body["status"], second.body["status"]) == ("accepted", "duplicate")


def test_a_transport_error_is_reported_without_a_status_code():
    def handle(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    reporter = Reporter("http://127.0.0.1:8003", "http://127.0.0.1:8002", "k", retry_attempts=1,
                         inner=httpx.MockTransport(handle))
    results = reporter.send_finding(FINDING)
    assert all(r.status_code is None and r.ok is False and r.error for r in results)
