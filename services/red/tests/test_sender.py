import json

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


def _send_to_grc(replies, **options):
    """Send FINDING once. `replies` are used in order (the last one repeats); an exception is raised."""
    seen, waits = [], []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.read())["event_id"])
        reply = replies[min(len(seen), len(replies)) - 1]
        if isinstance(reply, Exception):
            raise reply
        return reply

    reporter = Reporter(grc_url="http://127.0.0.1:8003", triad_key="k", inner=httpx.MockTransport(handle),
                        sleep=waits.append, **options)
    result, = reporter.send_finding(FINDING, send_to_blue=False)
    return result, seen, waits


def _busy(retry_after=None):
    return httpx.Response(503, headers={} if retry_after is None else {"Retry-After": retry_after})


def test_a_503_is_retried_with_the_same_event_id():
    result, seen, waits = _send_to_grc([_busy("5"), httpx.Response(202, json={"status": "accepted"})])
    assert (result.ok, result.status_code, result.body) == (True, 202, {"status": "accepted"})
    assert len(seen) == 2 and seen[0] == seen[1]
    assert waits == [5]


def test_repeated_503_stops_at_the_attempt_limit():
    result, seen, waits = _send_to_grc([_busy("5")])
    assert (result.ok, result.status_code) == (False, 503)
    assert len(seen) == 3 and len(set(seen)) == 1
    assert waits == [5, 5]  # no wait after the last try


@pytest.mark.parametrize(("header", "expected"), [
    ("7", 7), ("0", 0), ("99999", 30), (None, 1), ("soon", 1), ("-5", 1), ("Wed, 16 Dec 2026 10:00:00 GMT", 1),
])
def test_retry_after_is_respected_capped_and_defaulted(header, expected):
    _, _, waits = _send_to_grc([_busy(header), httpx.Response(202)])
    assert waits == [expected]


@pytest.mark.parametrize("status", [401, 403, 422, 500])
def test_other_errors_get_exactly_one_attempt(status):
    result, seen, waits = _send_to_grc([httpx.Response(status)])
    assert (result.ok, result.status_code) == (False, status)
    assert len(seen) == 1 and waits == []


def test_a_connection_error_is_still_retried():
    result, seen, waits = _send_to_grc([httpx.ConnectError("refused"), httpx.Response(202)])
    assert result.ok is True
    assert len(seen) == 2 and seen[0] == seen[1]
    assert len(waits) == 1


def test_connection_errors_and_503_share_one_attempt_limit():
    result, seen, _ = _send_to_grc([httpx.ConnectError("refused"), _busy(), _busy()])
    assert (result.ok, result.status_code) == (False, 503)
    assert len(seen) == 3


def _dropped_lines(caplog):
    return [r.getMessage() for r in caplog.records if r.getMessage().startswith("finding_dropped")]


def test_a_dropped_finding_after_connection_errors_is_logged_explicitly(caplog):
    with caplog.at_level("WARNING"):
        _send_to_grc([httpx.ConnectError("refused")])
    lines = _dropped_lines(caplog)
    assert len(lines) == 1
    line = lines[0]
    assert "finding_id=FND-1" in line
    assert "run_id=EXR-20261215-001" in line
    assert "last_error=" in line and "refused" in line
    assert "tries=3" in line  # the default retry budget was spent


def test_a_dropped_finding_after_repeated_503_is_logged_explicitly(caplog):
    with caplog.at_level("WARNING"):
        _send_to_grc([_busy("5")])
    lines = _dropped_lines(caplog)
    assert len(lines) == 1
    line = lines[0]
    assert "finding_id=FND-1" in line
    assert "run_id=EXR-20261215-001" in line
    assert "last_status=503" in line
    assert "tries=3" in line


def test_the_dropped_log_carries_no_body_value_or_key(caplog):
    with caplog.at_level("WARNING"):
        _send_to_grc([httpx.Response(503, json={"status": "overloaded", "detail": "secret"})])
    line = _dropped_lines(caplog)[0]
    assert "overloaded" not in line and "detail" not in line and "status=overloaded" not in line


@pytest.mark.parametrize("status", [401, 403, 422, 500])
def test_an_immediate_rejection_is_not_logged_as_a_drop(status, caplog):
    with caplog.at_level("WARNING"):
        _send_to_grc([httpx.Response(status)])
    assert _dropped_lines(caplog) == []
