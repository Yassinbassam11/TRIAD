"""H-11: audit entry checks (unit) and the database rules of common.audit_log (integration, needs Postgres).

Integration run, with the compose Postgres up and 03_audit_log.sh applied:
    TRIAD_AUDIT_TEST_URL=postgresql://console_svc:...@127.0.0.1:5432/triad \
    TRIAD_AUDIT_ADMIN_URL=postgresql://triad:...@127.0.0.1:5432/triad  pytest -m integration libs/triad_common
"""

import os
import uuid

import psycopg
import pytest

from triad_common.audit_log import AuditError, AuditLog, Entry


@pytest.mark.unit
@pytest.mark.parametrize("fields", [
    {"actor": "S.Analyst", "role": "soc_analyst", "action": "containment.approve"},   # upper case
    {"actor": "s.analyst", "role": "soc_analyst", "action": "approve"},               # not dotted
    {"actor": "s.analyst", "role": "soc analyst", "action": "containment.approve"},   # space
    {"actor": "s.analyst", "role": "soc_analyst", "action": "containment.approve", "target": "x" * 201},
])
def test_bad_entries_are_refused_before_the_database(fields):
    with pytest.raises(AuditError):
        Entry(source="console", **fields).check()


@pytest.mark.unit
def test_good_entry_passes():
    Entry(actor="c.owner", role="ciso", action="risk.signoff", target="RSK-0001", source="console/grc").check()


URL, ADMIN = os.environ.get("TRIAD_AUDIT_TEST_URL"), os.environ.get("TRIAD_AUDIT_ADMIN_URL")
needs_db = pytest.mark.skipif(not (URL and ADMIN), reason="set TRIAD_AUDIT_TEST_URL and TRIAD_AUDIT_ADMIN_URL")


@pytest.mark.integration
@needs_db
def test_append_only_and_tamper_detection():
    log, marker = AuditLog(URL), f"test-{uuid.uuid4().hex[:8]}"
    first = log.record(actor="a.admin", role="admin", action="test.audit", target=marker, source="pytest")
    second = log.record(actor="a.admin", role="admin", action="test.audit", target=marker, reason="second",
                        source="pytest")
    assert second["id"] > first["id"] and log.verify() == []

    with psycopg.connect(URL) as conn, pytest.raises(psycopg.Error):     # the service role cannot change history
        conn.execute("UPDATE common.audit_log SET reason = 'edited' WHERE id = %s", (first["id"],))
    with psycopg.connect(ADMIN) as conn, pytest.raises(psycopg.errors.RaiseException):   # nor can the admin role
        conn.execute("DELETE FROM common.audit_log WHERE id = %s", (first["id"],))

    # Someone with full control switches the trigger off and edits a row: the chain check finds it.
    with psycopg.connect(ADMIN) as conn:
        conn.execute("ALTER TABLE common.audit_log DISABLE TRIGGER audit_no_change")
        conn.execute("UPDATE common.audit_log SET reason = 'edited' WHERE id = %s", (first["id"],))
        problems = [row[0] for row in conn.execute("SELECT * FROM common.audit_verify()")]
        conn.rollback()                                                    # undo the edit and the trigger change
    assert problems == [first["id"]]
    assert log.verify() == []
