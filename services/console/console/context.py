"""Shared helpers for every page: who is signed in, the audit log, and the page guard."""

import os

import psycopg
import streamlit as st

from console.roles import ROLES, can_open
from triad_common.audit_log import AuditError, AuditLog


@st.cache_resource
def audit_log() -> AuditLog | None:
    """None when CONSOLE_DATABASE_URL is not set: pages then say the log is offline instead of failing."""
    url = os.environ.get("CONSOLE_DATABASE_URL")
    return AuditLog(url) if url else None


def current() -> tuple[str, str]:
    return st.session_state["user"], st.session_state["role"]


def require(page_key: str) -> tuple[str, str]:
    """Stop the page unless the signed-in role may open it. Returns (user, role)."""
    user, role = current()
    if not can_open(role, page_key):
        st.error(f"{ROLES[role]} cannot open this page.")
        st.stop()
    return user, role


def record(action: str, *, target: str = "", reason: str = "", details: dict | None = None, source: str) -> bool:
    """Write one audit entry for the signed-in user. Returns False (and shows why) if it could not be written.

    Pages call this BEFORE they act (approve, sign off, start a run, contain) and act only when it returns True:
    an action that cannot be audited is not carried out.
    """
    log = audit_log()
    if log is None:
        st.error("Audit log offline (CONSOLE_DATABASE_URL not set): nothing was done.")
        return False
    user, role = current()
    try:
        log.record(actor=user, role=role, action=action, target=target, reason=reason, details=details,
                   source=source)
    except (AuditError, psycopg.Error) as error:
        st.error(f"Could not write the audit entry, nothing was done: {error}")
        return False
    return True
