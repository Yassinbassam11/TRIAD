"""Shared test setup for GRC: fake API keys (never real ones), so the write endpoints accept test calls."""
from __future__ import annotations

import pytest

RED_KEY = "test-red-key"
BLUE_KEY = "test-blue-key"


@pytest.fixture(autouse=True)
def api_keys(monkeypatch):
    monkeypatch.setenv("RED_API_KEY", RED_KEY)
    monkeypatch.setenv("BLUE_API_KEY", BLUE_KEY)
