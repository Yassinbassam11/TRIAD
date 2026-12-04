import socket

import pytest
from red.scope import ScopeGuard

RUN_ID = "EXR-20261215-001"


class FakeResolver:
    """getaddrinfo replacement: name -> list of addresses, so tests need no DNS."""

    def __init__(self, table):
        self.table = table
        self.calls = []

    def __call__(self, host, port, **kwargs):
        self.calls.append(host)
        if host not in self.table:
            raise socket.gaierror("name not known")
        return [(None, None, None, "", (address, 0)) for address in self.table[host]]


@pytest.fixture
def resolver():
    return FakeResolver({
        "juice-shop": ["172.30.0.5"],
        "dc01.horusmart.lab": ["10.10.20.10"],
        "example.com": ["93.184.216.34"],
        "localhost.evil.test": ["93.184.216.34"],
        "mixed.test": ["172.30.0.5", "8.8.8.8"],
        "dual.test": ["172.30.0.5", "2001:4860:4860::8888"],
        "empty.test": [],
    })


@pytest.fixture
def guard(resolver):
    return ScopeGuard(resolver)
