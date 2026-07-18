"""No-network guarantee: a scan must complete with all socket access disabled.

If any code path tried to touch the network at scan time, socket.socket would
raise and this test would fail.
"""

from __future__ import annotations

import socket

import pytest

from stowaway.core.corpus import load_corpus
from stowaway.core.engine import scan
from tests.conftest import FIXTURES


@pytest.fixture()
def no_network(monkeypatch):
    def _blocked(*args, **kwargs):
        raise AssertionError("network access attempted during scan")

    monkeypatch.setattr(socket, "socket", _blocked)
    # Also block the convenience constructors.
    monkeypatch.setattr(socket, "create_connection", _blocked)
    yield


def test_scan_all_fixtures_offline(no_network):
    corpus = load_corpus()
    for name in ("npm-project", "pypi-project", "go-project", "cargo-project", "clean-project"):
        report = scan(FIXTURES / name, corpus, generated_at="FIXED")
        assert isinstance(report.project_score, int)
