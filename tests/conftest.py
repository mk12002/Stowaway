from __future__ import annotations

from pathlib import Path

import pytest

from stowaway.core.corpus import load_corpus
from stowaway.core.engine import scan
from stowaway.core.models import Report

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture()
def fixtures_dir() -> Path:
    return FIXTURES


def run_scan(name: str, internal_prefix: tuple[str, ...] = (), generated_at: str = "FIXED") -> Report:
    corpus = load_corpus(None, internal_prefix)
    return scan(FIXTURES / name, corpus, generated_at=generated_at)


@pytest.fixture()
def scan_fixture():
    return run_scan
