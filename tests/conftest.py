from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta

import pytest

from nomos.store import Store

TEST_DSN = os.environ.get(
    "NOMOS_TEST_DATABASE_URL", "postgresql://nomos:nomos@localhost/nomos_test"
)


class Clock:
    """A clock that moves one minute forward each time it is read."""

    def __init__(self):
        self.now = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        self.now += timedelta(minutes=1)
        return self.now


def make_store() -> Store:
    import psycopg

    try:
        store = Store(TEST_DSN, Clock())
    except psycopg.OperationalError as e:
        if os.environ.get("NOMOS_REQUIRE_POSTGRES"):
            raise
        pytest.skip(f"no test database at {TEST_DSN}: {e}")
    store.drop_schema()
    store.init_schema()
    return store


@pytest.fixture
def store():
    s = make_store()
    yield s
    s.close()


@pytest.fixture(autouse=True)
def _no_waiting(monkeypatch):
    """Retries wait without waiting in the tests (nomos/collect/http.py)."""
    from nomos.collect import http

    monkeypatch.setattr(http, "_sleep", lambda seconds: None)
