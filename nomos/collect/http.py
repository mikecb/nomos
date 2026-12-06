"""How every collector that reads over HTTP sends one request: paced,
retried when the source says to try again, and given up on in the end.

Each collector keeps its own way of paging and its own meaning of a refusal
(a 403 leaves what the call would show uncovered; a 401 stops the run,
`NotSignedIn`). What is the same for all of them is here:

    timeouts    `TIMEOUT` seconds for a request, connecting and reading.
    retries     a 408, 429, 500, 502, 503 or 504, or a request that timed out
                or whose connection was reset, is tried again, up to
                `ATTEMPTS` times in all. The wait before each try is what the
                source asked for (`Retry-After`, in seconds or as a date), or
                else a random part of a doubling ceiling (1, 2, 4... seconds,
                up to `CAP`): "full jitter", so that many readers retrying at
                once do not retry together. A source that asks for longer than
                `CAP` is waited `CAP`. Past the last try, the last answer is
                the collector's to read: a 5xx is an error, as it was.
    pacing      at most `rate` requests a second from one fetch, if a rate is
                set (`NOMOS_HTTP_RATE`, by default none): a source that
                throttles a busy account is not asked faster than it answers.

A connection refused, a name that does not resolve, a proxy that will not
open a tunnel or a certificate that does not verify is not tried again:
none of those passes by waiting.

AWS is read with boto3, whose own retries do the same; its clients use
botocore's adaptive mode, which also paces (aws.py).
"""

from __future__ import annotations

import email.utils
import os
import random
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any

TIMEOUT = 60.0
ATTEMPTS = 5
BASE = 1.0
CAP = 60.0
RETRY = frozenset({408, 429, 500, 502, 503, 504})

# Indirection so the tests can wait without waiting.
_sleep = time.sleep

# send() -> (status, headers, whatever the collector reads from the answer)
Send = Callable[[], tuple[int, dict | None, Any]]


def retry_after(headers: dict | None, now: Callable[[], float] = time.time) -> float | None:
    """The seconds a `Retry-After` header asks for, given as seconds or as a
    date, or None if there is none or it cannot be read."""
    value = next((v for k, v in (headers or {}).items() if k.lower() == "retry-after"), None)
    if value is None:
        return None
    value = str(value).strip()
    try:
        return max(0.0, float(value))
    except ValueError:
        pass
    try:
        when = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    return max(0.0, when.timestamp() - now())


def transient(e: BaseException) -> bool:
    """A failure that may pass by waiting: a timeout, or a connection reset."""
    if isinstance(e, urllib.error.URLError) and isinstance(e.reason, BaseException):
        return transient(e.reason)
    return isinstance(e, TimeoutError | ConnectionResetError)


def default_rate() -> float | None:
    raw = os.environ.get("NOMOS_HTTP_RATE", "").strip()
    if not raw:
        return None
    rate = float(raw)
    return rate if rate > 0 else None


class Transport:
    """Sends one request at a time for one fetch: paced, and retried."""

    def __init__(
        self,
        rate: float | None = None,
        attempts: int = ATTEMPTS,
        base: float = BASE,
        cap: float = CAP,
        sleep: Callable[[float], None] | None = None,
        clock: Callable[[], float] = time.monotonic,
        jitter: Callable[[], float] = random.random,
    ):
        self.rate = default_rate() if rate is None else rate
        self.attempts, self.base, self.cap = max(1, attempts), base, cap
        self._own_sleep, self.clock, self.jitter = sleep, clock, jitter
        self._last: float | None = None
        self._lock = threading.Lock()
        self.waited: list[float] = []

    def sleep(self, seconds: float) -> None:
        self.waited.append(seconds)
        (self._own_sleep or _sleep)(seconds)

    def backoff(self, n: int) -> float:
        """The wait after the `n`th try failed (from 0): full jitter."""
        return self.jitter() * min(self.cap, self.base * 2**n)

    def _pace(self) -> None:
        if not self.rate:
            return
        with self._lock:
            now = self.clock()
            if self._last is not None:
                wait = self._last + 1 / self.rate - now
                if wait > 0:
                    self.sleep(wait)
                    now += wait
            self._last = now

    def call(self, send: Send) -> tuple[int, dict, Any]:
        for n in range(self.attempts):
            last = n + 1 == self.attempts
            self._pace()
            try:
                status, headers, body = send()
            except Exception as e:
                if last or not transient(e):
                    raise
                self.sleep(self.backoff(n))
                continue
            if status in RETRY and not last:
                asked = retry_after(headers)
                self.sleep(min(self.cap, asked) if asked is not None else self.backoff(n))
                continue
            return status, headers or {}, body
        raise AssertionError("unreachable")  # pragma: no cover


def urlopen(url: str, headers: dict, timeout: float = TIMEOUT) -> tuple[int, dict, bytes]:
    """GET with urllib: (status, headers, body). An HTTP error is an answer,
    with its status, headers and body; anything else is raised."""
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 - configured hosts
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers or {}), e.read() or b""
