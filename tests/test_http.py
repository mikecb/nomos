"""Every HTTP collector's requests: retried when the source says to try
again, with backoff and jitter, paced, and given up on (http.py)."""

from __future__ import annotations

import subprocess
import urllib.error
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from types import SimpleNamespace

import pytest

from nomos.collect import azure, directory, gcp, github, http, kubernetes, okta, pallas, unifi


def answers(*seq):
    """A send() that gives each answer in turn: a status, or (status, headers),
    or an exception to raise."""
    it = iter(seq)
    sent = []

    def send():
        a = next(it)
        sent.append(a)
        if isinstance(a, BaseException):
            raise a
        status, headers = a if isinstance(a, tuple) else (a, None)
        return status, headers, f"body{len(sent)}"

    return send, sent


def transport(**kw):
    return http.Transport(sleep=lambda s: None, jitter=lambda: 0.5, **kw)


def test_a_source_that_asks_to_wait_is_waited_for():
    t = transport()
    send, sent = answers((429, {"Retry-After": "7"}), (503, {"retry-after": "2"}), 200)
    assert t.call(send) == (200, {}, "body3")
    assert t.waited == [7.0, 2.0]


def test_without_retry_after_the_wait_doubles_with_jitter_up_to_a_cap():
    t = http.Transport(sleep=lambda s: None, jitter=lambda: 1.0, cap=5.0, attempts=6)
    send, _ = answers(500, 502, 504, 408, 500, 200)
    assert t.call(send)[0] == 200
    assert t.waited == [1.0, 2.0, 4.0, 5.0, 5.0]
    # Full jitter: a random part of the ceiling, never more.
    t = http.Transport(sleep=lambda s: None, jitter=lambda: 0.25)
    t.call(answers(503, 200)[0])
    assert t.waited == [0.25]


def test_a_long_retry_after_is_capped_and_a_date_is_read():
    t = transport(cap=30.0)
    when = format_datetime(datetime.now(UTC) + timedelta(seconds=120), usegmt=True)
    t.call(answers((429, {"Retry-After": "3600"}), (429, {"Retry-After": when}), 200)[0])
    assert t.waited == [30.0, 30.0]
    assert 100 < http.retry_after({"Retry-After": when}) <= 120
    assert http.retry_after({"Retry-After": "soon"}) is None
    assert http.retry_after({}) is None


def test_given_up_on_the_last_answer_is_the_collectors_to_read():
    t = transport(attempts=3)
    send, sent = answers(503, 503, 503)
    assert t.call(send)[0] == 503 and len(sent) == 3 and len(t.waited) == 2


def test_what_is_not_worth_retrying_is_answered_at_once():
    for status in (200, 204, 400, 401, 403, 404, 409):
        t = transport()
        send, sent = answers(status)
        assert t.call(send)[0] == status and len(sent) == 1 and not t.waited


def test_a_timeout_or_reset_is_tried_again_and_anything_else_is_raised():
    t = transport()
    send, sent = answers(TimeoutError(), urllib.error.URLError(ConnectionResetError()), 200)
    assert t.call(send)[0] == 200 and len(sent) == 3
    # Refused, unresolved, or a proxy that will not tunnel: waiting will not help.
    for e in (ConnectionRefusedError(), urllib.error.URLError("Tunnel connection failed: 403")):
        send, sent = answers(e, 200)
        with pytest.raises(type(e)):
            transport().call(send)
        assert len(sent) == 1
    # A timeout on the last try is raised.
    send, _ = answers(TimeoutError(), TimeoutError())
    with pytest.raises(TimeoutError):
        transport(attempts=2).call(send)


def test_requests_are_paced_to_the_rate_asked_for(monkeypatch):
    now = [100.0]

    def sleep(s):
        now[0] += s

    t = http.Transport(rate=4, sleep=sleep, clock=lambda: now[0])
    for _ in range(3):
        t.call(lambda: (200, None, None))
    assert t.waited == [0.25, 0.25]
    monkeypatch.setenv("NOMOS_HTTP_RATE", "10")
    assert http.Transport().rate == 10
    monkeypatch.delenv("NOMOS_HTTP_RATE")
    assert http.Transport().rate is None


class Response:
    def __init__(self, status, body=None, headers=None):
        self.status_code, self.body, self.headers = status, body or {}, headers or {}

    def json(self):
        return self.body


def test_every_collector_retries_through_it(monkeypatch):
    # Azure, Entra and the Azure half of sign-ins.
    rs = iter([Response(429, headers={"Retry-After": "1"}), Response(200, {"value": [1]})])
    t = transport()
    s = SimpleNamespace(request=lambda *a, **k: next(rs))
    assert azure.azure_fetch(s, t)("graph/v1.0/users") == {"value": [1]} and t.waited == [1.0]

    # Google: GCP, Workspace, the recommender.
    rs = iter([Response(503), Response(200, {"accounts": []})])
    s = SimpleNamespace(request=lambda *a, **k: next(rs))
    assert gcp.google_fetch(s, transport=transport())("iam/v1/x") == {"accounts": []}

    # Okta, by Link, with its own rate-limit headers.
    pages = iter([(429, {"Retry-After": "2"}, b""), (200, {}, b"[1]")])
    t = transport()
    assert okta.okta_fetch("corp.okta.com", "t", opener=lambda u, h: next(pages), transport=t)(
        okta.USERS) == [1]  # fmt: skip
    assert t.waited == [2.0]

    # UniFi.
    pages = iter([(502, b""), (200, b'{"data": []}')])
    assert unifi.unifi_fetch("https://192.0.2.1/", "k", opener=lambda u, h: next(pages),
                             transport=transport())("x") == {"data": []}  # fmt: skip

    # SCIM and Pallas, over urllib.
    got = iter([(503, {}, b""), (200, {}, b'{"Resources": []}'),
                (429, {"Retry-After": "1"}, b""), (200, {}, b'{"type": "header"}\n')])  # fmt: skip
    monkeypatch.setattr(http, "urlopen", lambda url, headers, timeout=60: next(got))
    assert directory.scim_fetch("https://scim.example.org", "t", transport())("Users") == (
        200, {"Resources": []})  # fmt: skip
    assert pallas.url_fetch("https://pallas.example.org", "t", transport())("catalog") == [
        {"type": "header"}]  # fmt: skip

    # GitHub, through gh: a secondary rate limit says so with 403.
    runs = iter([SimpleNamespace(returncode=1, stdout="",
                                 stderr="gh: API rate limit exceeded (HTTP 403)"),
                 SimpleNamespace(returncode=0, stdout='{"ok": true}', stderr="")])  # fmt: skip
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: next(runs))
    t = transport()
    assert github.gh_fetch("repos/acme/shop", t) == (200, {"ok": True}) and len(t.waited) == 1

    # Kubernetes, through kubectl.
    runs = iter([SimpleNamespace(returncode=1, stdout="",
                                 stderr="Error from server (TooManyRequests): slow down"),
                 SimpleNamespace(returncode=0, stdout='{"items": [], "metadata": {}}', stderr="")])  # fmt: skip
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: next(runs))
    t = transport()
    assert kubernetes.kubectl_fetch(transport=t)("api/v1/namespaces")["items"] == []
    assert len(t.waited) == 1


def test_aws_clients_retry_and_pace_themselves():
    import boto3

    from nomos.collect import aws

    session = boto3.Session(
        aws_access_key_id="x", aws_secret_access_key="x", region_name="us-east-1"
    )
    for service in ("iam", "s3"):
        conf = aws.s3_ready_client(session, service).meta.config
        assert conf.retries == {"mode": "adaptive", "total_max_attempts": 10}
        assert conf.connect_timeout == conf.read_timeout == http.TIMEOUT
    assert aws.s3_ready_client(session, "s3").meta.config.s3["addressing_style"] == "path"
