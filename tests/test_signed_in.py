"""Credentials a source does not accept stop the run; Azure's tokens are
kept until shortly before they end, and asked for afresh then."""

from __future__ import annotations

import io
import subprocess
import urllib.error
from types import SimpleNamespace

import pytest

from nomos.collect import NotSignedIn, azure, directory, gcp, github, okta, unifi


class Credential:
    """Hands out tokens that last an hour from when they are asked for."""

    def __init__(self, clock):
        self.clock, self.asked = clock, []

    def get_token(self, scope):
        self.asked.append(scope)
        return SimpleNamespace(token=f"t{len(self.asked)}", expires_on=self.clock[0] + 3600)


def session(answers=None):
    clock = [1_000_000.0]
    seen = []

    def opener(url, headers):
        seen.append(headers["Authorization"])
        return (answers or {}).get(headers["Authorization"], (200, {}, {"value": []}))

    cred = Credential(clock)
    return azure._Session(cred, opener, clock=lambda: clock[0]), cred, clock, seen


ARM = "https://management.azure.com/subscriptions/s/x"
GRAPH = "https://graph.microsoft.com/v1.0/users"


def test_a_token_is_kept_for_its_host_until_shortly_before_it_ends():
    s, cred, clock, seen = session()
    s.request("GET", ARM)
    s.request("GET", ARM)
    s.request("GET", GRAPH)
    assert cred.asked == ["https://management.azure.com/.default",
                          "https://graph.microsoft.com/.default"]  # fmt: skip
    assert seen == ["Bearer t1", "Bearer t1", "Bearer t2"]
    clock[0] += 3600 - azure.TOKEN_MARGIN - 1  # not yet within the margin
    s.request("GET", ARM)
    assert seen[-1] == "Bearer t1"
    clock[0] += 2  # within it: asked for again before it is used
    s.request("GET", ARM)
    assert seen[-1] == "Bearer t3" and len(cred.asked) == 3


def test_a_token_azure_ended_early_is_asked_for_again_once():
    s, cred, _, seen = session({"Bearer t1": (401, {}, None)})
    assert s.request("GET", ARM).status_code == 200
    assert seen == ["Bearer t1", "Bearer t2"]
    # Still not accepted after that: the credentials are not signed in.
    s2, _, _, _ = session({"Bearer t1": (401, {}, None), "Bearer t2": (401, {}, None)})
    with pytest.raises(NotSignedIn, match="Azure did not accept the credentials"):
        azure.azure_fetch(s2)("management/subscriptions/s/x")


def test_tokens_asked_for_together_are_asked_for_once():
    import threading

    s, cred, _, _ = session()
    threads = [threading.Thread(target=s.request, args=("GET", ARM)) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert cred.asked == ["https://management.azure.com/.default"]


class Response:
    def __init__(self, status):
        self.status_code = status

    def json(self):
        return {}


def test_every_source_stops_on_credentials_it_does_not_accept(monkeypatch):
    with pytest.raises(NotSignedIn, match="Google"):
        gcp.google_fetch(SimpleNamespace(request=lambda *a, **k: Response(401)))("iam/v1/x")
    with pytest.raises(NotSignedIn, match="Okta"):
        okta.okta_fetch("corp.okta.com", "t", opener=lambda u, h: (401, {}, b""))(okta.USERS)
    with pytest.raises(NotSignedIn, match="UniFi"):
        unifi.unifi_fetch("https://192.0.2.1/", "k", opener=lambda u, h: (401, b""))("x")

    monkeypatch.setattr(subprocess, "run", lambda *a, **k: SimpleNamespace(
        returncode=1, stdout="", stderr="gh: Bad credentials (HTTP 401)"))  # fmt: skip
    with pytest.raises(NotSignedIn, match="GitHub"):
        github.gh_fetch("repos/acme/shop")

    def refuse(req, timeout):
        raise urllib.error.HTTPError(req.full_url, 401, "no", {}, io.BytesIO(b""))

    monkeypatch.setattr(directory.urllib.request, "urlopen", refuse)
    with pytest.raises(NotSignedIn, match="SCIM"):
        directory.scim_fetch("https://scim.example.org", "t")("Users")
    # A refusal of one call is still only that call's.
    with pytest.raises(gcp.Refused):
        gcp.google_fetch(SimpleNamespace(request=lambda *a, **k: Response(403)))("iam/v1/x")


def test_the_command_says_so_and_fails(monkeypatch, capsys):
    from nomos import cli

    def stop(argv):
        raise NotSignedIn("Azure", "graph/v1.0/users")

    monkeypatch.setattr(cli, "_main", stop)
    assert cli.main([]) == 1
    assert "did not accept the credentials" in capsys.readouterr().err
