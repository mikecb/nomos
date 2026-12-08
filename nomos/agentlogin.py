"""Signing in an agent on a person's own machine (STACK 96).

A Claude on a laptop reaches the tool interface over HTTP with a token from
the company's identity provider, issued to a client registered for agents
(NOMOS_AGENT_CLIENTS) and acting for the person who approved it. It
never needs the database or a shell on the server.

`nomos agent-login` gets that token by the device authorization grant
(RFC 8628): it prints a link and a code, the person opens the link, signs in
and approves, and the token is kept in a file only they can read.
`nomos agent-token --headers` prints the header the tool interface wants,
renewing the token with its refresh token when it is near its end; Claude
Code runs it as the server's `headersHelper`.

Only the provider's published configuration is read: any OpenID Connect
provider that offers the device grant will do."""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path

from nomos.auth import Unauthenticated as AuthError
from nomos.auth import _get_json as fetch_json

# A provider's answers are a few kilobytes.
MAX_DOCUMENT = 256 * 1024

DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
DEFAULT_SCOPE = "openid email profile offline_access"
# Renew a token this long before it ends, so a call never carries one that
# lapses on the way.
MARGIN = 60.0


def default_file() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "nomos" / "agent-token.json"


def post(url: str, fields: dict, timeout: float = 10) -> tuple[int, dict]:
    """POST a form; the status and the JSON object answered, an error's too:
    the device grant says "not yet" with a 400."""
    data = urllib.parse.urlencode(fields).encode()
    request = urllib.request.Request(url, data=data, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status, body = response.status, response.read(MAX_DOCUMENT + 1)
    except urllib.error.HTTPError as e:
        status, body = e.code, e.read(MAX_DOCUMENT + 1)
    except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
        raise AuthError(
            f"could not reach the identity provider: {getattr(e, 'reason', e)}"
        ) from None
    if len(body) > MAX_DOCUMENT:
        raise AuthError("the identity provider's answer is too large")
    try:
        doc = json.loads(body)
    except ValueError:
        doc = None
    if not isinstance(doc, dict):
        raise AuthError(f"the identity provider answered HTTP {status} without a JSON object")
    return status, doc


def _endpoint(config: dict, name: str) -> str:
    url = config.get(name)
    if not isinstance(url, str) or not (
        url.startswith("https://") or url.startswith("http://localhost")
    ):
        raise AuthError(f"the identity provider publishes no https {name}")
    return url


class DeviceLogin:
    def __init__(
        self,
        issuer: str,
        client_id: str,
        client_secret: str | None = None,
        fetch: Callable[[str], dict] = fetch_json,
        post: Callable[[str, dict], tuple[int, dict]] = post,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.issuer, self.client_id = issuer.rstrip("/"), client_id
        self._secret = client_secret
        self._fetch, self._post, self._clock, self._sleep = fetch, post, clock, sleep
        self._config: dict | None = None

    def config(self) -> dict:
        if self._config is None:
            config = self._fetch(f"{self.issuer}/.well-known/openid-configuration")
            if config.get("issuer", "").rstrip("/") != self.issuer:
                raise AuthError("the identity provider names a different issuer")
            self._config = config
        return self._config

    def _client(self) -> dict:
        return {"client_id": self.client_id} | (
            {"client_secret": self._secret} if self._secret else {}
        )

    def start(self, scope: str = DEFAULT_SCOPE) -> dict:
        """Ask for a device code: the answer holds the link and the code the
        person is shown."""
        url = _endpoint(self.config(), "device_authorization_endpoint")
        status, answer = self._post(url, self._client() | {"scope": scope})
        if status != 200 or not isinstance(answer.get("device_code"), str):
            raise AuthError(
                f"the identity provider refused a device code ({answer.get('error', status)})"
            )
        return answer

    def wait(self, started: dict) -> dict:
        """Poll until the person approves, declines, or the code runs out."""
        url = _endpoint(self.config(), "token_endpoint")
        interval = float(started.get("interval") or 5)
        deadline = self._clock() + float(started.get("expires_in") or 600)
        while self._clock() < deadline:
            self._sleep(interval)
            fields = self._client() | {
                "grant_type": DEVICE_GRANT,
                "device_code": started["device_code"],
            }
            status, answer = self._post(url, fields)
            if status == 200:
                return self._kept(answer)
            match answer.get("error"):
                case "authorization_pending":
                    continue
                case "slow_down":
                    interval += 5
                case "access_denied":
                    raise AuthError("the sign-in was declined")
                case "expired_token":
                    break
                case error:
                    raise AuthError(f"the identity provider refused a token ({error or status})")
        raise AuthError("the code ran out before it was approved; sign in again")

    def refresh(self, saved: dict) -> dict:
        """A new token from the refresh token kept with the last one."""
        refresh = saved.get("refresh_token")
        if not isinstance(refresh, str) or not refresh:
            raise AuthError("the token has ended and cannot be renewed; run nomos agent-login")
        url = _endpoint(self.config(), "token_endpoint")
        fields = self._client() | {"grant_type": "refresh_token", "refresh_token": refresh}
        status, answer = self._post(url, fields)
        if status != 200:
            raise AuthError("the token could not be renewed; run nomos agent-login")
        # A provider that does not rotate refresh tokens sends none back.
        return self._kept(answer) | (
            {} if answer.get("refresh_token") else {"refresh_token": refresh}
        )

    def _kept(self, answer: dict) -> dict:
        token = answer.get("access_token")
        if not isinstance(token, str) or not token:
            raise AuthError("the identity provider's answer has no access token")
        lifetime = answer.get("expires_in")
        lifetime = float(lifetime) if isinstance(lifetime, int | float) else 300.0
        kept = {
            "issuer": self.issuer,
            "client_id": self.client_id,
            "access_token": token,
            "expires_at": self._clock() + lifetime,
        }
        if isinstance(answer.get("refresh_token"), str):
            kept["refresh_token"] = answer["refresh_token"]
        return kept


def save(path: Path, kept: dict) -> None:
    """Write the token where only its owner can read it."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(kept, f)
    os.chmod(path, 0o600)


def load(path: Path) -> dict:
    try:
        kept = json.loads(path.read_text())
    except FileNotFoundError:
        raise AuthError(f"no agent token at {path}; run nomos agent-login") from None
    except ValueError:
        raise AuthError(f"{path} is not an agent token; run nomos agent-login") from None
    if not isinstance(kept, dict) or not isinstance(kept.get("access_token"), str):
        raise AuthError(f"{path} is not an agent token; run nomos agent-login")
    return kept


def current(
    path: Path,
    client_secret: str | None = None,
    login: Callable[[str, str], DeviceLogin] | None = None,
    clock: Callable[[], float] = time.time,
) -> str:
    """A token good for at least another minute, renewed if need be."""
    kept = load(path)
    if clock() < float(kept.get("expires_at") or 0) - MARGIN:
        return kept["access_token"]
    make = login or (lambda i, c: DeviceLogin(i, c, client_secret))
    renewed = make(kept["issuer"], kept["client_id"]).refresh(kept)
    save(path, renewed)
    return renewed["access_token"]
