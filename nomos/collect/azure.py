"""The Azure collector: one subscription per run, read through Azure Resource
Manager.

What it reads is what the first Azure norms (norms/azure) and the leaver
norm need, and no more:

    the subscription its name, its tenant, and its tags
    role assignments every role assignment that holds on the subscription:
                    those made on it and those inherited from the
                    management groups and root above it (Azure's
                    `atScope()`), each a grant (an Entitlement) `on` the
                    subscription, with where it was made (`assigned_at`).
                    The principal is named by its Entra object ID only:
                    a user is a Person, a group a Team, a service principal
                    an Account, each with `entra_object_id`, which the
                    identity rules on it link to what the Entra reader
                    (nomos/collect/entra.py) says of them.
    custom roles    each custom role definition, with its actions and where
                    it may be assigned
    storage         each storage account: whether it accepts only HTTPS, its
                    minimum TLS version, public network access, the default
                    network rule, and when each access key was last made
    owners          the owner tag of the subscription and of each storage
                    account (`owner` by default): an email there makes it
                    owned by the person with that address, as for AWS.

It asserts into `observed/azure`, in four scopes per subscription, each
read whole: the subscription and its grants, the principals they name, its
roles, its storage. A call Azure refuses (403) leaves the predicates
behind it uncovered (DESIGN 7.4); 404 is an answer. The principals' scope
says it cannot see whether a person has left, nor who is in a group.

The collector is given a `fetch`, not a credential. `azure_fetch` reads
with azure-identity's DefaultAzureCredential; `file_fetch` reads a
recording. Azure Resource Graph is the bulk path at size; this reads per
provider.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from nomos.collect import NotSignedIn, http, lit
from nomos.collect.aws import owner_of
from nomos.store import Assertion, RunStats, Store

GRAPH = "observed/azure"
ARM = "management"
AUTH = "providers/Microsoft.Authorization"
GRANT = ["role", "member", "member_type", "assigned_at", "conditional", "grants_to", "on"]
# Refused: what is granted on the subscription is unknown, and nothing else
# (STACK 38).
REFUSED_GRANTS = [p for p in GRANT if p != "on"] + ["^on"]
STORAGE = [
    "https_only", "minimum_tls_version", "public_network_access", "default_action",
    "key1_created", "key2_created",
]  # fmt: skip
OWNER = ["owned_by", "owner_tag"]
OWNER_TAG = "owner"
_HOSTS = {"management": "https://management.azure.com", "graph": "https://graph.microsoft.com"}


class Refused(Exception):
    """Azure refused the call to these credentials."""


class Missing(Exception):
    """Azure answered that the thing asked for does not exist."""


# fetch(path) -> the whole response, every page of it: `management/...` or
# `graph/...`, with its query.
Fetch = Callable[[str], dict]


# A token this close to its end is asked for afresh, so none runs out
# between being taken and being used.
TOKEN_MARGIN = 120  # seconds


def _urlopen(url: str, headers: dict) -> tuple[int, dict, object]:
    status, got, raw = http.urlopen(url, headers)
    return status, got, (_json(raw) if status == 200 else None)


class _Session:
    """GETs with a bearer token for each host, from azure-identity.

    A token is kept, for its host's scope, until `TOKEN_MARGIN` seconds
    before it expires (`expires_on`), then asked for again: a read longer
    than a token lasts is not refused halfway. Asking is under a lock, so
    calls made together ask once. A call Azure answers 401 is tried once
    more with a token asked for afresh, in case Azure ended it early."""

    def __init__(self, credential=None, opener=None, clock=time.time):
        if credential is None:
            from azure.identity import DefaultAzureCredential  # `uv sync --extra azure`

            credential = DefaultAzureCredential()
        self.credential, self.opener, self.clock = credential, opener or _urlopen, clock
        self.tokens: dict[str, tuple[str, float]] = {}
        self.lock = threading.Lock()

    def token(self, host: str, fresh: bool = False) -> str:
        with self.lock:
            held = self.tokens.get(host)
            if fresh or held is None or held[1] - TOKEN_MARGIN <= self.clock():
                got = self.credential.get_token(f"{host}/.default")
                held = self.tokens[host] = (got.token, float(got.expires_on))
            return held[0]

    def request(self, method, url, json=None):  # noqa: A002 - as requests names it
        host = next(h for h in _HOSTS.values() if url.startswith(h))
        status, got, body = self.opener(url, {"Authorization": f"Bearer {self.token(host)}"})
        if status == 401:
            status, got, body = self.opener(
                url, {"Authorization": f"Bearer {self.token(host, fresh=True)}"}
            )

        class Response:
            status_code = status
            headers = got

            def json(self):
                return body

        return Response()


def _answer(r) -> tuple[int, dict | None, object]:
    return r.status_code, getattr(r, "headers", None), r


def _json(raw: bytes):
    return json.loads(raw) if raw else {}


def azure_fetch(session=None, transport: http.Transport | None = None) -> Fetch:
    """Read every page. `session` may be any object with `request(method,
    url, json=)` returning `status_code` and `json()`, as the tests give.
    Each request is paced and retried as every collector's is (http.py).
    Not run against Azure itself from here."""
    session = session or _Session()
    transport = transport or http.Transport()

    def one(url, path):
        _, _, r = transport.call(lambda: _answer(session.request("GET", url)))
        if r.status_code == 401:
            raise NotSignedIn("Azure", path)
        if r.status_code == 403:
            raise Refused(path)
        if r.status_code == 404:
            raise Missing(path)
        if r.status_code != 200:
            raise RuntimeError(f"{path}: HTTP {r.status_code}")
        return r.json()

    def fetch(path: str) -> dict:
        api, rest = path.split("/", 1)
        out = one(f"{_HOSTS[api]}/{rest}", path)
        nxt = out.pop("nextLink", None) or out.pop("@odata.nextLink", None)
        while nxt:
            page = one(nxt, path)
            out.setdefault("value", []).extend(page.get("value", []))
            nxt = page.get("nextLink") or page.get("@odata.nextLink")
        return out

    return fetch


def file_fetch(path: str) -> Fetch:
    """Responses recorded to a JSON file, keyed by path. A recorded
    {"error": {"code": 403}} is raised as Azure would; a call not recorded is
    taken as refused."""
    with open(path) as f:
        return dict_fetch(json.load(f))


def dict_fetch(recorded: dict) -> Fetch:
    def fetch(path: str) -> dict:
        if path not in recorded:
            raise Refused(path)
        got = recorded[path]
        code = (got.get("error") or {}).get("code") if isinstance(got, dict) else None
        if code == 404:
            raise Missing(path)
        if code:
            raise Refused(path)
        return got

    return fetch


@dataclass
class Reading:
    scope: str
    assertions: list[Assertion] = field(default_factory=list)
    uncovered: set[str] = field(default_factory=set)
    refused: list[str] = field(default_factory=list)
    grants: int = 0
    accounts: int = 0


def principal(tenant: str, kind: str, oid: str) -> tuple[str, str, str] | None:
    """(key, class, type) of the item a role assignment's principal is, or
    None for one that names no item Nomos keeps."""
    cls = {"User": "Person", "Group": "Team", "ServicePrincipal": "Account"}.get(kind)
    if not cls:
        return None
    return f"azure:principal:{tenant}:{oid}", cls, f"azure_{kind.lower()}"


def read_subscription(fetch: Fetch, subscription: str, owner_tag: str = OWNER_TAG) -> list[Reading]:
    key = f"azure:subscription:{subscription}"
    base = f"{ARM}/subscriptions/{subscription}"
    sub, people, roles, store_ = (
        Reading(key), Reading(f"{key}/principals"), Reading(f"{key}/roles"),
        Reading(f"{key}/storage"),
    )  # fmt: skip
    # A role assignment names an object ID, and says nothing of whether
    # that person has left or who is in that group.
    people.uncovered |= {"active", "^member_of"}
    sub.uncovered.add("active")
    store_.uncovered.add("active")

    def say(out, subject, cls, typ, pred, value, is_item=False):
        if value is None:
            return
        o = value if is_item else lit(value)
        out.assertions.append(Assertion("+", subject, cls, typ, out.scope, pred, is_item, o))

    def get(out, preds, path):
        try:
            return fetch(path)
        except Refused:
            out.uncovered.update(preds)
            out.refused.append(path)
            return None
        except Missing as e:
            return e

    def own(out, subject, cls, typ, tags):
        pairs = [{"Key": k, "Value": v} for k, v in (tags or {}).items()]
        value, email = owner_of(pairs, owner_tag)
        say(out, subject, cls, typ, "owner_tag", value)
        if email:
            person = f"azure:person:{out.scope}:{email}"
            say(out, person, "Person", "azure_owner_tag", "verified_email", email)
            say(out, subject, cls, typ, "owned_by", person, is_item=True)

    def s(pred, value, is_item=False):
        say(sub, key, "Account", "azure_subscription", pred, value, is_item)

    s("subscription_id", subscription)
    meta = get(sub, OWNER + ["name", "tenant_id"], f"{base}?api-version=2022-12-01")
    tenant = meta.get("tenantId") if isinstance(meta, dict) else None
    if isinstance(meta, dict):
        s("name", meta.get("displayName") or subscription)
        s("tenant_id", tenant)
        own(sub, key, "Account", "azure_subscription", meta.get("tags"))

    defs = get(
        roles, ["role_name", "actions", "assignable_scopes"],
        f"{base}/{AUTH}/roleDefinitions?api-version=2022-04-01",
    )  # fmt: skip
    names = {}
    for d in defs.get("value", []) if isinstance(defs, dict) else []:
        props = d.get("properties") or {}
        names[d["name"]] = props.get("roleName") or d["name"]
        if props.get("type") != "CustomRole":
            continue
        rkey = f"azure:role:{subscription}:{d['name']}"
        actions = sorted({a for p in props.get("permissions") or [] for a in p.get("actions", [])})
        say(roles, rkey, "Role", "azure_custom_role", "role_name", names[d["name"]])
        say(roles, rkey, "Role", "azure_custom_role", "part_of", key, is_item=True)
        for a in actions:
            say(roles, rkey, "Role", "azure_custom_role", "actions", a)
        for scope in props.get("assignableScopes") or []:
            say(roles, rkey, "Role", "azure_custom_role", "assignable_scopes", scope)

    assigned = get(
        sub, REFUSED_GRANTS,
        f"{base}/{AUTH}/roleAssignments?api-version=2022-04-01&$filter=atScope()",
    )  # fmt: skip
    for a in assigned.get("value", []) if isinstance(assigned, dict) else []:
        props = a.get("properties") or {}
        grant = f"azure:grant:{subscription}:{a['name']}"
        kind, oid = props.get("principalType", ""), props.get("principalId", "")
        sub.grants += 1

        def g(pred, value, is_item=False, grant=grant):
            say(sub, grant, "Entitlement", "azure_role_assignment", pred, value, is_item)

        role_id = (props.get("roleDefinitionId") or "").rsplit("/", 1)[-1]
        g("role", names.get(role_id, role_id))
        g("member", f"{kind}:{oid}")
        g("member_type", kind)
        g("assigned_at", props.get("scope"))
        g("conditional", bool(props.get("condition")))
        g("on", key, is_item=True)
        who = principal(tenant, kind, oid) if tenant and oid else None
        if who:
            pkey, cls, typ = who
            say(people, pkey, cls, typ, "entra_object_id", f"{tenant}/{oid}")
            g("grants_to", pkey, is_item=True)

    accounts = get(
        store_, STORAGE + OWNER + ["name", "part_of"],
        f"{base}/providers/Microsoft.Storage/storageAccounts?api-version=2023-05-01",
    )  # fmt: skip
    for acct in accounts.get("value", []) if isinstance(accounts, dict) else []:
        name = acct["name"]
        akey = f"azure:storage_account:{subscription}:{name}"
        p = acct.get("properties") or {}
        store_.accounts += 1

        def st(pred, value, is_item=False, akey=akey):
            say(store_, akey, "Datastore", "azure_storage_account", pred, value, is_item)

        st("name", name)
        st("part_of", key, is_item=True)
        st("https_only", bool(p.get("supportsHttpsTrafficOnly", False)))
        st("minimum_tls_version", p.get("minimumTlsVersion") or "TLS1_0")
        st("public_network_access", p.get("publicNetworkAccess") or "Enabled")
        st("default_action", (p.get("networkAcls") or {}).get("defaultAction") or "Allow")
        # Azure records when a key was made only since late 2021; an account
        # whose keys were never made again since has none.
        made = p.get("keyCreationTime") or {}
        st("key1_created", (made.get("key1") or "")[:10] or None)
        st("key2_created", (made.get("key2") or "")[:10] or None)
        own(store_, akey, "Datastore", "azure_storage_account", acct.get("tags"))
    return [sub, people, roles, store_]


def collect(
    store: Store, fetch: Fetch, subscription: str, owner_tag: str = OWNER_TAG
) -> list[tuple[RunStats, Reading]]:
    out = []
    for reading in read_subscription(fetch, subscription, owner_tag):
        stats = store.collect(
            GRAPH, [reading.scope], reading.assertions, uncovered=reading.uncovered
        )
        out.append((stats, reading))
    return out


def subscriptions_under(fetch: Fetch, group: str) -> list[str]:
    """The subscriptions under a management group, in every group beneath
    it (the tenant's root group is the tenant's ID), as these credentials
    may list them. Each subscription's ID, in order."""
    if not group or "/" in group:
        raise ValueError(f"{group!r}: give the management group's ID")
    got = fetch(
        f"management/providers/Microsoft.Management/managementGroups/{group}"
        "/descendants?api-version=2020-05-01"
    )
    return sorted(
        v["name"]
        for v in got.get("value", [])
        if v.get("type", "").lower() == "microsoft.management/managementgroups/subscriptions"
        or v.get("type", "").lower() == "/subscriptions"
        if v.get("name")
    )


@dataclass
class SubscriptionRun:
    subscription: str
    results: list = field(default_factory=list)  # (RunStats, Reading) per scope
    refused: str | None = None  # why the subscription could not be read at all


def collect_subscriptions(
    store: Store, fetch: Fetch, subscriptions: Iterable[str], owner_tag: str = OWNER_TAG
) -> list[SubscriptionRun]:
    """Read each subscription. One that cannot be read at all is reported
    and the rest are read: its scopes stay as last seen, and go stale."""
    out = []
    for subscription in subscriptions:
        try:
            out.append(
                SubscriptionRun(subscription, collect(store, fetch, subscription, owner_tag))
            )
        except (Refused, Missing) as e:
            out.append(SubscriptionRun(subscription, refused=f"{type(e).__name__}: {e}"))
    return out
