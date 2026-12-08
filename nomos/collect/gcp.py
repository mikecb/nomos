"""The GCP collector: one project per run, read through Google's REST APIs.

What it reads is what the first GCP norms (norms/gcp) and the leaver norm
need, and no more:

    the project     its labels, and its IAM policy: each role held by each
                    member is a grant (an Entitlement) on the project. A
                    `user:` member is a person with that verified email,
                    whom the identity rule on verified email links to the
                    directory's; a service account is the account itself;
                    a group is a Team with that `email`, which the identity
                    rule on email links to the directory's group, whose
                    members a directory reads and GCP does not. Anyone else
                    (`domain:`, `allUsers`, a deleted member) is kept as the
                    grant's `member` and names no item. A service account
                    a grant names carries its `service_account_email`,
                    by which usage (collect/usage.py) is linked to it.
    above it        the folders and organisation the project is in, each
                    `inherits_from` the next, and their IAM policies, read
                    as the project's is: a role held on a folder holds on
                    every project in it. Each is a scope of its own, read
                    again by every project under it, and says what is
                    directly in it (`contains`, projects and folders), so
                    that how far a role held on it reaches is known. A
                    folder or project listed there and never read itself
                    is named only, and what lies in or under it unknown.
    roles           the permissions of each role a policy grants, read from
                    IAM (`roles/...`, or a custom role's own name), each in
                    a scope of its own, `gcp:role:<name>`; each grant is
                    `defined_by` its role. A role Google refuses to show
                    leaves its `permission` unknown.
    service accounts each account, whether it is disabled, and its
                    user-managed keys, each an item of its own with when it
                    was made and whether it is disabled. Keys Google
                    manages are not read.
    buckets         whether uniform bucket-level access is on, public
                    access prevention, and to whom the bucket is public: any
                    role its IAM policy gives `allUsers` or
                    `allAuthenticatedUsers`, and, where uniform access is
                    off, any ACL entry that does.
    owners          the owner label of the project and of each bucket (its
                    name is given; `owner` by default). A label cannot hold
                    an email, so a value names a person only when a domain is
                    given: `ana` with `example.org` is ana@example.org. The
                    value is kept as `owner_label` either way.

It asserts into `observed/gcp`, in four scopes per project, each read
whole: the project and its IAM policy, its service accounts, its buckets,
and the groups its policy names, so that what is refused in one says
nothing of the others. The groups' scope says it cannot see who is in
them (`^member_of`). A call Google
refuses (403, which is also how a disabled API answers) leaves the
predicates behind it uncovered, never guessed (DESIGN 7.4). A thing Google
says is not there (404) is an answer.

The collector is given a `fetch`, not a credential. `google_fetch` reads
with google-auth and whatever credentials it finds (Application Default
Credentials); `file_fetch` reads responses recorded to a file. The bulk
path at size is Cloud Asset Inventory (STACK 15); this reads per service.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from urllib.parse import quote

from nomos.collect import NotSignedIn, http, lit
from nomos.store import Assertion, RunStats, Store

GRAPH = "observed/gcp"
GRANT = ["role", "member", "member_type", "grants_to", "on", "conditional", "defined_by"]
# A refused policy: what its grants would say is unknown, and so is what is
# granted on the thing it is the policy of. Not `on` itself, which would
# make every grant from every source that says `on` unknown.
REFUSED_POLICY = [p for p in GRANT if p != "on"] + ["^on"]
ACCOUNT = ["email", "service_account_email", "disabled", "part_of"]
KEY = ["key_id", "created", "disabled", "part_of"]
BUCKET = ["uniform_access", "public_access_prevention", "public_to"]
OWNER = ["owned_by", "owner_label"]
OWNER_LABEL = "owner"

_NAMED = {"storage", "admin"}
READ_ONLY = ["https://www.googleapis.com/auth/cloud-platform.read-only"]
_LABEL = re.compile(r"^[a-z0-9][a-z0-9._-]*$")


class Refused(Exception):
    """Google refused the call to these credentials, or its API is off."""


class Missing(Exception):
    """Google answered that the thing asked for does not exist."""


# fetch(path, body=None) -> the whole response, every page of it. `path` is
# `<api>/<rest of the URL>`: `storage/v1/b?project=p`. A body makes it a POST.
Fetch = Callable[..., dict]


def _answer(r) -> tuple[int, dict | None, object]:
    return r.status_code, getattr(r, "headers", None), r


def google_fetch(
    session=None, scopes: list[str] | None = None, transport: http.Transport | None = None
) -> Fetch:
    """Read with google-auth and the credentials it finds. `session` may be
    any object with `request(method, url, json=)` returning a response with
    `status_code` and `json()`, as the tests give. Not run against Google
    itself from here."""
    if session is None:
        import google.auth  # an optional dependency: `uv sync --extra gcp`
        from google.auth.transport.requests import AuthorizedSession

        creds, _ = google.auth.default(scopes=scopes or READ_ONLY)
        authorized = AuthorizedSession(creds)

        class _Timed:
            def request(self, method, url, json=None):  # noqa: A002 - as requests names it
                return authorized.request(method, url, json=json, timeout=http.TIMEOUT)

        session = _Timed()
    transport = transport or http.Transport()

    def one(path, body, token):
        api, rest = path.split("/", 1)
        # Cloud Storage's and the Admin SDK's paths keep their API's name.
        url = f"https://{api}.googleapis.com/{path if api in _NAMED else rest}"
        if token:
            url += ("&" if "?" in url else "?") + f"pageToken={quote(token)}"
        method = "POST" if body is not None else "GET"
        _, _, r = transport.call(lambda: _answer(session.request(method, url, json=body)))
        if r.status_code == 401:
            raise NotSignedIn("Google", path)
        if r.status_code == 403:
            raise Refused(path)
        if r.status_code == 404:
            raise Missing(path)
        if r.status_code != 200:
            raise RuntimeError(f"{path}: HTTP {r.status_code}")
        return r.json()

    def fetch(path: str, body: dict | None = None) -> dict:
        out = one(path, body, None)
        # Every page, joined: each list in the response is extended.
        while out.get("nextPageToken"):
            page = one(path, body, out.pop("nextPageToken"))
            for k, v in page.items():
                if isinstance(v, list):
                    out.setdefault(k, []).extend(v)
                elif k == "nextPageToken":
                    out[k] = v
        out.pop("nextPageToken", None)
        return out

    return fetch


def file_fetch(path: str) -> Fetch:
    """Responses recorded to a JSON file, keyed by path. A recorded
    {"error": {"code": 403}} is raised as Google would; a call not recorded
    is taken as refused."""
    with open(path) as f:
        return dict_fetch(json.load(f))


def dict_fetch(recorded: dict) -> Fetch:
    def fetch(path: str, body: dict | None = None) -> dict:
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
    # What could not be read of one item alone, by its key (a bucket whose
    # policy was refused), so that only that item is unknown.
    uncovered_items: dict[str, set[str]] = field(default_factory=dict)
    refused: list[str] = field(default_factory=list)
    grants: int = 0
    accounts: int = 0
    buckets: int = 0


def member_kind(member: str) -> tuple[str, str | None]:
    """(the kind of an IAM member, its address if it has one):
    `user:Ana@X.org` is ("user", "ana@x.org")."""
    kind, _, rest = member.partition(":")
    if not rest or kind == "deleted":
        return kind, None
    return kind, rest.split("?", 1)[0].lower()


def owner_of(labels: dict | None, name: str, domain: str | None) -> tuple[str | None, str | None]:
    """(the owner label's value, the email it names, if a domain is given)."""
    value = (labels or {}).get(name)
    if not isinstance(value, str) or not value:
        return None, None
    email = f"{value}@{domain.lower()}" if domain and _LABEL.match(value) else None
    return value, email


def read_project(
    fetch: Fetch, project: str, owner_label: str = OWNER_LABEL, owner_domain: str | None = None
) -> list[Reading]:
    """The project and its IAM policy, its service accounts, its buckets,
    and the groups its policy names, as four readings, one per scope."""
    key = f"gcp:project:{project}"
    proj, iam, gcs = Reading(key), Reading(f"{key}/iam"), Reading(f"{key}/storage")
    # The groups its policy names, in a scope of their own, so that what
    # GCP cannot see of them is said of them alone.
    groups = Reading(f"{key}/groups")
    # Neither IAM nor a label says whether a person still works here, and
    # an IAM policy does not say who is in a group it names.
    proj.uncovered.add("active")
    groups.uncovered.add("^member_of")
    gcs.uncovered.add("active")

    def say(out, subject, cls, typ, pred, value, is_item=False):
        o = value if is_item else lit(value)
        out.assertions.append(Assertion("+", subject, cls, typ, out.scope, pred, is_item, o))

    def get(out, preds, path, body=None, item=None):
        """A call that may be refused; refused, `preds` are uncovered in the
        reading's scope, or of `item` alone if the call is about one item."""
        try:
            return fetch(path, body)
        except Refused:
            if item is None:
                out.uncovered.update(preds)
            else:
                out.uncovered_items.setdefault(item, set()).update(preds)
            out.refused.append(path)
            return None
        except Missing as e:
            return e

    def own(out, subject, cls, typ, labels):
        value, email = owner_of(labels, owner_label, owner_domain)
        if value:
            say(out, subject, cls, typ, "owner_label", value)
        if email:
            person = f"gcp:person:{out.scope}:{email}"
            say(out, person, "Person", "gcp_owner_label", "verified_email", email)
            say(out, subject, cls, typ, "owned_by", person, is_item=True)

    def p(pred, value, is_item=False):
        say(proj, key, "Account", "gcp_project", pred, value, is_item)

    p("project_id", project)
    meta = get(proj, OWNER + ["name"], f"cloudresourcemanager/v3/projects/{project}")
    if isinstance(meta, dict):
        p("name", meta.get("displayName") or project)
        own(proj, key, "Account", "gcp_project", meta.get("labels"))

    roles: set[str] = set()

    def bind(out, on, name, typ, policy):
        """Each role each member holds on `on`, as a grant `gcp:grant:<name>:
        <role>:<member>`, asserted in `out`."""
        for b in policy.get("bindings", []) if isinstance(policy, dict) else []:
            role = b["role"]
            for member in b.get("members", []):
                kind, email = member_kind(member)
                grant = f"gcp:grant:{name}:{role}:{member}"
                out.grants += 1

                def g(pred, value, is_item=False, grant=grant):
                    say(out, grant, "Entitlement", typ, pred, value, is_item)

                g("role", role)
                g("member", member)
                g("member_type", kind)
                g("conditional", "condition" in b)
                g("on", on, is_item=True)
                g("defined_by", f"gcp:role:{role}", is_item=True)
                roles.add(role)
                if kind == "user" and email:
                    person = f"gcp:person:{out.scope}:{email}"
                    say(out, person, "Person", "gcp_user", "verified_email", email)
                    g("grants_to", person, is_item=True)
                elif kind == "serviceAccount" and email:
                    account = f"gcp:service_account:{email}"
                    # Possibly another project's, which this run does not
                    # read: its email is known from the grant all the same.
                    say(out, account, "Account", "gcp_service_account",
                        "service_account_email", email)  # fmt: skip
                    g("grants_to", account, is_item=True)
                elif kind == "group" and email:
                    group = f"gcp:group:{email}"
                    say(groups, group, "Team", "gcp_group", "email", email)
                    g("grants_to", group, is_item=True)

    v3 = {"options": {"requestedPolicyVersion": 3}}
    policy = get(
        proj, REFUSED_POLICY, f"cloudresourcemanager/v1/projects/{project}:getIamPolicy", v3
    )
    bind(proj, key, project, "gcp_project_role", policy)

    # The folders and organisation above it, whose grants hold on it too.
    # Each is a scope of its own, read again by every project under it.
    above = []
    ancestry = get(
        proj, ["inherits_from"], f"cloudresourcemanager/v1/projects/{project}:getAncestry", {}
    )
    found = ancestry.get("ancestor", []) if isinstance(ancestry, dict) else []
    chain = [a["resourceId"] for a in found if a["resourceId"].get("type") != "project"]
    child, child_out, child_cls, child_typ = key, proj, "Account", "gcp_project"
    for r in chain:
        kind = {"folder": "folders", "organization": "organizations"}.get(r.get("type"))
        if not kind:
            continue
        name = f"{kind}/{r['id']}"
        akey = f"gcp:{r['type']}:{r['id']}"
        typ = f"gcp_{r['type']}"
        out = Reading(akey)
        out.uncovered.add("active")
        above.append(out)
        say(child_out, child, child_cls, child_typ, "inherits_from", akey, is_item=True)
        say(child_out, child, child_cls, child_typ, "part_of", akey, is_item=True)
        say(out, akey, "Account", typ, "resource_id", r["id"])
        # Its own kind of ID, by which usage read from its audit log links to it.
        say(out, akey, "Account", typ, f"{r['type']}_id", r["id"])
        # What is directly in it: projects Google still holds, and folders.
        for path, field_, child in (
            (f"cloudresourcemanager/v3/projects?parent={name}", "projects", "projectId"),
            (f"cloudresourcemanager/v3/folders?parent={name}", "folders", "name"),
        ):
            listed = get(out, ["contains"], path)
            for c in listed.get(field_, []) if isinstance(listed, dict) else []:
                if c.get("state", "ACTIVE") != "ACTIVE" or not c.get(child):
                    continue
                ckey = (
                    f"gcp:project:{c[child]}"
                    if field_ == "projects"
                    else f"gcp:folder:{c[child].rsplit('/', 1)[-1]}"
                )
                say(out, akey, "Account", typ, "contains", ckey, is_item=True)
        meta = get(out, ["name"], f"cloudresourcemanager/v3/{name}")
        if isinstance(meta, dict):
            say(out, akey, "Account", typ, "name", meta.get("displayName") or name)
        # Refused, what is granted on it is not known, and nor is anything
        # it would lead to: said of it alone.
        apolicy = get(out, REFUSED_POLICY, f"cloudresourcemanager/v3/{name}:getIamPolicy", v3)
        bind(out, akey, name, f"{typ}_role", apolicy)
        child, child_out, child_cls, child_typ = akey, out, "Account", typ

    accounts = get(iam, ACCOUNT + KEY + ["name"], f"iam/v1/projects/{project}/serviceAccounts")
    for a in accounts.get("accounts", []) if isinstance(accounts, dict) else []:
        email = a["email"].lower()
        akey = f"gcp:service_account:{email}"
        iam.accounts += 1

        def acct(pred, value, is_item=False, akey=akey):
            say(iam, akey, "Account", "gcp_service_account", pred, value, is_item)

        acct("name", a.get("displayName") or email)
        acct("email", email)
        acct("service_account_email", email)
        acct("disabled", bool(a.get("disabled", False)))
        acct("part_of", key, is_item=True)
        keys = get(
            iam,
            KEY,
            f"iam/v1/projects/{project}/serviceAccounts/{email}/keys?keyTypes=USER_MANAGED",
        )
        for k in keys.get("keys", []) if isinstance(keys, dict) else []:
            kid = k["name"].rsplit("/", 1)[-1]
            kkey = f"gcp:service_account_key:{project}:{kid}"
            for pred, value, is_item in (
                ("key_id", kid, False),
                ("created", (k.get("validAfterTime") or "")[:10] or None, False),
                ("disabled", bool(k.get("disabled", False)), False),
                ("part_of", akey, True),
            ):
                say(iam, kkey, "Credential", "gcp_service_account_key", pred, value, is_item)

    buckets = get(
        gcs, BUCKET + OWNER + ["name", "part_of"], f"storage/v1/b?project={project}&projection=full"
    )
    for b in buckets.get("items", []) if isinstance(buckets, dict) else []:
        name = b["name"]
        bkey = f"gcp:bucket:{name}"
        gcs.buckets += 1

        def bucket(pred, value, is_item=False, bkey=bkey):
            say(gcs, bkey, "Datastore", "gcp_storage_bucket", pred, value, is_item)

        conf = b.get("iamConfiguration") or {}
        uniform = bool((conf.get("uniformBucketLevelAccess") or {}).get("enabled", False))
        bucket("name", name)
        bucket("part_of", key, is_item=True)
        bucket("uniform_access", uniform)
        bucket("public_access_prevention", conf.get("publicAccessPrevention", "inherited"))
        own(gcs, bkey, "Datastore", "gcp_storage_bucket", b.get("labels"))

        public = set()
        if not uniform:
            if "acl" not in b:  # not shown to these credentials
                gcs.uncovered_items.setdefault(bkey, set()).add("public_to")
                gcs.refused.append(f"storage/v1/b/{name} (acl)")
            for entry in b.get("acl", []):
                if entry.get("entity") in ("allUsers", "allAuthenticatedUsers"):
                    public.add(f"{entry['entity']} {entry.get('role')} (ACL)")
        bpolicy = get(gcs, ["public_to"], f"storage/v1/b/{name}/iam", item=bkey)
        if isinstance(bpolicy, dict):
            for bb in bpolicy.get("bindings", []):
                for m in bb.get("members", []):
                    if m in ("allUsers", "allAuthenticatedUsers"):
                        public.add(f"{m} {bb['role']}")
        for who in sorted(public):
            bucket("public_to", who)
    if "role" in proj.uncovered:  # the policy was refused: no groups were read
        groups.uncovered.add("email")

    # What each role granted here allows, each role a scope of its own: a
    # predefined role is read again by every project that grants it.
    defined = []
    for role in sorted(roles):
        out = Reading(f"gcp:role:{role}")
        defined.append(out)
        got = get(out, ["permission"], f"iam/v1/{role}")
        if isinstance(got, dict):
            rkey = f"gcp:role:{role}"
            say(out, rkey, "Role", "gcp_role", "role_name", role)
            for permission in got.get("includedPermissions", []):
                say(out, rkey, "Role", "gcp_role", "permission", permission)
    return [proj, iam, gcs, groups, *above, *defined]


def collect(
    store: Store,
    fetch: Fetch,
    project: str,
    owner_label: str = OWNER_LABEL,
    owner_domain: str | None = None,
) -> list[tuple[RunStats, Reading]]:
    out = []
    for reading in read_project(fetch, project, owner_label, owner_domain):
        stats = store.collect(
            GRAPH, [reading.scope], reading.assertions, uncovered=reading.uncovered,
            uncovered_items=reading.uncovered_items,
        )  # fmt: skip
        out.append((stats, reading))
    return out


def projects_under(fetch: Fetch, root: str) -> list[str]:
    """The active projects under an organisation or folder (`organizations/ID`
    or `folders/ID`), in every folder beneath it, as Resource Manager lists
    them to these credentials. Each project's ID, in order."""
    if not (root.startswith("organizations/") or root.startswith("folders/")):
        raise ValueError(f"{root}: give organizations/ID or folders/ID")
    found: set[str] = set()
    seen: set[str] = set()
    todo = [root]
    while todo:
        parent = todo.pop()
        if parent in seen:
            continue
        seen.add(parent)
        listed = fetch(f"cloudresourcemanager/v3/projects?parent={parent}")
        for p in listed.get("projects", []):
            if p.get("state", "ACTIVE") == "ACTIVE" and p.get("projectId"):
                found.add(p["projectId"])
        listed = fetch(f"cloudresourcemanager/v3/folders?parent={parent}")
        for f in listed.get("folders", []):
            if f.get("state", "ACTIVE") == "ACTIVE" and f.get("name"):
                todo.append(f["name"])
    return sorted(found)


@dataclass
class ProjectRun:
    project: str
    results: list = field(default_factory=list)  # (RunStats, Reading) per scope
    refused: str | None = None  # why the project could not be read at all


def collect_projects(
    store: Store,
    fetch: Fetch,
    projects: Iterable[str],
    owner_label: str = OWNER_LABEL,
    owner_domain: str | None = None,
) -> list[ProjectRun]:
    """Read each project. One that cannot be read at all is reported and the
    rest are read: its scopes stay as last seen, and go stale, rather than
    being taken as empty."""
    out = []
    for project in projects:
        try:
            out.append(
                ProjectRun(project, collect(store, fetch, project, owner_label, owner_domain))
            )
        except (Refused, Missing) as e:
            out.append(ProjectRun(project, refused=f"{type(e).__name__}: {e}"))
    return out
