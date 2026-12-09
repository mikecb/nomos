"""The AWS collector: one account per run, read through the AWS APIs.

What it reads is what the first cloud norms need (norms/aws), and no more:

    the account     whether the root user has access keys and MFA, the
                    password policy, and the account's S3 public access block
    IAM users       whether each can sign in to the console, how many MFA
                    devices it has, and its access keys, each an item of its
                    own with its status and when it was made
    S3 buckets      each bucket's public access block, and whether its
                    policy refuses requests not made over TLS
    IAM roles       each role, when it was made (`created`), who may assume it (`trusted`, as
                    `Service:ec2.amazonaws.com`, `AWS:<arn>`, `Federated:<provider>`),
                    the OIDC subjects it lets assume it (`trusted_subject`),
                    and whether it is a workload's: a role only workloads
                    may assume, and not one AWS made for itself (a service-
                    linked role). A workload is an AWS service, an OIDC
                    provider whose tokens workloads hold (GitHub Actions and
                    EKS clusters, and any named with `--workload-issuer`),
                    or another of the account's workload roles. Only a workload's role is known not to be
                    a person acting, which is what lets its use be read
                    (nomos/collect/usage.py, DESIGN 6.8).
    role policies   each policy attached to a role, managed or inline, as a
                    grant (an Entitlement) `grants_to` the role, `on` the
                    account, `defined_by` the policy, whose `allows` are the
                    actions and action patterns its Allow statements name.
                    A policy that allows all but some actions (NotAction)
                    says so (`allows_except`), since what it allows cannot be
                    listed. Deny statements, resources and conditions are not
                    read: an action is allowed here if any statement allows
                    it on anything. A managed policy is a scope of its own,
                    `aws:policy:<arn>`, read again by each account that
                    attaches it.
    trails          each CloudTrail trail that records the account, its own
                    or its organisation's: whether it is logging, records
                    every region, every management event, and the data
                    events of which services whole (`records_data`: s3,
                    lambda, dynamodb), in a scope of its own
                    (`<account>/cloudtrail`). Usage reads these to know what
                    the account's log could have shown (usage.py).
    owners          the owner tag of each IAM user and bucket (its name is
                    given; `owner` by default): an email there makes the
                    user or bucket owned by the person with that address,
                    whom the identity rule on verified email links to the
                    directory's. Any other value is kept as `owner_tag` and
                    names nobody.

It asserts into `observed/aws`, in four scopes per account, each read
whole: the account's own settings, its IAM users and roles, its S3
buckets, and its trails, so
that what is refused in one says nothing of the others. A call AWS
refuses leaves the predicates behind it uncovered, never guessed
(DESIGN 7.4), so a norm that needs them is unknown. A call about one item
(a bucket's policy, a user's MFA devices, a trail's status) leaves them
uncovered of that item alone, so one bucket out of reach does not leave
every other bucket unknown; a call that lists items leaves the whole scope. A thing AWS says is not
there (no password policy, no public access block, no bucket policy) is an
answer, and is recorded as one.

The collector is given a `fetch`, not a credential. `boto3_fetch` reads an
account with boto3 and whatever credentials boto3 finds; `file_fetch` reads
responses recorded to a file. STACK 15 names the Config aggregator and
Resource Explorer as the bulk path for AWS at size; this reads per service,
which is what those lack in any case for the settings read here.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime
from fnmatch import fnmatchcase
from urllib.parse import unquote

from nomos import documents
from nomos.collect import lit
from nomos.collect.http import TIMEOUT
from nomos.store import Assertion, RunStats, Store

GRAPH = "observed/aws"
BLOCKS = [
    "block_public_acls",
    "ignore_public_acls",
    "block_public_policy",
    "restrict_public_buckets",
]
_BLOCK_FIELDS = dict(
    zip(BLOCKS, ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"],
        strict=True)
)  # fmt: skip
ROOT = ["root_has_access_keys", "root_mfa"]
PASSWORD = ["password_policy", "password_minimum_length", "password_reuse_prevention"]
USER = ["console_access", "mfa_devices"]
KEY = ["status", "created", "part_of"]
TRANSPORT = ["has_policy", "denies_insecure_transport"]
OWNER = ["owned_by", "owner_tag"]
ROLE = [
    "name", "arn", "iam_role", "part_of", "trusted", "trusted_subject", "workload",
    "service_linked", "created",
]  # fmt: skip
GRANT = ["policy", "grants_to", "on", "member_type", "defined_by"]
POLICY = ["policy_name", "allows", "allows_except", "policy_document"]
TRAIL = [
    "trail_name", "home_region", "multi_region", "organization_trail", "logging",
    "delivering", "delivery_error",
    "records_management", "records_data",
]  # fmt: skip
# OIDC providers whose tokens a workload holds, not a person: GitHub
# Actions, and an EKS cluster's service accounts. Others are named with
# `--workload-issuer`.
WORKLOAD_ISSUERS = ("token.actions.githubusercontent.com", "oidc.eks.*.amazonaws.com/id/*")
OWNER_TAG = "owner"


class Refused(Exception):
    """AWS refused the call to these credentials."""


class Unreachable(Refused):
    """The call could not reach AWS: the host it went to is not one the
    network allows, as with a bucket in another region, which S3 redirects
    to that region's host. Unanswered, so left uncovered like a refusal."""


class Throttled(Refused):
    """AWS would not answer so many calls so fast, after boto3's own
    retries. Unanswered, so left uncovered like a refusal, and the read
    goes on."""


class Missing(Exception):
    """AWS answered that the thing asked for does not exist."""


class NoCredentials(ValueError):
    """boto3 found no credentials to read with, or not all of one. Nothing
    can be read, so the command stops and says so rather than failing with a
    trace (a ValueError, which the command line prints)."""


_NO_CREDENTIALS = (
    "no AWS credentials: set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (in compose, "
    "on the scheduler), name a profile with --profile, or run where an instance role is"
)


# fetch(service, operation, **params) -> the whole response, every page of it.
Fetch = Callable[..., dict]

_REFUSED = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AuthorizationError"}
_THROTTLED = {
    "Throttling",
    "ThrottlingException",
    "ThrottledException",
    "TooManyRequestsException",
    "RequestLimitExceeded",
    "SlowDown",
}
_MISSING = {
    "NoSuchEntity",
    "NoSuchPublicAccessBlockConfiguration",
    "NoSuchBucketPolicy",
    "NoSuchTagSet",
}


def s3_ready_client(session, service: str):
    """A boto3 client. S3's is path-style, `s3.<region>.amazonaws.com/<bucket>`,
    so every bucket is reached at one host a network allowlist can name. The
    default puts each bucket's name in the host, which no fixed list can
    cover."""
    from botocore.config import Config

    # botocore's adaptive mode retries throttling and 5xx with backoff, and
    # paces the client itself once it is throttled (http.py says why).
    config = Config(
        retries={"mode": "adaptive", "total_max_attempts": 10},
        connect_timeout=TIMEOUT,
        read_timeout=TIMEOUT,
    )
    if service == "s3":
        config = config.merge(Config(s3={"addressing_style": "path"}))
    return session.client(service, config=config)


def boto3_fetch(profile: str | None = None, clients: dict | None = None, session=None) -> Fetch:
    """Read with boto3 and the credentials it finds (a profile, the
    environment, an instance role), or a `session` already made, as for an
    assumed role. `clients` may supply a client per service, as the tests do
    with botocore's stubs. Not run against AWS itself from here."""
    import boto3  # an optional dependency: `uv sync --extra aws`
    from botocore import xform_name
    from botocore.exceptions import (
        ClientError,
        ConnectTimeoutError,
        EndpointConnectionError,
        NoCredentialsError,
        PartialCredentialsError,
        ProfileNotFound,
    )

    if session is None and clients is None:
        try:
            session = boto3.Session(profile_name=profile)
        except ProfileNotFound as e:
            raise NoCredentials(f"{e}: {_NO_CREDENTIALS}") from e
    clients = {} if clients is None else clients

    def fetch(service: str, operation: str, **params) -> dict:
        if service not in clients:
            clients[service] = s3_ready_client(session, service)
        client = clients[service]
        method = xform_name(operation)
        try:
            if client.can_paginate(method):
                return client.get_paginator(method).paginate(**params).build_full_result()
            return getattr(client, method)(**params)
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code in _REFUSED:
                raise Refused(f"{service}:{operation}") from e
            if code in _MISSING:
                raise Missing(code) from e
            if code in _THROTTLED:
                raise Throttled(f"{service}:{operation}") from e
            raise
        # EndpointConnectionError covers a proxy that refuses the host.
        except (EndpointConnectionError, ConnectTimeoutError) as e:
            raise Unreachable(f"{service}:{operation}: {e}") from e
        except (NoCredentialsError, PartialCredentialsError) as e:
            raise NoCredentials(f"{service}:{operation}: {_NO_CREDENTIALS}") from e

    return fetch


def assumed_fetch(
    account: str,
    role: str,
    profile: str | None = None,
    external_id: str | None = None,
    partition: str = "aws",
) -> Fetch:
    """Read one account through a role in it, assumed with the credentials
    boto3 finds (those of the organisation's root, or of wherever Nomos runs).
    The role is read-only: `SecurityAudit` and `ViewOnlyAccess`, as STACK 95
    says. A refusal to assume it is raised as Refused, so the account is
    reported unread rather than guessed. Not run against AWS itself from here."""
    import boto3
    from botocore.exceptions import (
        ClientError,
        NoCredentialsError,
        PartialCredentialsError,
        ProfileNotFound,
    )

    if not ACCOUNT_ID.fullmatch(account):
        raise ValueError(f"{account!r} is not an AWS account ID")
    if not ROLE_NAME.fullmatch(role):
        raise ValueError(f"{role!r} is not an IAM role name or path")
    params = {
        "RoleArn": f"arn:{partition}:iam::{account}:role/{role}",
        "RoleSessionName": "nomos-collect",
    }
    if external_id:
        params["ExternalId"] = external_id
    try:
        got = boto3.Session(profile_name=profile).client("sts").assume_role(**params)
    except ClientError as e:
        raise Refused(f"sts:AssumeRole {params['RoleArn']}") from e
    except (NoCredentialsError, PartialCredentialsError, ProfileNotFound) as e:
        raise NoCredentials(f"sts:AssumeRole: {_NO_CREDENTIALS}") from e
    c = got["Credentials"]
    session = boto3.Session(
        aws_access_key_id=c["AccessKeyId"],
        aws_secret_access_key=c["SecretAccessKey"],
        aws_session_token=c["SessionToken"],
    )
    return boto3_fetch(session=session)


ACCOUNT_ID = re.compile(r"\d{12}")
# A role's name, with its path if it has one: `NomosReadOnly`, `audit/Nomos`.
ROLE_NAME = re.compile(r"[\w+=,.@-]+(/[\w+=,.@-]+)*")


def account_of(text: str) -> str:
    """An account ID, given as one or as a scope Nomos reads it in
    (`aws:account:<id>`, `aws:account:<id>/iam`): what a run request names."""
    m = re.fullmatch(r"(?:aws:account:)?(\d{12})(?:/[a-z0-9]+)?", text.strip())
    if not m:
        raise ValueError(f"{text!r} is not an AWS account ID or one of its scopes")
    return m.group(1)


def organization_accounts(fetch: Fetch) -> list[str]:
    """The active accounts of the organisation whose management (or
    delegated administrator) account `fetch` reads with."""
    got = fetch("organizations", "ListAccounts")
    return sorted(a["Id"] for a in got.get("Accounts", []) if a.get("Status", "ACTIVE") == "ACTIVE")


@dataclass
class AccountRun:
    account: str
    results: list = field(default_factory=list)  # (RunStats, Reading) per scope
    refused: str | None = None  # why the account could not be read at all


def collect_accounts(
    store: Store,
    accounts: Iterable[str],
    fetch_for: Callable[[str], Fetch],
    owner_tag: str = OWNER_TAG,
    issuers: Iterable[str] = WORKLOAD_ISSUERS,
    observed_at: datetime | None = None,
) -> list[AccountRun]:
    """Read each account, each through its own `fetch`. One that cannot be
    reached (its role refused, or not there) is reported and the rest are
    read: its scopes stay as last seen, and go stale, rather than being
    taken as empty."""
    out = []
    for account in accounts:
        try:
            fetch = fetch_for(account)
            out.append(AccountRun(account, collect(store, fetch, owner_tag, issuers, observed_at)))
        except Refused as e:
            out.append(AccountRun(account, refused=str(e)))
    return out


def call_key(service: str, operation: str, **params) -> str:
    """How a recorded response is named: `iam:GetLoginProfile UserName=ana`."""
    args = " ".join(f"{k}={v}" for k, v in sorted(params.items()))
    return f"{service}:{operation}" + (f" {args}" if args else "")


def file_fetch(path: str) -> Fetch:
    """Responses recorded to a JSON file, keyed by `call_key`. A recorded
    {"Error": {"Code": ...}} is raised as AWS would; a call not recorded is
    taken as refused."""
    with open(path) as f:
        recorded = json.load(f)
    return dict_fetch(recorded)


def dict_fetch(recorded: dict) -> Fetch:
    def fetch(service: str, operation: str, **params) -> dict:
        key = call_key(service, operation, **params)
        if key not in recorded:
            raise Refused(key)
        got = recorded[key]
        code = (got.get("Error") or {}).get("Code") if isinstance(got, dict) else None
        if code in _MISSING:
            raise Missing(code)
        if code in _THROTTLED:
            raise Throttled(key)
        if code:
            raise Refused(key)
        return got

    return fetch


@dataclass
class Reading:
    scope: str
    assertions: list[Assertion] = field(default_factory=list)
    uncovered: set[str] = field(default_factory=set)
    # What could not be read of one item alone, by its key: a bucket whose
    # settings could not be fetched leaves only that bucket unknown.
    uncovered_items: dict[str, set[str]] = field(default_factory=dict)
    refused: list[str] = field(default_factory=list)
    # Policy text, kept whole by its hash (nomos/documents.py): {hash: body}.
    documents: dict[str, str] = field(default_factory=dict)
    users: int = 0
    roles: int = 0
    buckets: int = 0


def denies_insecure_transport(policy: dict, bucket: str | None = None) -> bool:
    """Whether a bucket policy denies every request not made over TLS: a Deny
    for everyone, on every S3 action, on the bucket's objects (when `bucket`
    is given), whose only condition is that `aws:SecureTransport` is false.

    A Deny with any further condition denies only some insecure requests,
    and one that names only some objects, or everyone but some principals,
    or every action but some, leaves the rest allowed: none of those is
    counted. IAM reads condition keys and actions without regard to case,
    a value as a list of values, and `BoolIfExists` as `Bool` for a key
    every request carries."""
    for s in statements(policy):
        if s.get("Effect") != "Deny" or {"NotPrincipal", "NotAction", "NotResource"} & set(s):
            continue
        principal = s.get("Principal")
        if principal != "*" and (
            not isinstance(principal, dict) or "*" not in _list(principal.get("AWS"))
        ):
            continue
        if not {"*", "s3:*"} & {str(a).lower() for a in _list(s.get("Action"))}:
            continue
        if bucket is not None and not any(
            fnmatchcase(f"arn:aws:s3:::{bucket}/object", str(r)) for r in _list(s.get("Resource"))
        ):
            continue
        cond = s.get("Condition") or {}
        if len(cond) != 1:
            continue
        ((op, test),) = cond.items()
        if op not in ("Bool", "BoolIfExists") or not isinstance(test, dict) or len(test) != 1:
            continue
        ((key, values),) = test.items()
        values = _list(values)
        if (
            key.lower() == "aws:securetransport"
            and values
            and all(str(v).lower() == "false" for v in values)
        ):
            return True
    return False


def policy_document(value) -> dict | None:
    """A policy document as IAM gives it: boto3 gives a dict, the API
    URL-encoded JSON. None if it cannot be read."""
    if isinstance(value, dict):
        return value
    if not isinstance(value, str):
        return None
    for text in (value, unquote(value)):
        try:
            doc = json.loads(text)
        except ValueError:
            continue
        return doc if isinstance(doc, dict) else None
    return None


def _list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def statements(doc: dict) -> list[dict]:
    return [s for s in _list(doc.get("Statement")) if isinstance(s, dict)]


def allows(doc: dict) -> tuple[list[str], bool]:
    """(the actions and action patterns the Allow statements name, whether
    any allows by NotAction)."""
    named, excepting = set(), False
    for s in statements(doc):
        if s.get("Effect") != "Allow":
            continue
        named.update(a for a in _list(s.get("Action")) if isinstance(a, str))
        excepting = excepting or "NotAction" in s
    return sorted(named), excepting


# The actions that assume a role. A trust policy may allow others too
# (`sts:TagSession`, `sts:SetSourceIdentity`), which assume nothing alone.
_ASSUME = ("sts:assumerole", "sts:assumerolewithwebidentity", "sts:assumerolewithsaml")


def _assumes(s: dict) -> bool:
    """Whether an Allow statement of a trust policy lets its principals
    assume the role: an action it names, with IAM's wildcards and without
    regard to case, is one that does, or it allows all but some actions and
    those are not all of them."""
    if "NotAction" in s:
        but = [str(a).lower() for a in _list(s["NotAction"])]
        return any(not any(fnmatchcase(x, b) for b in but) for x in _ASSUME)
    return any(fnmatchcase(x, str(a).lower()) for a in _list(s.get("Action")) for x in _ASSUME)


def trusted(doc: dict) -> list[str]:
    """Who a role's trust policy lets assume it, as `<kind>:<principal>`."""
    out = set()
    for s in statements(doc):
        if s.get("Effect") != "Allow" or not _assumes(s):
            continue
        principal = s.get("Principal")
        if principal == "*" or "NotPrincipal" in s:
            out.add("AWS:*")
            continue
        for kind, who in (principal or {}).items() if isinstance(principal, dict) else []:
            out.update(f"{kind}:{w}" for w in _list(who))
    return sorted(out)


def web_subjects(doc: dict) -> list[str]:
    """The subjects a trust policy lets assume a role through OIDC, as
    `<issuer>:sub=<pattern>`: a GitHub repository and branch, a Kubernetes
    service account."""
    out = set()
    for s in statements(doc):
        if s.get("Effect") != "Allow" or not _assumes(s):
            continue
        for op, test in (s.get("Condition") or {}).items():
            for k, v in test.items() if isinstance(test, dict) else []:
                if not k.lower().endswith(":sub"):
                    continue
                # A negated test (`StringNotLike`) names the subjects it
                # keeps out: every other subject may assume the role.
                if "Not" in op:
                    out.add(f"{k}=*")
                else:
                    out.update(f"{k}={w}" for w in _list(v))
    return sorted(out)


def workloads(trust: dict[str, list[str] | None], account: str, issuers: Iterable[str]) -> set[str]:
    """The roles, by name, that only workloads may assume: each principal
    its trust policy names is an AWS service, an OIDC provider whose tokens
    are a workload's (`issuers`, matched as globs against the provider's
    URL), or another role of this account that only workloads may assume.
    `trust` is each role's principals, None where its trust policy could
    not be read. A role that trusts nothing is not a workload's."""
    issuers = list(issuers)
    chained = re.compile(rf"^AWS:arn:[^:]+:iam::{account}:role/(?:.*/)?([^/]+)$")
    found: set[str] = set()

    def theirs(principal: str) -> bool:
        kind, _, who = principal.partition(":")
        if kind == "Service":
            return True
        if kind == "Federated":
            _, _, url = who.partition(":oidc-provider/")
            return bool(url) and any(fnmatchcase(url, i) for i in issuers)
        role = chained.match(principal)
        return bool(role) and role[1] in found

    while True:
        more = {
            name
            for name, who in trust.items()
            if name not in found and who and all(theirs(p) for p in who)
        }
        if not more:
            return found
        found |= more


def owner_of(tags: list[dict], name: str = OWNER_TAG) -> tuple[str | None, str | None]:
    """(the owner tag's value, the email in it if it is one). Tag keys are
    matched without regard to case, as people write them every way."""
    value = next((t.get("Value") for t in tags if t.get("Key", "").lower() == name.lower()), None)
    value = value.strip() if isinstance(value, str) else None
    email = value.lower() if value and "@" in value and " " not in value else None
    return value or None, email


def read_account(
    fetch: Fetch, owner_tag: str = OWNER_TAG, issuers: Iterable[str] = WORKLOAD_ISSUERS
) -> list[Reading]:
    """The account's settings, its IAM users and roles, and its S3 buckets,
    as three readings, one per scope, and a reading for each managed policy
    a role has attached."""
    account = fetch("sts", "GetCallerIdentity")["Account"]
    key = f"aws:account:{account}"
    settings, iam, s3 = Reading(key), Reading(f"{key}/iam"), Reading(f"{key}/s3")
    # A person named by a tag is an address and nothing more: AWS does not
    # say whether they still work here (STACK 31).
    iam.uncovered.add("active")
    s3.uncovered.add("active")

    def say(out, subject, cls, typ, pred, value, is_item=False):
        o = value if is_item else lit(value)
        out.assertions.append(Assertion("+", subject, cls, typ, out.scope, pred, is_item, o))

    def acct(pred, value):
        say(settings, key, "Account", "aws_account", pred, value)

    def get(out, preds, service, operation, item=None, **params):
        """A call that may be refused; a refusal leaves `preds` uncovered in
        that reading's scope, or, for a call about one `item` alone, of
        that item only. Returns the response, None if refused, or a
        Missing if AWS says there is no such thing."""
        try:
            return fetch(service, operation, **params)
        except Refused as e:
            blind(out, preds, item)
            why = f" (unreachable: {e.__cause__})" if isinstance(e, Unreachable) else ""
            out.refused.append(call_key(service, operation, **params) + why)
            return None
        except Missing as e:
            return e

    def own(out, subject, cls, typ, tags):
        value, email = owner_of(tags, owner_tag)
        if value:
            say(out, subject, cls, typ, "owner_tag", value)
        if email:
            person = f"aws:person:{out.scope}:{email}"
            say(out, person, "Person", "aws_owner_tag", "verified_email", email)
            say(out, subject, cls, typ, "owned_by", person, is_item=True)

    acct("account_id", account)

    summary = get(settings, ROOT, "iam", "GetAccountSummary")
    if isinstance(summary, dict):
        m = summary.get("SummaryMap", {})
        acct("root_mfa", m.get("AccountMFAEnabled", 0) == 1)
        acct("root_has_access_keys", m.get("AccountAccessKeysPresent", 0) > 0)

    policy = get(settings, PASSWORD, "iam", "GetAccountPasswordPolicy")
    if isinstance(policy, Missing):
        acct("password_policy", False)
    elif policy is not None:
        p = policy.get("PasswordPolicy", {})
        acct("password_policy", True)
        acct("password_minimum_length", p.get("MinimumPasswordLength", 0))
        # Not set means no earlier password is remembered.
        acct("password_reuse_prevention", p.get("PasswordReusePrevention", 0))

    block = get(settings, BLOCKS, "s3control", "GetPublicAccessBlock", AccountId=account)
    if block is not None:
        conf = {} if isinstance(block, Missing) else block.get("PublicAccessBlockConfiguration", {})
        for pred, name in _BLOCK_FIELDS.items():
            acct(pred, bool(conf.get(name, False)))

    # Refused, nothing about users is known: every predicate they carry.
    every_user = USER + KEY + OWNER + ["name", "arn", "key_id"]
    users = get(iam, every_user, "iam", "ListUsers")
    for u in (users or {}).get("Users", []) if isinstance(users, dict) else []:
        name = u["UserName"]
        ukey = f"aws:iam_user:{account}:{name}"
        iam.users += 1

        def user(pred, value, is_item=False, ukey=ukey):
            say(iam, ukey, "Account", "aws_iam_user", pred, value, is_item)

        user("name", name)
        user("arn", u.get("Arn"))
        user("part_of", key, is_item=True)
        login = get(iam, ["console_access"], "iam", "GetLoginProfile", ukey, UserName=name)
        if login is not None:
            user("console_access", not isinstance(login, Missing))
        mfa = get(iam, ["mfa_devices"], "iam", "ListMFADevices", ukey, UserName=name)
        if isinstance(mfa, dict):
            user("mfa_devices", len(mfa.get("MFADevices", [])))
        tags = get(iam, OWNER, "iam", "ListUserTags", ukey, UserName=name)
        if isinstance(tags, dict):
            own(iam, ukey, "Account", "aws_iam_user", tags.get("Tags", []))
        keys = get(iam, ["key_id", *KEY], "iam", "ListAccessKeys", UserName=name)
        for k in (keys or {}).get("AccessKeyMetadata", []) if isinstance(keys, dict) else []:
            kkey = f"aws:access_key:{account}:{k['AccessKeyId']}"
            for pred, value, is_item in (
                ("key_id", k["AccessKeyId"], False),
                ("status", k.get("Status"), False),
                ("created", _date(k.get("CreateDate")), False),
                ("part_of", ukey, True),
            ):
                say(iam, kkey, "Credential", "aws_access_key", pred, value, is_item)

    def describe(out, pkey, typ, name, doc):
        """What a policy allows, or, unreadable, nothing (uncovered)."""
        if doc is None:
            blind(out, POLICY, pkey)
            out.refused.append(f"{pkey} (not a policy document)")
            return
        named, excepting = allows(doc)
        say(out, pkey, "Role", typ, "policy_name", name)
        body = documents.canonical(doc)
        h = documents.digest(body)
        out.documents[h] = body
        say(out, pkey, "Role", typ, "policy_document", h)
        for action in named:
            say(out, pkey, "Role", typ, "allows", action)
        say(out, pkey, "Role", typ, "allows_except", excepting)

    # Refused, nothing about roles is known, nor what is granted to them.
    managed: set[str] = set()
    roles = get(iam, ROLE + GRANT + POLICY, "iam", "ListRoles")
    roles = (roles or {}).get("Roles", []) if isinstance(roles, dict) else []
    trusts = {r["RoleName"]: policy_document(r.get("AssumeRolePolicyDocument")) for r in roles}
    linked = {r["RoleName"] for r in roles if r.get("Path", "/").startswith("/aws-service-role/")}
    workload_roles = workloads(
        {n: None if d is None else trusted(d) for n, d in trusts.items() if n not in linked},
        account,
        issuers,
    )
    for r in roles:
        name = r["RoleName"]
        rkey = f"aws:iam_role:{account}:{name}"
        iam.roles += 1

        def role(pred, value, is_item=False, rkey=rkey):
            say(iam, rkey, "Account", "aws_iam_role", pred, value, is_item)

        role("name", name)
        role("arn", r.get("Arn"))
        role("iam_role", f"{account}/{name}")
        role("part_of", key, is_item=True)
        if r.get("CreateDate"):
            role("created", _date(r["CreateDate"]))
        trust = trusts[name]
        workload = name in workload_roles
        if trust is None:
            blind(iam, ["trusted", "trusted_subject", "workload"], rkey)
        else:
            for principal in trusted(trust):
                role("trusted", principal)
            for subject in web_subjects(trust):
                role("trusted_subject", subject)
            role("workload", workload)
        role("service_linked", name in linked)

        def grant(gkey, policy, defined_by, rkey=rkey, workload=workload):
            for pred, value, is_item in (
                ("policy", policy, False),
                ("grants_to", rkey, True),
                ("on", key, True),
                ("member_type", "workload_role" if workload else "role", False),
                ("defined_by", defined_by, True),
            ):
                say(iam, gkey, "Entitlement", "aws_role_policy", pred, value, is_item)

        attached = get(iam, GRANT, "iam", "ListAttachedRolePolicies", RoleName=name)
        for a in attached.get("AttachedPolicies", []) if isinstance(attached, dict) else []:
            arn = a["PolicyArn"]
            grant(
                f"aws:role_policy:{account}:{name}:{arn}", a.get("PolicyName"), f"aws:policy:{arn}"
            )
            managed.add(arn)
        inline = get(iam, GRANT, "iam", "ListRolePolicies", RoleName=name)
        for pname in inline.get("PolicyNames", []) if isinstance(inline, dict) else []:
            pkey = f"aws:inline_policy:{account}:{name}:{pname}"
            grant(f"aws:role_policy:{account}:{name}:inline:{pname}", pname, pkey)
            got = get(iam, POLICY, "iam", "GetRolePolicy", pkey, RoleName=name, PolicyName=pname)
            if isinstance(got, dict):
                describe(
                    iam,
                    pkey,
                    "aws_inline_policy",
                    pname,
                    policy_document(got.get("PolicyDocument")),
                )
            elif isinstance(got, Missing):
                blind(iam, POLICY, pkey)

    buckets = get(
        s3, BLOCKS + TRANSPORT + OWNER + ["name", "s3_bucket", "part_of"], "s3", "ListBuckets"
    )
    for b in (buckets or {}).get("Buckets", []) if isinstance(buckets, dict) else []:
        name = b["Name"]
        bkey = f"aws:s3_bucket:{name}"
        s3.buckets += 1

        def bucket(pred, value, is_item=False, bkey=bkey):
            say(s3, bkey, "Datastore", "aws_s3_bucket", pred, value, is_item)

        bucket("name", name)
        bucket("s3_bucket", name)  # as a declaration names it (aws-bucket-by-name)
        bucket("part_of", key, is_item=True)
        block = get(s3, BLOCKS, "s3", "GetPublicAccessBlock", bkey, Bucket=name)
        if block is not None:
            conf = (
                {}
                if isinstance(block, Missing)
                else block.get("PublicAccessBlockConfiguration", {})
            )
            for pred, field_ in _BLOCK_FIELDS.items():
                bucket(pred, bool(conf.get(field_, False)))
        tags = get(s3, OWNER, "s3", "GetBucketTagging", bkey, Bucket=name)
        if isinstance(tags, dict):
            own(s3, bkey, "Datastore", "aws_s3_bucket", tags.get("TagSet", []))
        policy = get(s3, TRANSPORT, "s3", "GetBucketPolicy", bkey, Bucket=name)
        if isinstance(policy, Missing):
            bucket("has_policy", False)
            bucket("denies_insecure_transport", False)
        elif policy is not None:
            try:
                doc = json.loads(policy.get("Policy") or "{}")
            except ValueError:
                blind(s3, TRANSPORT, bkey)  # unreadable is not known either way
                s3.refused.append(f"s3:GetBucketPolicy Bucket={name} (not JSON)")
                continue
            bucket("has_policy", True)
            bucket("denies_insecure_transport", denies_insecure_transport(doc, name))

    # What each managed policy a role has attached allows, each a scope of
    # its own: AWS's own are the same in every account that attaches them.
    policies = []
    for arn in sorted(managed):
        out = Reading(f"aws:policy:{arn}")
        policies.append(out)
        got = get(out, POLICY, "iam", "GetPolicy", PolicyArn=arn)
        if not isinstance(got, dict):
            out.uncovered.update(POLICY)
            continue
        p = got.get("Policy", {})
        version = get(
            out,
            POLICY,
            "iam",
            "GetPolicyVersion",
            PolicyArn=arn,
            VersionId=p.get("DefaultVersionId"),
        )
        if not isinstance(version, dict):
            out.uncovered.update(POLICY)
            continue
        doc = policy_document(version.get("PolicyVersion", {}).get("Document"))
        describe(out, f"aws:policy:{arn}", "aws_managed_policy", p.get("PolicyName"), doc)
    return [settings, iam, s3, read_trails(fetch, account, say), *policies]


def data_recorded(selectors: dict) -> tuple[bool, list[str]]:
    """(whether a trail records every management event, the services whose
    data events it records whole: `s3`, `lambda`, `dynamodb`), from
    GetEventSelectors. A selector that records only reads or only writes,
    or only some buckets, functions or tables, records nothing whole."""
    management, services = False, set()
    for sel in selectors.get("EventSelectors") or []:
        if sel.get("ReadWriteType", "All") != "All":
            continue
        if sel.get("IncludeManagementEvents", True) and not sel.get(
            "ExcludeManagementEventSources"
        ):
            management = True
        for res in sel.get("DataResources") or []:
            service = _DATA_TYPES.get(res.get("Type"))
            if service and any(v in _ALL_OF[service] for v in res.get("Values", [])):
                services.add(service)
    for sel in selectors.get("AdvancedEventSelectors") or []:
        fields = {f.get("Field"): f for f in sel.get("FieldSelectors", [])}
        category = (fields.pop("eventCategory", {}) or {}).get("Equals") or []
        if category == ["Management"] and not fields:
            management = True
        elif category == ["Data"] and set(fields) == {"resources.type"}:
            only = fields["resources.type"]
            if set(only) == {"Field", "Equals"} and len(only["Equals"]) == 1:
                service = _DATA_TYPES.get(only["Equals"][0])
                if service:
                    services.add(service)
    return management, sorted(services)


_DATA_TYPES = {
    "AWS::S3::Object": "s3",
    "AWS::Lambda::Function": "lambda",
    "AWS::DynamoDB::Table": "dynamodb",
}
# The values of a basic data resource that mean every bucket, function or
# table.
_ALL_OF = {
    "s3": {"arn:aws:s3", "arn:aws:s3:::"},
    "lambda": {"arn:aws:lambda"},
    "dynamodb": {"arn:aws:dynamodb"},
}


def read_trails(fetch: Fetch, account: str, say) -> Reading:
    """The trails that record the account's calls: its own, and its
    organisation's, which AWS lists in each member account."""
    out = Reading(f"aws:account:{account}/cloudtrail")
    listed = fetch_or(out, TRAIL + ["part_of"], fetch, "cloudtrail", "DescribeTrails")
    for t in (listed or {}).get("trailList", []) if isinstance(listed, dict) else []:
        arn = t["TrailARN"]
        tkey = f"aws:trail:{arn}"

        def trail(pred, value, is_item=False, tkey=tkey):
            say(out, tkey, "Service", "aws_cloudtrail_trail", pred, value, is_item)

        trail("trail_name", t.get("Name"))
        trail("part_of", f"aws:account:{account}", is_item=True)
        trail("home_region", t.get("HomeRegion"))
        trail("multi_region", bool(t.get("IsMultiRegionTrail")))
        trail("organization_trail", bool(t.get("IsOrganizationTrail")))
        status = fetch_or(out, ["logging", "delivering", "delivery_error"], fetch, "cloudtrail",
                          "GetTrailStatus", tkey, Name=arn)  # fmt: skip
        if isinstance(status, dict):
            trail("logging", bool(status.get("IsLogging")))
            # A trail can log and still not deliver: its bucket gone, or its
            # policy changed. AWS keeps the last error until a delivery works.
            error = status.get("LatestDeliveryError")
            trail("delivering", not error)
            if error:
                trail("delivery_error", error)
        selectors = fetch_or(
            out, ["records_management", "records_data"], fetch, "cloudtrail",
            "GetEventSelectors", tkey, TrailName=arn,
        )  # fmt: skip
        if isinstance(selectors, dict):
            management, services = data_recorded(selectors)
            trail("records_management", management)
            for service in services:
                trail("records_data", service)
    return out


def blind(out: Reading, preds: Iterable[str], item: str | None = None) -> None:
    """`preds` could not be read: of `item` alone, or of the whole scope."""
    if item is None:
        out.uncovered.update(preds)
    else:
        out.uncovered_items.setdefault(item, set()).update(preds)


def fetch_or(
    out: Reading, preds: list[str], fetch: Fetch, service: str, operation: str,
    item: str | None = None, **params,
):  # fmt: skip
    """A call that may be refused or answer that there is no such thing;
    either leaves `preds` uncovered in `out`, of `item` alone if it is about
    one item."""
    try:
        return fetch(service, operation, **params)
    except (Refused, Missing):
        blind(out, preds, item)
        out.refused.append(call_key(service, operation, **params))
        return None


def _date(value) -> str | None:
    """A date AWS gives, as an ISO date: boto3 gives a datetime, a recording
    gives text."""
    if value is None:
        return None
    if hasattr(value, "date"):
        return value.date().isoformat()
    return str(value)[:10]


def collect(
    store: Store,
    fetch: Fetch,
    owner_tag: str = OWNER_TAG,
    issuers: Iterable[str] = WORKLOAD_ISSUERS,
    observed_at: datetime | None = None,
) -> list[tuple[RunStats, Reading]]:
    """Read the account into the store. `observed_at` is when what is read
    was so, if not now: a recording's time."""
    out = []
    for reading in read_account(fetch, owner_tag, issuers):
        for body in reading.documents.values():
            documents.put(store, body)
        stats = store.collect(
            GRAPH,
            [reading.scope],
            reading.assertions,
            observed_at=observed_at,
            uncovered=reading.uncovered,
            uncovered_items=reading.uncovered_items,
        )
        out.append((stats, reading))
    return out
