"""The AWS collector: one account per run, read through the AWS APIs.

What it reads is what the first cloud norms need (norms/aws), and no more:

    the account     whether the root user has access keys and MFA, the
                    password policy, and the account's S3 public access block
    IAM users       whether each can sign in to the console, how many MFA
                    devices it has, and its access keys, each an item of its
                    own with its status and when it was made
    S3 buckets      each bucket's public access block, and whether its
                    policy refuses requests not made over TLS
    owners          the owner tag of each IAM user and bucket (its name is
                    given; `owner` by default): an email there makes the
                    user or bucket owned by the person with that address,
                    whom the identity rule on verified email links to the
                    directory's. Any other value is kept as `owner_tag` and
                    names nobody.

It asserts into `observed/aws`, in three scopes per account, each read
whole: the account's own settings, its IAM users, and its S3 buckets, so
that what is refused in one says nothing of the others. A call AWS
refuses leaves the predicates behind it uncovered, never guessed
(DESIGN 7.4), so a norm that needs them is unknown. A thing AWS says is not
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
from collections.abc import Callable
from dataclasses import dataclass, field

from nomos.collect import lit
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
OWNER_TAG = "owner"


class Refused(Exception):
    """AWS refused the call to these credentials."""


class Missing(Exception):
    """AWS answered that the thing asked for does not exist."""


# fetch(service, operation, **params) -> the whole response, every page of it.
Fetch = Callable[..., dict]

_REFUSED = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AuthorizationError"}
_MISSING = {
    "NoSuchEntity",
    "NoSuchPublicAccessBlockConfiguration",
    "NoSuchBucketPolicy",
    "NoSuchTagSet",
}


def boto3_fetch(profile: str | None = None, clients: dict | None = None) -> Fetch:
    """Read with boto3 and the credentials it finds (a profile, the
    environment, an instance role). `clients` may supply a client per
    service, as the tests do with botocore's stubs. Not run against AWS
    itself from here."""
    import boto3  # an optional dependency: `uv sync --extra aws`
    from botocore import xform_name
    from botocore.exceptions import ClientError

    session = boto3.Session(profile_name=profile) if clients is None else None
    clients = {} if clients is None else clients

    def fetch(service: str, operation: str, **params) -> dict:
        if service not in clients:
            clients[service] = session.client(service)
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
            raise

    return fetch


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
        if code:
            raise Refused(key)
        return got

    return fetch


@dataclass
class Reading:
    scope: str
    assertions: list[Assertion] = field(default_factory=list)
    uncovered: set[str] = field(default_factory=set)
    refused: list[str] = field(default_factory=list)
    users: int = 0
    buckets: int = 0


def denies_insecure_transport(policy: dict) -> bool:
    """Whether a bucket policy denies every request not made over TLS: a Deny
    for everyone, on every S3 action, when `aws:SecureTransport` is false."""
    statements = policy.get("Statement", [])
    for s in statements if isinstance(statements, list) else [statements]:
        if s.get("Effect") != "Deny":
            continue
        principal = s.get("Principal")
        if principal != "*" and (not isinstance(principal, dict) or principal.get("AWS") != "*"):
            continue
        actions = s.get("Action", [])
        actions = actions if isinstance(actions, list) else [actions]
        if not {"*", "s3:*"} & set(actions):
            continue
        cond = (s.get("Condition") or {}).get("Bool") or {}
        if str(cond.get("aws:SecureTransport", "")).lower() == "false":
            return True
    return False


def owner_of(tags: list[dict], name: str = OWNER_TAG) -> tuple[str | None, str | None]:
    """(the owner tag's value, the email in it if it is one). Tag keys are
    matched without regard to case, as people write them every way."""
    value = next((t.get("Value") for t in tags if t.get("Key", "").lower() == name.lower()), None)
    value = value.strip() if isinstance(value, str) else None
    email = value.lower() if value and "@" in value and " " not in value else None
    return value or None, email


def read_account(fetch: Fetch, owner_tag: str = OWNER_TAG) -> list[Reading]:
    """The account's settings, its IAM users and its S3 buckets, as three
    readings, one per scope."""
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

    def get(out, preds, service, operation, **params):
        """A call that may be refused; a refusal leaves `preds` uncovered in
        that reading's scope. Returns the response, None if refused, or a
        Missing if AWS says there is no such thing."""
        try:
            return fetch(service, operation, **params)
        except Refused:
            out.uncovered.update(preds)
            out.refused.append(call_key(service, operation, **params))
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
        login = get(iam, ["console_access"], "iam", "GetLoginProfile", UserName=name)
        if login is not None:
            user("console_access", not isinstance(login, Missing))
        mfa = get(iam, ["mfa_devices"], "iam", "ListMFADevices", UserName=name)
        if isinstance(mfa, dict):
            user("mfa_devices", len(mfa.get("MFADevices", [])))
        tags = get(iam, OWNER, "iam", "ListUserTags", UserName=name)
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

    buckets = get(s3, BLOCKS + TRANSPORT + OWNER + ["name", "part_of"], "s3", "ListBuckets")
    for b in (buckets or {}).get("Buckets", []) if isinstance(buckets, dict) else []:
        name = b["Name"]
        bkey = f"aws:s3_bucket:{name}"
        s3.buckets += 1

        def bucket(pred, value, is_item=False, bkey=bkey):
            say(s3, bkey, "Datastore", "aws_s3_bucket", pred, value, is_item)

        bucket("name", name)
        bucket("part_of", key, is_item=True)
        block = get(s3, BLOCKS, "s3", "GetPublicAccessBlock", Bucket=name)
        if block is not None:
            conf = (
                {}
                if isinstance(block, Missing)
                else block.get("PublicAccessBlockConfiguration", {})
            )
            for pred, field_ in _BLOCK_FIELDS.items():
                bucket(pred, bool(conf.get(field_, False)))
        tags = get(s3, OWNER, "s3", "GetBucketTagging", Bucket=name)
        if isinstance(tags, dict):
            own(s3, bkey, "Datastore", "aws_s3_bucket", tags.get("TagSet", []))
        policy = get(s3, TRANSPORT, "s3", "GetBucketPolicy", Bucket=name)
        if isinstance(policy, Missing):
            bucket("has_policy", False)
            bucket("denies_insecure_transport", False)
        elif policy is not None:
            try:
                doc = json.loads(policy.get("Policy") or "{}")
            except ValueError:
                s3.uncovered.update(TRANSPORT)  # unreadable is not known either way
                s3.refused.append(f"s3:GetBucketPolicy Bucket={name} (not JSON)")
                continue
            bucket("has_policy", True)
            bucket("denies_insecure_transport", denies_insecure_transport(doc))
    return [settings, iam, s3]


def _date(value) -> str | None:
    """A date AWS gives, as an ISO date: boto3 gives a datetime, a recording
    gives text."""
    if value is None:
        return None
    if hasattr(value, "date"):
        return value.date().isoformat()
    return str(value)[:10]


def collect(
    store: Store, fetch: Fetch, owner_tag: str = OWNER_TAG
) -> list[tuple[RunStats, Reading]]:
    out = []
    for reading in read_account(fetch, owner_tag):
        stats = store.collect(
            GRAPH, [reading.scope], reading.assertions, uncovered=reading.uncovered
        )
        out.append((stats, reading))
    return out
