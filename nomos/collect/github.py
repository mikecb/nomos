"""The GitHub collector: one repository per run, read through the REST API.

It asserts into the graph `observed/github`, with one scope per repository.
What the API refuses is not guessed at: the predicates behind a refused call
are reported as uncovered, so the run closes nothing under them and a rule
that needs them is unknown (DESIGN 7.4).

The collector is given a `fetch`, not a credential. `gh_fetch` calls the
`gh` command, which is enough for a person's own repositories; a GitHub App
(STACK 5) is another `fetch`.
"""

from __future__ import annotations

import base64
import json
import re
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field

from nomos import declarations
from nomos.collect import NotSignedIn, http, lit
from nomos.store import Assertion, RunStats, Store

GRAPH = "observed/github"

# (status, body). 200 with a body, 204 with None, 404, or 403 for refused.
Fetch = Callable[[str], tuple[int, object]]

BRANCH = [
    "default_branch.blocks_force_push",
    "default_branch.blocks_deletion",
    "default_branch.requires_pull_request",
    "default_branch.required_approvals",
    "default_branch.requires_status_checks",
]
SECURITY = ["secret_scanning", "secret_scanning_push_protection", "dependabot_security_updates"]
ACTIONS = ["actions.enabled", "actions.allowed_actions"]
ACTIONS_TOKEN = ["actions.default_workflow_permissions", "actions.can_approve_pull_requests"]
OWNERSHIP = ["has_codeowners", "owned_by"]
GRANT = ["role", "grants_to", "on"]
# Collaborators refused: who holds what on this repository is unknown. Said
# as `^on`, of the repository, not `on`, which would leave every grant from
# every source unknown (STACK 38).
GRANT_REFUSED = ["role", "grants_to", "^on"]
WORKFLOW = ["name", "path", "state", "part_of"]
WORKFLOW_TEXT = ["uses", "declares_permissions", "on_pull_request_target"]

PAGE = 100  # GitHub's largest page
# What a repository declares (declarations.py): its Terraform files, and the
# resources in them. A repository with more files than this is read in part
# and its declarations are uncovered.
DECLARES = ["declares"]
TERRAFORM_FILES = 200

_USES = re.compile(r"^\s*(?:-\s*)?uses:\s*['\"]?([^'\"\s#]+)", re.M)


_TRANSPORT = http.Transport()


def _gh(path: str) -> tuple[int, dict | None, object]:
    """One `gh api` call: (status, None, the completed process). GitHub's
    rate limits answer 429, or 403 saying so; both are tried again later."""
    p = subprocess.run(["gh", "api", path], capture_output=True, text=True)
    if p.returncode == 0:
        return 200, None, p
    m = re.search(r"HTTP (\d{3})", p.stderr)
    status = int(m.group(1)) if m else 0
    if status == 403 and "rate limit" in p.stderr.lower():
        status = 429
    return status, None, p


def gh_fetch(path: str, transport: http.Transport | None = None) -> tuple[int, object]:
    status, _, p = (transport or _TRANSPORT).call(lambda: _gh(path))
    if status == 200:
        return (200, json.loads(p.stdout)) if p.stdout.strip() else (204, None)
    if status == 0:
        raise RuntimeError(f"gh api {path}: {p.stderr.strip()}")
    if status == 401:
        raise NotSignedIn("GitHub", path)
    if status == 403:
        return 403, None
    if status == 404:
        return 404, None
    raise RuntimeError(f"gh api {path}: HTTP {status}")


def default_owners(codeowners: str) -> list[str]:
    """The accounts and teams named on the last `*` line of a CODEOWNERS file."""
    owners: list[str] = []
    for line in codeowners.splitlines():
        parts = line.split("#")[0].split()
        if parts and parts[0] == "*":
            owners = [p[1:] for p in parts[1:] if p.startswith("@")]
    return owners


@dataclass
class Reading:
    scope: str
    assertions: list[Assertion] = field(default_factory=list)
    uncovered: set[str] = field(default_factory=set)
    refused: list[str] = field(default_factory=list)


def read_repository(fetch: Fetch, owner: str, name: str) -> Reading:
    full = f"{owner}/{name}"
    base = f"repos/{full}"
    key = f"github:repo:{full}"
    out = Reading(scope=key)

    def say(subject, cls, typ, pred, value, is_item=False):
        o = value if is_item else lit(value)
        out.assertions.append(Assertion("+", subject, cls, typ, key, pred, is_item, o))

    def repo(pred, value, is_item=False):
        say(key, "Repository", "github_repository", pred, value, is_item)

    def get(path, preds):
        """A call that may be refused; a refusal leaves `preds` uncovered."""
        status, body = fetch(path)
        if status == 403:
            out.uncovered.update(preds)
            out.refused.append(path)
        return status, body

    def every(path, preds, field=None):
        """Every page of a list, GitHub's `page` after `page`, until one is
        short (`?per_page=100` in `path`). A page refused or missing past
        the first leaves the whole list unread: part of it is not all of it."""
        status, body = get(path, preds)
        if status != 200:
            return status, body
        items = list(body if field is None else body.get(field, []))
        last, n = len(items), 1
        while last == PAGE:
            n += 1
            status, page = fetch(f"{path}&page={n}")
            if status != 200:
                out.uncovered.update(preds)
                out.refused.append(f"{path}&page={n}")
                return 403, None
            more = page if field is None else page.get(field, [])
            items += more
            last = len(more)
        return 200, items if field is None else body | {field: items}

    status, r = fetch(base)
    if status != 200:
        raise RuntimeError(f"{full}: cannot read the repository (HTTP {status})")

    repo("name", r["full_name"])
    repo("part_of", f"github:account:{r['owner']['login']}", is_item=True)
    for pred in ("visibility", "archived", "fork", "default_branch"):
        repo(pred, r[pred])
    repo("delete_branch_on_merge", r.get("delete_branch_on_merge", False))
    repo("license", (r.get("license") or {}).get("spdx_id"))

    # Only an administrator is shown the security settings.
    sec = r.get("security_and_analysis")
    if sec is None:
        out.uncovered.update(SECURITY)
        out.refused.append(f"{base} (security_and_analysis)")
    else:
        for pred in SECURITY:
            repo(pred, sec.get(pred, {}).get("status") == "enabled")

    status, _ = get(f"{base}/vulnerability-alerts", ["dependabot_alerts"])
    if status in (204, 404):
        repo("dependabot_alerts", status == 204)

    # The default branch: rulesets and the older branch protection together.
    branch = r["default_branch"]
    s_rules, rules = get(f"{base}/rules/branches/{branch}", BRANCH)
    s_prot, prot = get(f"{base}/branches/{branch}/protection", BRANCH)
    if 403 not in (s_rules, s_prot):
        kinds = {x["type"]: x.get("parameters") or {} for x in (rules or [])}
        prot = prot if s_prot == 200 else None
        reviews = (prot or {}).get("required_pull_request_reviews")
        approvals = max(
            kinds.get("pull_request", {}).get("required_approving_review_count", 0),
            (reviews or {}).get("required_approving_review_count", 0),
        )
        allows = lambda k: bool(prot) and prot.get(k, {}).get("enabled", False)  # noqa: E731
        repo(
            "default_branch.blocks_force_push",
            "non_fast_forward" in kinds or (bool(prot) and not allows("allow_force_pushes")),
        )
        repo(
            "default_branch.blocks_deletion",
            "deletion" in kinds or (bool(prot) and not allows("allow_deletions")),
        )
        repo("default_branch.requires_pull_request", "pull_request" in kinds or bool(reviews))
        repo("default_branch.required_approvals", approvals)
        # A rule that requires checks and names none requires nothing.
        named = kinds.get("required_status_checks", {}).get("required_status_checks") or []
        old = (prot or {}).get("required_status_checks") or {}
        named = [*named, *old.get("contexts", []), *old.get("checks", [])]
        repo("default_branch.requires_status_checks", bool(named))

    # CODEOWNERS is where ownership of code is declared. The owners of the
    # last line that covers everything are the repository's owners.
    found, declared = False, []
    for path in ("CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS"):
        status, body = get(f"{base}/contents/{path}", OWNERSHIP)
        if status == 200 and not found:
            found = True
            text = base64.b64decode(body.get("content", "")).decode("utf-8", "replace")
            declared = default_owners(text)
    if not out.uncovered.intersection(OWNERSHIP):
        repo("has_codeowners", found)
        for who in declared:
            kind = "team" if "/" in who else "user"
            repo("owned_by", f"github:{kind}:{who}", is_item=True)

    status, a = get(f"{base}/actions/permissions", ACTIONS)
    if status == 200:
        repo("actions.enabled", a["enabled"])
        repo("actions.allowed_actions", a.get("allowed_actions"))
    status, a = get(f"{base}/actions/permissions/workflow", ACTIONS_TOKEN)
    if status == 200:
        repo("actions.default_workflow_permissions", a["default_workflow_permissions"])
        repo("actions.can_approve_pull_requests", a["can_approve_pull_request_reviews"])

    # Who can do what: one Entitlement per person and repository.
    status, people = every(f"{base}/collaborators?per_page={PAGE}", GRANT_REFUSED)
    if status == 200:
        for c in people:
            grant = f"github:grant:{full}:{c['login']}"
            role = c.get("role_name") or max(
                (k for k, v in c.get("permissions", {}).items() if v), default="read"
            )
            for pred, value, is_item in (
                ("role", role, False),
                ("grants_to", f"github:user:{c['login']}", True),
                ("on", key, True),
            ):
                say(grant, "Entitlement", "github_repository_role", pred, value, is_item)

    # Workflows, and what their text shows.
    status, w = every(
        f"{base}/actions/workflows?per_page={PAGE}", WORKFLOW + WORKFLOW_TEXT, "workflows"
    )
    if status == 200:
        for wf in w["workflows"]:
            path = wf["path"]
            if not path.startswith(".github/workflows/"):
                continue  # generated by GitHub, with no file to read
            wkey = f"github:workflow:{full}:{path}"

            def flow(pred, value, is_item=False, wkey=wkey):
                say(wkey, "Workload", "github_workflow", pred, value, is_item)

            flow("name", wf["name"])
            flow("path", path)
            flow("state", wf["state"])
            flow("part_of", key, is_item=True)
            status, body = get(f"{base}/contents/{path}", WORKFLOW_TEXT)
            if status == 200:
                text = base64.b64decode(body["content"]).decode("utf-8", "replace")
                for used in sorted(set(_USES.findall(text))):
                    flow("uses", used)
                flow("declares_permissions", bool(re.search(r"^permissions:", text, re.M)))
                flow("on_pull_request_target", "pull_request_target" in text)

    # Terraform files on the default branch, and what each declares. A
    # resource is said as the source it describes names it (an S3 bucket
    # by `s3_bucket`), so identity rules join it to that source's record.
    status, tree = get(f"{base}/git/trees/{branch}?recursive=1", DECLARES)
    if status == 200:
        files = sorted(
            e["path"]
            for e in tree.get("tree", [])
            if e.get("type") == "blob" and e.get("path", "").endswith(".tf")
        )
        if tree.get("truncated") or len(files) > TERRAFORM_FILES:
            out.uncovered.update(DECLARES)
            out.refused.append(f"{base}/git/trees/{branch} (too many files to read whole)")
            files = files[:TERRAFORM_FILES]
        for path in files:
            status, body = get(f"{base}/contents/{path}?ref={branch}", DECLARES)
            if status != 200:
                continue
            text = base64.b64decode(body.get("content", "")).decode("utf-8", "replace")
            dkey = f"github:declaration:{full}:{path}"

            def decl(pred, value, is_item=False, dkey=dkey):
                say(dkey, "Artifact", "terraform_file", pred, value, is_item)

            decl("path", path)
            decl("repository", full)
            decl("part_of", key, is_item=True)
            for typ, name in declarations.declared(text):
                if typ == "aws_s3_bucket":
                    rkey = f"aws:s3_bucket:{name}"
                    say(rkey, "Datastore", "aws_s3_bucket", "s3_bucket", name)
                    decl("declares", rkey, is_item=True)
    return out


def account_reading(repository: dict) -> Reading:
    """What a repository's own description says of the account it is in. A
    personal account is its user's; who owns an organisation is not shown."""
    login, kind = repository["owner"]["login"], repository["owner"].get("type", "User")
    key = f"github:account:{login}"
    out = Reading(scope=key)
    type_ = "github_organization" if kind == "Organization" else "github_user_account"
    for pred, value, is_item in (("login", login, False), ("kind", kind, False)):
        out.assertions.append(Assertion("+", key, "Account", type_, key, pred, is_item, lit(value)))
    if kind == "Organization":
        out.uncovered.add("owned_by")
    else:
        out.assertions.append(
            Assertion("+", key, "Account", type_, key, "owned_by", True, f"github:user:{login}")
        )
    return out


def person_reading(fetch: Fetch, login: str) -> Reading:
    """A GitHub user as a person. Their verified email is shown only to
    themselves, so it is read only when the collector signs in as them;
    for anyone else it is uncovered, not absent."""
    key = f"github:user:{login}"
    out = Reading(scope=key)

    def say(pred, value):
        out.assertions.append(
            Assertion("+", key, "Person", "github_user", key, pred, False, lit(value))
        )

    say("login", login)
    # A code host does not say whether someone still works here; a directory does.
    out.uncovered.add("active")
    # The same login as a directory may record it, for the identity rule.
    say("github_login", login.lower())
    status, body = fetch(f"users/{login}")
    if status == 200:
        if body.get("name"):
            say("name", body["name"])
    else:
        out.uncovered.add("name")
        if status == 403:
            out.refused.append(f"users/{login}")
    status, me = fetch("user")
    emails = fetch("user/emails") if status == 200 and me.get("login") == login else (403, None)
    if emails[0] == 200:
        for e in emails[1]:
            if e.get("verified") and e.get("primary"):
                say("verified_email", e["email"].lower())
    else:
        out.uncovered.add("verified_email")
    return out


def people(*readings: Reading) -> list[str]:
    """The users that readings name as owners: the ones worth reading as people."""
    return sorted(
        {
            a.o.removeprefix("github:user:")
            for r in readings
            for a in r.assertions
            if a.p == "owned_by" and a.o_is_item and a.o.startswith("github:user:")
        }
    )


def collect(store: Store, fetch: Fetch, owner: str, name: str) -> tuple[RunStats, Reading]:
    reading = read_repository(fetch, owner, name)
    stats = store.collect(GRAPH, [reading.scope], reading.assertions, uncovered=reading.uncovered)
    found = [reading]
    status, repository = fetch(f"repos/{owner}/{name}")
    if status == 200:
        account = account_reading(repository)
        store.collect(GRAPH, [account.scope], account.assertions, uncovered=account.uncovered)
        found.append(account)
    for login in people(*found):
        person = person_reading(fetch, login)
        store.collect(GRAPH, [person.scope], person.assertions, uncovered=person.uncovered)
        reading.refused.extend(person.refused)
    return stats, reading
