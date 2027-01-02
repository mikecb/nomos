"""Command line: the schema, collectors, norms, evaluation, findings and the server."""

from __future__ import annotations

import argparse
import json
import os
import sys

from nomos import (
    answers,
    api,
    auth,
    controls,
    decide,
    feeds,
    graph,
    reconcile,
    route,
    rules,
    systems,
    teams,
)
from nomos.collect import NotSignedIn
from nomos.store import Store


def signed_in(store: Store, token_file: str | None = None) -> auth.Principal:
    """Who is running a decision: the token in NOMOS_TOKEN, or in a file, or
    else an agent's, kept by `nomos agent-login`, which acts for its person
    and never as their own sign-in."""
    token = open(token_file).read().strip() if token_file else os.environ.get("NOMOS_TOKEN", "")
    if not token:
        from nomos import agentlogin

        path = agentlogin.default_file()
        if path.exists():
            token = agentlogin.current(path, os.environ.get("NOMOS_AGENT_CLIENT_SECRET") or None)
    return auth.authenticate(store, auth.Verifier.from_env(), f"Bearer {token}")


def _agent_login(args) -> int:
    """Neither needs the database: an agent on a laptop never has it."""
    from pathlib import Path

    from nomos import agentlogin

    path = Path(args.file) if args.file else agentlogin.default_file()
    secret = os.environ.get("NOMOS_AGENT_CLIENT_SECRET") or None
    if args.cmd == "agent-token":
        token = agentlogin.current(path, secret)
        print(json.dumps({"Authorization": f"Bearer {token}"}) if args.headers else token)
        return 0
    issuer = args.issuer or os.environ.get("NOMOS_ISSUER")
    client = args.client or os.environ.get("NOMOS_AGENT_CLIENT")
    if not issuer or not client or issuer.startswith("file:"):
        print(
            "Give --issuer and --client, or set NOMOS_ISSUER (an identity provider) "
            "and NOMOS_AGENT_CLIENT.",
            file=sys.stderr,
        )
        return 2
    login = agentlogin.DeviceLogin(issuer, client, secret)
    started = login.start(args.scope or agentlogin.DEFAULT_SCOPE)
    link = started.get("verification_uri_complete") or started.get("verification_uri")
    print(f"Open {link}", file=sys.stderr)
    print(f"and confirm the code {started.get('user_code')}.", file=sys.stderr)
    agentlogin.save(path, login.wait(started))
    print(f"Signed in. The token is kept in {path}.", file=sys.stderr)
    return 0


def _channels(args) -> dict:
    """The channels this run has: print always, GitHub issues with a repository,
    email where NOMOS_SMTP_URL and NOMOS_EMAIL_FROM are set."""
    out = {"print": route.Printed()}
    if getattr(args, "repo", None):
        out["github-issues"] = route.GitHubIssues(args.repo)
    if email := route.Email.from_env():
        out["email"] = email
    return out


def _missing(channel: str) -> str:
    return {
        "github-issues": "--repo is needed for github-issues",
        "email": "email needs NOMOS_SMTP_URL and NOMOS_EMAIL_FROM",
    }.get(channel, f"no channel {channel}")


def main(argv: list[str] | None = None) -> int:
    try:
        return _main(argv)
    except (auth.Unauthenticated, auth.Forbidden, NotSignedIn, ValueError, OSError) as e:
        print(e, file=sys.stderr)
        return 1


def _main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="nomos")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init-db", help="create the tables")
    sub.add_parser("counts", help="row counts of the main tables")
    c = sub.add_parser("collect", help="read a source into its graph")
    c.add_argument(
        "source",
        choices=[
            "github",
            "directory",
            "pallas",
            "aws",
            "aws-last-accessed",
            "aws-sso",
            "gcp",
            "gcp-recommender",
            "workspace",
            "azure",
            "entra",
            "okta",
            "kubernetes",
            "unifi",
            "horae",
            "aletheia",
            "sign-in",
            "usage",
            "domains",
            "domain-list",
        ],  # fmt: skip
    )
    c.add_argument(
        "target",
        nargs="*",
        help="for github: owner/repository; for a directory: its name; for pallas with "
        "--url: which feeds (all three if none); for gcp: project IDs; for "
        "gcp-recommender: project IDs, folders/ID or organizations/ID; for azure: "
        "subscription IDs; for workspace, entra or okta: a name for the account, tenant "
        "or org; for kubernetes: a name for the cluster; for unifi: a name for the console; for horae: a name for the Horae instance; for sign-in: the directory (entra, okta or workspace) and its name as "
        "given when it was read; for usage: the GCP project, folders/ID or organizations/ID, or the AWS "
        "account ID, whose audit log petrify read",
    )
    c.add_argument(
        "--url",
        help="for pallas: its base URL (signed in as NOMOS_PALLAS_CLIENT_ID, or with "
        "NOMOS_PALLAS_TOKEN); for horae: its base URL (signed in as NOMOS_HORAE_CLIENT_ID, "
        "or with NOMOS_HORAE_TOKEN); for unifi: the console's, "
        "https://HOST (API key in NOMOS_UNIFI_KEY)",
    )
    c.add_argument("--site", default="default", help="for unifi: the site to read")
    c.add_argument(
        "--under",
        help="for gcp: read every active project under organizations/ID or folders/ID, "
        "with the target projects, if any, as a filter",
    )
    c.add_argument(
        "--management-group",
        help="for azure: read every subscription under this management group (the "
        "tenant's ID for its root group), with the target subscriptions, if any, as a filter",
    )
    c.add_argument(
        "--pin",
        help="for unifi: the SHA-256 fingerprint of the console's certificate, to trust its "
        "own self-signed one; without it the system's trust store decides",
    )
    c.add_argument(
        "--domain",
        help="for okta: the org's domain, e.g. example.okta.com (token in "
        "NOMOS_OKTA_TOKEN, an API token; NOMOS_OKTA_OAUTH=1 if it is an OAuth access token)",
    )
    c.add_argument(
        "--profile",
        help="for aws, aws-last-accessed and aws-sso: the credentials profile boto3 should use",
    )
    c.add_argument(
        "--organization",
        action="store_true",
        help="for aws: read every active account of the organisation whose management or "
        "delegated administrator account the credentials are for, each through --role",
    )
    c.add_argument(
        "--role",
        help="for aws: the read-only role to assume in each account read (name or path/name)",
    )
    c.add_argument(
        "--account",
        action="append",
        default=[],
        help="for aws: an account to read through --role, by ID or by a scope of it "
        "(aws:account:ID/iam); may be repeated. Narrows --organization to these",
    )
    c.add_argument("--external-id", help="for aws: the external ID the role's trust asks for")
    c.add_argument(
        "--owner-tag", default="owner", help="for aws and azure: the tag that names an owner"
    )
    c.add_argument(
        "--workload-issuer",
        action="append",
        default=[],
        metavar="URL",
        help="for aws: an OIDC provider (its URL without https://, globs allowed) whose "
        "tokens only workloads hold, besides GitHub Actions and EKS (repeatable)",
    )
    c.add_argument("--context", help="for kubernetes: the kubeconfig context kubectl should use")
    c.add_argument(
        "--owner-label",
        default="owner",
        help="for gcp and kubernetes: the label that names an owner",
    )
    c.add_argument(
        "--owner-domain",
        help="for gcp and kubernetes: the email domain that makes an owner label a person",
    )
    c.add_argument(
        "--customer", default="my_customer", help="for workspace: the customer ID to read"
    )
    c.add_argument("--scim", help="for a directory: its SCIM base URL (token in NOMOS_SCIM_TOKEN)")
    c.add_argument(
        "--file",
        help="for a directory: a SCIM export; for pallas: one feed's snapshot; for horae: "
        "its anomalies snapshot; for aletheia: its risk snapshot; for aws, "
        "aws-last-accessed, gcp, gcp-recommender, kubernetes and unifi: responses recorded to a file; for usage: what `petrify show --json` "
        "wrote of the audit log; for domains: what `robertparker -records -checks "
        "dns,email,tls,web` wrote; for domain-list: the company's names, one to a line, each "
        "with its owner's address or nothing",
    )
    c.add_argument(
        "--people",
        action="store_true",
        help="for usage on GCP, aws-last-accessed and gcp-recommender: read people's use too, which only the "
        "owner of what a grant is on, the person and an auditor may then read (DESIGN 6.8)",
    )
    c.add_argument("--since", help="for usage: the first day the log covers (YYYY-MM-DD)")
    c.add_argument("--until", help="for usage: the last day the log covers (YYYY-MM-DD)")
    c.add_argument(
        "--recorded",
        action="append",
        default=[],
        metavar="LIMIT",
        help="for usage: a limit of the log (as petrify names it, e.g. data-access) that "
        "does not apply, because the log was set up to record it (repeatable)",
    )
    c.add_argument(
        "--github-attribute", help="for a directory: the attribute holding GitHub logins"
    )
    bd = sub.add_parser("bind", help="propose that norms check a sub-control on a class")
    bd.add_argument("sub_control")
    bd.add_argument("item_class", metavar="CLASS")
    bd.add_argument("norms", nargs="+", help="norm package names")
    bd.add_argument("--why", required=True)
    bv = sub.add_parser("binding", help="approve, refuse or retire a binding")
    bv.add_argument("verb", choices=["approve", "refuse", "retire"])
    bv.add_argument("binding", help="its bnd_ identifier")
    sub.add_parser("bindings", help="every binding and its versions")
    ub = sub.add_parser("unbindable", help="say why a sub-control stays unbound")
    ub.add_argument("sub_control")
    ub.add_argument("reason", choices=["too_vague", "no_source", "clear"])
    sub.add_parser("controls", help="the result for every system and sub-control expected")
    sub.add_parser("tiers", help="what each criticality tier means, as Pallas words it")
    sr = sub.add_parser("severity-rule", help="show, or set, how far each reason raises severity")
    sr.add_argument("reason", nargs="?", choices=["outside_obligation", "tier_1_system"])
    sr.add_argument("steps", nargs="?", type=int)
    tg = sub.add_parser("targets", help="what a companion tool is to be pointed at, one to a line")
    tg.add_argument(
        "kind", choices=["domains"], help="domains: the company's names, for robertparker"
    )
    a = sub.add_parser("adopt", help="adopt the norms under a directory")
    a.add_argument("directory")
    r = sub.add_parser("retire", help="retire a norm by its package name")
    r.add_argument("name")
    rl = sub.add_parser(
        "release", help="record a benchmark's new version, and what moved or was removed"
    )
    rl.add_argument("benchmark", help="as norms cite it, e.g. 'CIS Amazon Web Services ...'")
    rl.add_argument("version")
    rl.add_argument("--moved", action="append", default=[], metavar="OLD=NEW",
                    help="a recommendation that has a new number")  # fmt: skip
    rl.add_argument("--removed", action="append", default=[], metavar="REC",
                    help="a recommendation that is gone")  # fmt: skip
    sub.add_parser("releases", help="benchmark releases recorded, and the norms citing older ones")
    rc = sub.add_parser("reconcile", help="bring the view up to date with the sources")
    rc.add_argument("--full", action="store_true", help="from every record, not only changes")
    sub.add_parser("disagreements", help="where sources differ, and keys that are in doubt")
    sy = sub.add_parser("systems", help="list, suggest, confirm, amend or retire systems")
    sy.add_argument(
        "action",
        nargs="?",
        default="list",
        choices=["list", "suggest", "confirm", "amend", "retire"],
    )
    sy.add_argument("id", nargs="?", type=int)
    sy.add_argument("--owner", nargs=2, metavar=("GRAPH", "KEY"), help="the owner's source record")
    sy.add_argument("--name")
    sy.add_argument(
        "--rule",
        metavar="JSON",
        help='a membership rule as Nomos keeps it, e.g. \'{"under": {"graph": G, "key": K}, '
        '"except": {"type": "unifi_client"}}\'',
    )
    sub.add_parser("evaluate", help="evaluate adopted norms and settle findings")
    sub.add_parser("results", help="every norm's current result for every item")
    wi = sub.add_parser("what-if", help="what a norm, or a norm retired, would open and close")
    wi.add_argument(
        "--norm",
        action="append",
        default=[],
        metavar="FILE",
        help="a Rego module to add, or to change the adopted norm of its name",
    )
    wi.add_argument("--retire", action="append", default=[], metavar="NAME", help="a norm")
    nw = sub.add_parser("narrower", help="the narrower grant a usage finding proposes")
    nw.add_argument("finding", help="its number or fnd_ identifier")
    f = sub.add_parser("findings", help="list findings")
    f.add_argument("--all", action="store_true", help="resolved ones too")
    no = sub.add_parser("norm-owner", help="name who owns a norm")
    no.add_argument("name", help="the norm's package name")
    no.add_argument("graph")
    no.add_argument("key")
    so = sub.add_parser("sources", help="sources: list them, runs asked for, owners, scopes")
    so.add_argument(
        "action", nargs="?", default="list", choices=["list", "requests", "owner", "approve"]
    )
    so.add_argument("source", nargs="?", help="for owner and approve: e.g. observed/aws")
    so.add_argument(
        "rest", nargs="*", help="for owner: the person's GRAPH KEY; for approve: a scope or pattern"
    )
    sub.add_parser(
        "feeds", help="feeds read from Pallas and Horae: when last read, which are stale"
    )
    tl = sub.add_parser("team-lead", help="name who answers for a team")
    tl.add_argument("graph", help="a source record of the team")
    tl.add_argument("key")
    tl.add_argument("--lead", nargs=2, metavar=("GRAPH", "KEY"), help="the person's source record")
    tl.add_argument("--clear", action="store_true", help="leave the team without a lead")
    sub.add_parser("teams", help="team leads, and teams that own things with no lead")
    bs = sub.add_parser("bootstrap", help="name the first Nomos owner, while there is none")
    bs.add_argument("graph")
    bs.add_argument("key")
    for verb in ("grant-feed", "revoke-feed"):
        g = sub.add_parser(
            verb,
            help=f"{verb.split('-')[0]} a service client's reading of a feed (a Nomos owner only)",
        )
        g.add_argument("client", help="the identity provider's client id")
        g.add_argument("feed")
    sub.add_parser("feed-grants", help="which service client may read which feed")
    for verb in ("grant", "revoke"):
        g = sub.add_parser(verb, help=f"{verb} a role (a Nomos owner only)")
        g.add_argument("graph")
        g.add_argument("key")
        g.add_argument(
            "--role",
            choices=["nomos_owner", "auditor"],
            default="nomos_owner",
            help="an auditor may read people's use (DESIGN 6.8)",
        )
    sub.add_parser("decisions", help="the latest decisions, who made them and how")
    an = sub.add_parser("answer", help="answer a finding, signed in by a token")
    an.add_argument("finding", help="its number, or its fnd_ key")
    an.add_argument("what", choices=[*api.OWNER_SAYS, *api.NORM_OWNER_SAYS])
    an.add_argument("--token-file", help="a file holding the token; else NOMOS_TOKEN")
    an.add_argument("--why", help="for a dispute or a waiver")
    an.add_argument("--instead", help="for a waiver: what is done instead")
    an.add_argument("--until", help="for a waiver: the date it ends, YYYY-MM-DD")
    an.add_argument("--note", help="for a decision or acknowledgement")
    dt = sub.add_parser("dev-token", help="a token from the development issuer")
    dt.add_argument("--email", help="the person it is for")
    dt.add_argument("--client", help="for a service: its client")
    dt.add_argument("--agent", help="an agent acting for the person")
    ro = sub.add_parser("route", help="send open findings to their owners; close resolved ones")
    ro.add_argument("--channel", choices=["print", "github-issues", "email"], default="print",
                    help="for whoever has not chosen one this run has")  # fmt: skip
    ro.add_argument("--repo", help="for github-issues: owner/repository to open issues in")
    ro.add_argument("--default", nargs=2, metavar=("GRAPH", "KEY"), help="who gets the unowned")
    ro.add_argument("--dry-run", action="store_true", help="say what would be sent; send nothing")
    sub.add_parser("routing", help="where each routed finding went")
    rp = sub.add_parser(
        "replies", help="record answers given as /nomos comments on the issues findings went to"
    )
    rp.add_argument("--dry-run", action="store_true", help="say what would be recorded")
    no = sub.add_parser(
        "notify", help="tell people what is not a finding, at once or in their digest"
    )
    no.add_argument("--channel", choices=["print", "github-issues", "email"], default="print",
                    help="for whoever has not chosen one this run has")  # fmt: skip
    no.add_argument("--repo", help="for github-issues: owner/repository to open issues in")
    no.add_argument("--dry-run", action="store_true", help="say what would be sent; send nothing")
    ac = sub.add_parser(
        "actuate", help="the actuator: verify what it applied, then apply approved remediations"
    )
    ac.add_argument("--aws-profile", help="the AWS profile of the actions' write identity")
    ac.add_argument(
        "--github",
        action="store_true",
        help="open pull requests against declarations, as the signed-in gh user",
    )
    ac.add_argument("--aws-file", help="instead, a file standing in for AWS, for trying it out")
    sub.add_parser("remediations", help="every remediation, its state and its change record")
    sc = sub.add_parser("schedule", help="run Nomos on its own, from a schedule file")
    sc.add_argument(
        "action",
        choices=["run", "once", "status", "check"],
        help="run: keep running what is due; once: run what is due now and stop (for cron or "
        "a timer); status: each task's last run; check: read the file and say what it runs",
    )
    sc.add_argument("file", nargs="?", help="the schedule (TOML); status may go without it")
    ex = sub.add_parser("export", help="control results as OSCAL, or findings as OCSF")
    ex.add_argument("format", choices=["oscal", "ocsf"])
    ex.add_argument("--as-of", help="a recorded time, ISO 8601")
    fd = sub.add_parser("feed", help="print a feed's snapshot, or its changes after a cursor")
    fd.add_argument("name", choices=feeds.FEEDS)
    fd.add_argument("--after", help="a cursor; without it, the snapshot")
    ag = sub.add_parser("agents", help="platform agents: queue jobs, run them, list them")
    ag.add_argument("action", choices=["queue", "run", "sync", "jobs"])
    ag.add_argument(
        "--backend",
        default="claude-code",
        choices=["claude-code", "claude-api", "managed-agents"],
        help="who runs the model loop (claude-code is for testing only)",
    )
    ag.add_argument("--limit", type=int, help="run at most this many queued jobs")
    ag.add_argument("--model", help="the model (default NOMOS_AGENT_MODEL, or claude-opus-5-5)")
    ag.add_argument("--timeout", type=float, default=1800.0, help="seconds a job may take")
    ag.add_argument(
        "--max-cost", type=float, default=5.0, help="Managed Agents: USD one job may spend"
    )
    ed = sub.add_parser(
        "eval-draft",
        help="draft an evaluation case from a proposal a person declined; one call to a "
        "model, started here and never by Nomos itself",
    )
    ed.add_argument("proposal", nargs="?", help="the declined proposal's id")
    ed.add_argument("--list", action="store_true", help="declined proposals with no case yet")
    ed.add_argument("--backend", default="claude-code", choices=["claude-code", "claude-api"])
    ed.add_argument("--model")
    ec = sub.add_parser(
        "eval-confirm",
        help="confirm a drafted case you have read, as you (NOMOS_TOKEN), so that it counts",
    )
    ec.add_argument("draft")
    ec.add_argument(
        "--held-out",
        action="store_true",
        help="keep it from anything that tunes the role; a third of a role's cases must be",
    )
    ev = sub.add_parser("eval", help="run an agent against scenarios with known answers")
    ev.add_argument("--role", help="only this role's scenarios")
    ev.add_argument("--scenario", action="append", help="only this scenario (repeatable)")
    ev.add_argument("--repeat", type=int, default=1, help="runs of each scenario")
    ev.add_argument("--instructions", help="a file of instructions to try in the role's place")
    ev.add_argument(
        "--backend",
        default="claude-code",
        choices=["claude-code", "claude-api"],
        help="who runs the model loop",
    )
    ev.add_argument("--model", help="the agent's model")
    ev.add_argument("--timeout", type=float, default=900.0, help="seconds a run may take")
    ev.add_argument("--grade", action="store_true", help="have a second model read each run")
    ev.add_argument("--grader", default="claude-code", choices=["claude-code", "claude-api"])
    ev.add_argument("--grader-model", help="the grader's model (default claude-sonnet-5-5)")
    ev.add_argument("--regrade", help="grade the runs in this results.json again, not rerun")
    ev.add_argument("--out", help="directory for the full results (default .nomos/evals/<time>)")
    ev.add_argument(
        "--record",
        action="store_true",
        help="keep each role's result in NOMOS_DATABASE_URL, as you (NOMOS_TOKEN), where it "
        "decides auto-apply (STACK 102)",
    )
    ev.add_argument(
        "--record-from",
        help="record the runs in this results.json, made earlier and perhaps elsewhere, "
        "instead of running any; needs --model",
    )
    mj = sub.add_parser("mcp-job", help="the tools over stdio, as one running job (for runners)")
    mj.add_argument("job")
    sv = sub.add_parser(
        "serve",
        aliases=["serve-feeds"],
        help="serve the web view, feeds, answers and the tools (MCP) over HTTP",
    )
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8480)
    al = sub.add_parser("agent-login", help="sign in an agent on this machine to act for you")
    al.add_argument("--issuer", help="the identity provider; default NOMOS_ISSUER")
    al.add_argument("--client", help="the agent client's id; default NOMOS_AGENT_CLIENT")
    al.add_argument("--scope", help="default 'openid email profile offline_access'")
    al.add_argument("--file", help="where to keep the token")
    at = sub.add_parser("agent-token", help="the agent's token, renewed if near its end")
    at.add_argument("--file", help="where the token is kept")
    at.add_argument("--headers", action="store_true", help="as JSON headers, for headersHelper")
    args = ap.parse_args(argv)

    if args.cmd in ("agent-login", "agent-token"):
        return _agent_login(args)
    if args.cmd == "eval":
        print(json.dumps(_eval(args), indent=2, default=str))
        return 0
    dsn = os.environ.get("NOMOS_DATABASE_URL")
    if not dsn:
        print("NOMOS_DATABASE_URL is not set", file=sys.stderr)
        return 2
    store = Store(dsn)
    if args.cmd in ("eval-draft", "eval-confirm"):
        return _eval_draft(args, store)
    if args.cmd == "init-db":
        store.init_schema()
    elif args.cmd == "counts":
        for name, n in store.counts().items():
            print(f"{name:16} {n}")
    elif args.cmd == "collect" and args.source == "pallas":
        from nomos.collect import pallas

        if bool(args.url) == bool(args.file):
            print("Pallas is read from --url BASE or --file PATH", file=sys.stderr)
            return 2
        if args.file:
            # A file holds one snapshot, and its header says of which feed.
            with open(args.file) as f:
                first = json.loads(f.readline() or "{}")
            fetch, feeds_ = pallas.file_fetch(args.file), [first.get("feed")]
        else:
            fetch, feeds_ = pallas.url_fetch(args.url), list(args.target or pallas.FEEDS)
        failed = 0
        for feed in feeds_:
            try:
                stats, reading = pallas.collect(store, fetch, feed)
            except (pallas.Incomplete, pallas.Unreadable, ValueError, OSError) as e:
                print(f"{feed}: {e}", file=sys.stderr)
                failed = 1
                continue
            print(
                f"{feed}: {reading.records} records; {stats.opened} facts new, "
                f"{stats.closed} closed"
            )
            for key in reading.skipped:
                print(f"  skipped, not readable as a record: {key}")
        if failed:
            return 1
    elif args.cmd == "collect" and args.source == "aws":
        from nomos.collect import aws

        issuers = [*aws.WORKLOAD_ISSUERS, *args.workload_issuer]
        if not (args.organization or args.account):
            # One account: the one the credentials (or the recording) are for.
            fetch = aws.file_fetch(args.file) if args.file else aws.boto3_fetch(args.profile)
            runs = [aws.AccountRun("", aws.collect(store, fetch, args.owner_tag, issuers))]
        else:
            if not args.role or args.file:
                raise ValueError("--organization and --account read through --role, not a file")
            root = aws.boto3_fetch(args.profile)
            accounts = sorted({aws.account_of(a) for a in args.account})
            if args.organization:
                members = aws.organization_accounts(root)
                accounts = [a for a in members if not accounts or a in accounts]
            own = root("sts", "GetCallerIdentity")["Account"]

            def fetch_for(account: str):
                # The root's own account is read with its own credentials: a
                # StackSet does not put the role in the management account.
                if account == own:
                    return root
                return aws.assumed_fetch(account, args.role, args.profile, args.external_id)

            runs = aws.collect_accounts(store, accounts, fetch_for, args.owner_tag, issuers)
        for done in runs:
            if done.refused:
                print(f"aws:account:{done.account}: not read: {done.refused}")
            for stats, reading in done.results:
                print(
                    f"{reading.scope}: {stats.staged} facts read, {stats.opened} new, "
                    f"{stats.closed} closed"
                )
                for call in reading.refused:
                    print(f"  refused: {call}")
        if unread := [d.account for d in runs if d.refused]:
            # Read what could be, then fail, so the scheduler counts it.
            raise ValueError(f"{len(unread)} account(s) not read: {', '.join(unread)}")
    elif args.cmd == "collect" and args.source == "aws-last-accessed":
        from nomos.collect import aws, last_accessed

        fetch = aws.file_fetch(args.file) if args.file else aws.boto3_fetch(args.profile)
        stats, reading = last_accessed.collect(store, fetch, args.people)
        print(
            f"{reading.scope}: {reading.roles} workload roles; "
            f"{stats.opened} facts new, {stats.closed} closed"
        )
        if reading.people_read:
            print(
                f"  {reading.people_read} roles people may assume read, for the owner of what "
                "each grant is on, the person and audit only"
            )
        if reading.people:
            print(f"  {reading.people} roles people may assume not read (DESIGN 6.8; --people)")
        for call in reading.unread:
            print(f"  not read: {call}")
    elif args.cmd == "collect" and args.source == "kubernetes":
        from nomos.collect import kubernetes

        if len(args.target) != 1:
            print("kubernetes reads one cluster: NAME [--context CONTEXT]", file=sys.stderr)
            return 2
        fetch = (
            kubernetes.file_fetch(args.file)
            if args.file
            else kubernetes.kubectl_fetch(args.context)
        )
        for stats, reading in kubernetes.collect(
            store, fetch, args.target[0], args.owner_label, args.owner_domain
        ):
            print(
                f"{reading.scope}: {stats.staged} facts read, {stats.opened} new, "
                f"{stats.closed} closed"
            )
            for call in reading.refused:
                print(f"  refused: {call}")
    elif args.cmd == "collect" and args.source == "unifi":
        import ssl

        from nomos.collect import unifi

        if len(args.target) != 1:
            print("unifi reads one console: NAME --url https://HOST [--site SITE]", file=sys.stderr)
            return 2
        if args.file:
            fetch = unifi.file_fetch(args.file)
        elif args.url and os.environ.get("NOMOS_UNIFI_KEY"):
            try:
                fetch = unifi.unifi_fetch(args.url, os.environ["NOMOS_UNIFI_KEY"], args.pin)
            except ValueError as e:
                print(f"unifi: {e}", file=sys.stderr)
                return 2
        else:
            print("unifi needs --file, or --url and NOMOS_UNIFI_KEY", file=sys.stderr)
            return 2
        try:
            runs = unifi.collect(store, fetch, args.target[0], args.site)
        except unifi.Untrusted as e:
            print(f"unifi: {e}; nothing was sent", file=sys.stderr)
            return 1
        except ssl.SSLCertVerificationError as e:
            print(
                f"unifi: {e.verify_message}; nothing was sent. A console's own certificate "
                "is trusted by its fingerprint: --pin SHA256",
                file=sys.stderr,
            )
            return 1
        for stats, reading in runs:
            what = {
                "": f"{reading.devices} devices, {reading.networks} networks, "
                f"{reading.wlans} WLANs",
                "/clients": f"{reading.clients} clients",
                "/firewall": f"{reading.zones} zones, {reading.policies} policies, "
                f"{reading.port_forwards} port forwards",
            }[reading.scope.removeprefix(f"unifi:{args.target[0]}/{args.site}")]
            print(
                f"{reading.scope}: {what}; {stats.staged} facts read, {stats.opened} new, "
                f"{stats.closed} closed"
            )
            for call in reading.refused:
                print(f"  refused: {call}")
    elif args.cmd == "collect" and args.source == "horae":
        from nomos.collect import horae

        if len(args.target) != 1 or bool(args.url) == bool(args.file):
            print("horae reads one instance: NAME --url BASE or --file PATH", file=sys.stderr)
            return 2
        fetch = horae.file_fetch(args.file) if args.file else horae.url_fetch(args.url)
        try:
            stats, reading = horae.collect(store, fetch, args.target[0])
        except (horae.Incomplete, horae.Unreadable, ValueError, OSError) as e:
            print(f"horae: {e}", file=sys.stderr)
            return 1
        print(
            f"{reading.scope}: {reading.open} open anomalies of {reading.records} records; "
            f"{stats.opened} facts new, {stats.closed} closed"
        )
        for key in reading.skipped:
            print(f"  skipped, not readable as a record: {key}")
    elif args.cmd == "collect" and args.source == "aletheia":
        from nomos.collect import aletheia

        if args.target or bool(args.url) == bool(args.file):
            print("aletheia reads its risk feed: --url BASE or --file PATH", file=sys.stderr)
            return 2
        fetch = aletheia.file_fetch(args.file) if args.file else aletheia.url_fetch(args.url)
        try:
            stats, reading = aletheia.collect(store, fetch)
        except (aletheia.Incomplete, aletheia.Unreadable, ValueError, OSError) as e:
            print(f"aletheia: {e}", file=sys.stderr)
            return 1
        print(
            f"{reading.scope}: {reading.systems} systems and {reading.obligations} obligations "
            f"of {reading.records} records"
            + (f", {reading.third_parties} third parties" if reading.third_parties else "")
            + f"; {stats.opened} facts new, {stats.closed} closed"
        )
        for key in reading.skipped:
            print(f"  skipped, not readable as a record: {key}")
    elif args.cmd == "collect" and args.source == "sign-in":
        from nomos.collect import sign_in

        if len(args.target) != 2 or args.target[0] not in sign_in.SOURCES:
            print("sign-in reads one directory: entra|okta|workspace NAME", file=sys.stderr)
            return 2
        if not args.people:
            print(
                "a person's sign-ins are their use, read only when asked: add --people "
                "(DESIGN 6.8; only the owner of what a grant is on, the person and an "
                "auditor may then read it)",
                file=sys.stderr,
            )
            return 2
        source, name = args.target
        if source == "entra":
            from nomos.collect import entra

            fetch = entra.file_fetch(args.file) if args.file else entra.azure_fetch()
        elif source == "okta":
            from nomos.collect import okta

            if args.file:
                fetch = okta.file_fetch(args.file)
            elif args.domain and os.environ.get("NOMOS_OKTA_TOKEN"):
                fetch = okta.okta_fetch(
                    args.domain,
                    os.environ["NOMOS_OKTA_TOKEN"],
                    oauth=os.environ.get("NOMOS_OKTA_OAUTH") == "1",
                )
            else:
                print("okta needs --domain and NOMOS_OKTA_TOKEN, or --file", file=sys.stderr)
                return 2
        else:
            from nomos.collect import workspace

            fetch = workspace.file_fetch(args.file) if args.file else workspace.workspace_fetch()
        stats, reading = sign_in.collect(store, fetch, source, name, args.customer)
        print(
            f"{reading.scope}: {reading.people} people's last sign-in, {reading.never} never; "
            f"{stats.opened} facts new, {stats.closed} closed"
        )
        print("  for the owner of what each grant is on, the person and audit only")
        for call in reading.refused:
            print(f"  refused: {call}")
    elif args.cmd == "collect" and args.source == "gcp-recommender" and args.target:
        from nomos.collect import gcp, recommender

        fetch = gcp.file_fetch(args.file) if args.file else gcp.google_fetch()
        for target in args.target:
            stats, reading = recommender.collect(store, fetch, target, args.people)
            print(
                f"{reading.scope}: {reading.bindings} service accounts' bindings; "
                f"{stats.opened} facts new, {stats.closed} closed"
            )
            if reading.people_read:
                print(
                    f"  {reading.people_read} people's or groups' bindings read, for the owner "
                    "of what each grant is on, the person and audit only"
                )
            if reading.people:
                print(
                    f"  {reading.people} people's or groups' bindings not read "
                    "(DESIGN 6.8; --people)"
                )
            for call in reading.refused:
                print(f"  refused: {call}")
    elif args.cmd == "collect" and args.source == "gcp" and (args.target or args.under):
        from nomos.collect import gcp

        fetch = gcp.file_fetch(args.file) if args.file else gcp.google_fetch()
        projects = list(args.target)
        if args.under:
            found = gcp.projects_under(fetch, args.under)
            projects = [p for p in found if not projects or p in projects]
        runs = gcp.collect_projects(store, fetch, projects, args.owner_label, args.owner_domain)
        for done in runs:
            if done.refused:
                print(f"gcp:project:{done.project}: not read: {done.refused}")
            for stats, reading in done.results:
                print(
                    f"{reading.scope}: {stats.staged} facts read, {stats.opened} new, "
                    f"{stats.closed} closed"
                )
                for call in reading.refused:
                    print(f"  refused: {call}")
        if unread := [d.project for d in runs if d.refused]:
            # Read what could be, then fail, so the scheduler counts it.
            raise ValueError(f"{len(unread)} project(s) not read: {', '.join(unread)}")
    elif args.cmd == "collect" and args.source == "workspace" and args.target:
        from nomos.collect import workspace

        fetch = workspace.file_fetch(args.file) if args.file else workspace.workspace_fetch()
        for name in args.target:
            stats, reading = workspace.collect(store, fetch, name, args.customer)
            print(
                f"{name}: {reading.people} people, {reading.groups} groups; "
                f"{stats.opened} facts new, {stats.closed} closed"
            )
            for call in reading.refused:
                print(f"  refused: {call}")
    elif args.cmd == "collect" and args.source == "aws-sso":
        from nomos.collect import aws, aws_sso

        # The Identity Center instance the credentials (or the recording) are for.
        fetch = aws.file_fetch(args.file) if args.file else aws.boto3_fetch(args.profile)
        runs, gone = aws_sso.collect(store, fetch)
        for stats, reading in runs:
            print(
                f"{reading.scope}: {reading.people} people, {reading.groups} groups, "
                f"{reading.grants} assignments; {stats.opened} facts new, {stats.closed} closed"
            )
            for call in reading.refused:
                print(f"  refused: {call}")
        for scope in gone:
            print(f"{scope}: no longer assigned to; closed")
    elif (
        args.cmd == "collect" and args.source == "azure" and (args.target or args.management_group)
    ):
        from nomos.collect import azure

        fetch = azure.file_fetch(args.file) if args.file else azure.azure_fetch()
        subscriptions = list(args.target)
        if args.management_group:
            found = azure.subscriptions_under(fetch, args.management_group)
            subscriptions = [s for s in found if not subscriptions or s in subscriptions]
        runs = azure.collect_subscriptions(store, fetch, subscriptions, args.owner_tag)
        for done in runs:
            if done.refused:
                print(f"azure:subscription:{done.subscription}: not read: {done.refused}")
            for stats, reading in done.results:
                print(
                    f"{reading.scope}: {stats.staged} facts read, {stats.opened} new, "
                    f"{stats.closed} closed"
                )
                for call in reading.refused:
                    print(f"  refused: {call}")
        if unread := [d.subscription for d in runs if d.refused]:
            raise ValueError(f"{len(unread)} subscription(s) not read: {', '.join(unread)}")
    elif args.cmd == "collect" and args.source == "entra" and args.target:
        from nomos.collect import entra

        fetch = entra.file_fetch(args.file) if args.file else entra.azure_fetch()
        for name in args.target:
            stats, reading = entra.collect(store, fetch, name)
            print(
                f"{name}: {reading.people} people, {reading.groups} groups; "
                f"{stats.opened} facts new, {stats.closed} closed"
            )
            for call in reading.refused:
                print(f"  refused: {call}")
    elif args.cmd == "collect" and args.source == "okta" and args.target:
        from nomos.collect import okta

        if args.file:
            fetch = okta.file_fetch(args.file)
        elif args.domain and os.environ.get("NOMOS_OKTA_TOKEN"):
            fetch = okta.okta_fetch(
                args.domain,
                os.environ["NOMOS_OKTA_TOKEN"],
                oauth=os.environ.get("NOMOS_OKTA_OAUTH") == "1",
            )
        else:
            print("okta needs --file, or --domain and NOMOS_OKTA_TOKEN", file=sys.stderr)
            return 2
        for name in args.target:
            runs, gone = okta.collect(store, fetch, name)
            for stats, reading in runs:
                what = (
                    f"{reading.people} people, {reading.groups} groups, {reading.apps} apps"
                    if reading.scope == f"okta:{name}"
                    else f"{reading.grants} assignments"
                )
                print(f"{reading.scope}: {what}; {stats.opened} facts new, {stats.closed} closed")
                for call in reading.refused:
                    print(f"  refused: {call}")
            for scope in gone:
                print(f"{scope}: no longer listed; closed")
    elif args.cmd == "collect" and args.source in ("domains", "domain-list"):
        from nomos.collect import domains

        if args.target or not args.file:
            print(
                "domains reads what robertparker wrote, and domain-list the list of the "
                "company's names: --file PATH",
                file=sys.stderr,
            )
            return 2
        try:
            with open(args.file) as f:
                text = f.read()
            if args.source == "domain-list":
                stats, declared = domains.declare(store, text)
            else:
                from datetime import UTC, datetime

                written = datetime.fromtimestamp(os.stat(args.file).st_mtime, UTC)
                stats, reading = domains.collect(store, domains.parse(text), written)
        except (domains.Unreadable, OSError, UnicodeDecodeError) as e:
            print(f"{args.source}: {e}", file=sys.stderr)
            return 1
        if args.source == "domain-list":
            print(
                f"{domains.DECLARED_SCOPE}: {len(declared.names)} names, {declared.owned} "
                f"with an owner; {stats.opened} facts new, {stats.closed} closed"
            )
        else:
            print(
                f"{domains.GRAPH}: {reading.zones} domains, {reading.names} names under "
                f"one; {stats.opened} facts new, {stats.closed} closed"
            )
            for area in domains.AREAS:
                if reading.unknown[area] or reading.not_applicable[area]:
                    print(
                        f"  {area}: {reading.graded[area]} checked, {reading.unknown[area]} "
                        f"could not be, {reading.not_applicable[area]} with nothing to check"
                    )
            if reading.without_records:
                print(f"  {reading.without_records} without their records read whole")
    elif args.cmd == "targets":
        from nomos.collect import domains

        for name in domains.targets(store):
            print(name)
    elif args.cmd == "collect" and args.source == "usage" and args.target:
        from datetime import date

        from nomos.collect import usage

        if not (args.file and args.since and args.until) or len(args.target) != 1:
            print(
                "usage reads one log: PROJECT|folders/ID|organizations/ID|ACCOUNT --file FILE "
                "--since DAY --until DAY",
                file=sys.stderr,
            )
            return 2
        with open(args.file) as f:
            doc = json.load(f)
        try:
            stats, reading = usage.collect(
                store,
                doc,
                args.target[0],
                date.fromisoformat(args.since),
                date.fromisoformat(args.until),
                args.recorded,
                args.people,
            )
        except (usage.Unreadable, ValueError) as e:
            print(f"usage: {e}", file=sys.stderr)
            return 2
        print(
            f"{reading.scope}: {reading.accounts} "
            f"{'workload roles' if reading.scope.startswith('usage:aws:') else 'service accounts'}; "
            f"{stats.opened} facts new, {stats.closed} closed"
        )
        if reading.scope.startswith("usage:aws:"):
            print(
                "  what the log could show: from the account's trails"
                if reading.coverage == "trails"
                else "  the account's trails are not known for the whole window: "
                "what the log could show is taken from its limits and --recorded"
            )
        if reading.unrecorded:
            print(f"  not recorded by the log: {', '.join(reading.unrecorded)}")
        if reading.people_read:
            print(
                f"  {reading.people_read} people's use read, for the owner of what each grant "
                "is on, the person and audit only"
            )
        if reading.people:
            print(f"  {reading.people} people's use not read (DESIGN 6.8)")
        if reading.not_workloads:
            print(
                f"  {reading.not_workloads} users and roles not known to be workloads', "
                "not read (DESIGN 6.8)"
            )
        if reading.others:
            print(f"  {reading.others} others the log names, not read")
    elif args.cmd == "collect" and not args.target:
        print("name what to read", file=sys.stderr)
        return 2
    elif args.cmd == "collect" and args.source == "directory":
        from nomos.collect import directory

        if bool(args.scim) == bool(args.file):
            print("a directory is read from --scim URL or --file PATH", file=sys.stderr)
            return 2
        fetch = directory.scim_fetch(args.scim) if args.scim else directory.file_fetch(args.file)
        for name in args.target:
            stats, reading = directory.collect(store, fetch, name, args.github_attribute)
            print(
                f"{name}: {reading.people} people, {reading.groups} groups; "
                f"{stats.opened} facts new, {stats.closed} closed"
            )
            for what in reading.refused:
                print(f"  refused: {what}")
    elif args.cmd == "collect":
        from nomos.collect import github

        for target in args.target:
            owner, _, name = target.partition("/")
            stats, reading = github.collect(store, github.gh_fetch, owner, name)
            print(f"{target}: {stats.staged} facts read, {stats.opened} new, {stats.closed} closed")
            for path in reading.refused:
                print(f"  refused: {path}")
    elif args.cmd == "adopt":
        norms = rules.load_norms(args.directory)
        for what, names in decide.adopt_norms(store, signed_in(store), norms).items():
            for name in names:
                print(f"{what:10} {name}")
    elif args.cmd == "retire":
        if not decide.retire_norm(store, signed_in(store), args.name):
            print(f"no adopted norm named {args.name}", file=sys.stderr)
            return 1
    elif args.cmd == "release":
        from nomos import benchmarks

        moved = dict(m.split("=", 1) for m in args.moved if "=" in m)
        if len(moved) != len(args.moved):
            print("--moved takes OLD=NEW", file=sys.stderr)
            return 2
        benchmarks.record(store, signed_in(store), args.benchmark, args.version, moved,
                          args.removed)  # fmt: skip
        print(f"recorded {args.benchmark} {args.version}; `nomos agents queue` gives it to a "
              "norm job")  # fmt: skip
    elif args.cmd == "releases":
        from nomos import benchmarks, jobs

        for r in benchmarks.releases(store):
            given = f"given to {jobs.ident(r['job'])}" if r["job"] else "not given yet"
            print(f"{r['benchmark']} {r['version']}  ({given})")
            for n in benchmarks.citing(store, r):
                print(f"  {n['norm']}: {'; '.join(n['release_says'])}")
    elif args.cmd == "reconcile":
        for what, n in reconcile.reconcile(store, full=args.full).items():
            print(f"{what.replace('_', ' '):16} {n}")
    elif args.cmd == "disagreements":
        for item, pred, detail, tied, _since in reconcile.conflicts(store):
            said = "; ".join(f"{g}: {', '.join(v)}" for g, v in sorted(detail.items()))
            print(f"{'undecided' if tied else 'decided':10} {item} {pred}: {said}")
        for rule, value, keys, _since in reconcile.doubts(store):
            print(f"{'in doubt':10} {rule} {value}: {', '.join(keys)}")
    elif args.cmd == "systems":
        if args.action == "suggest":
            print(f"{len(systems.suggest(store))} candidates proposed")
        elif args.action in ("confirm", "amend", "retire"):
            if args.id is None:
                print(f"{args.action} needs a system's number", file=sys.stderr)
                return 2
            rule = json.loads(args.rule) if args.rule else None
            if args.action == "retire":
                decide.retire_system(store, signed_in(store), args.id)
            elif args.action == "amend":
                if args.name is None and rule is None:
                    print("amend takes --name, --rule or both", file=sys.stderr)
                    return 2
                decide.amend_system(store, signed_in(store), args.id, name=args.name, rule=rule)
            else:
                owner = answers.record(store, *args.owner) if args.owner else None
                p = signed_in(store)
                print(decide.confirm_system(store, p, args.id, owner=owner, name=args.name,
                                            rule=rule))  # fmt: skip
        for s in systems.listing(store):
            print(
                f"{s['id']:>3} {s['state']:10} {s['identifier'] or '-':10} {s['name']:20} "
                f"owner {s['owner'] or '-'}; {s['members']} items"
            )
    elif args.cmd == "evaluate":
        for what, n in rules.evaluate(store).items():
            print(f"{what:10} {n}")
    elif args.cmd == "results":
        for norm, item, result, unknown in rules.results(store):
            note = f"  (not known: {', '.join(unknown)})" if unknown else ""
            print(f"{result:9} {norm.removeprefix('nomos.norms.'):32} {item}{note}")
    elif args.cmd == "what-if":
        from nomos import whatif

        changes = []
        held = {n.name for n in rules.adopted(store)}
        for path in args.norm:
            with open(path) as f:
                rego = f.read()
            name = whatif.norm_name(rego)
            changes.append({"type": "change_norm" if name in held else "add_norm", "rego": rego})
        changes += [{"type": "retire_norm", "norm": n} for n in args.retire]
        try:
            out = whatif.run(store, changes)
        except whatif.Unsupported as e:
            print(f"what-if: {e}", file=sys.stderr)
            return 2
        print("hypothetical: nothing was kept")
        for what in ("opened", "closed", "changed"):
            for f in out[what]:
                reasons = "; ".join(d.get("reason", "") for d in f["deviations"])
                print(f"  {what} {f['severity']} {f['norm']} on {f['item_key']}: {reasons}")
        for c in out["control_results"]:
            print(f"  {c['system']} {c['sub_control']}: {c['before']} -> {c['after']}")
        print("  evaluated: " + ", ".join(f"{n} {r}" for r, n in sorted(out["evaluated"].items())))
    elif args.cmd == "narrower":
        from nomos import narrow

        try:
            ident = answers.finding_id(store, args.finding)
        except ValueError:
            print(f"no finding {args.finding}", file=sys.stderr)
            return 2
        row = store.conn.execute(
            "SELECT norm, deviations FROM finding WHERE id = %s", (ident,)
        ).fetchone()
        found = narrow.proposals(row[0], row[1] or [], narrow.namer(store)) if row else []
        if not found:
            print(f"finding {args.finding} proposes no narrower grant", file=sys.stderr)
            return 2
        for p in found:
            print(p["summary"])
            for perm in p["keep"]:
                print(f"  keep {perm}")
            for perm in p["keep_unseen"]:
                why = p.get("unseen_why", "the log could not show whether it was used")
                print(f"  keep {perm}  ({why})")
            if p.get("write_with"):
                print(f"  write it with: {p['write_with']}")
            if p.get("note"):
                print(f"  {p['note']}")
            print(f"  to be approved by {p['approved_by']}; Nomos does not apply it")
    elif args.cmd == "findings":
        for f in rules.findings(store, None if args.all else "open"):
            a = f["answered"]
            print(f"#{f['id']} {f['severity']:8} {a['state']:12} {f['item']}")
            print(f"   {f['title']}")
            for d in f["deviations"]:
                print(f"   - {d['reason']}")
            print(f"   opened {f['opened_at']:%Y-%m-%d %H:%M} because {f['why_opened']}")
            if a["waiver"]:
                print(f"   waived until {a['waiver']['until'][:10]}: {a['waiver']['why']}")
            if a["request"]:
                print(f"   a waiver is asked for until {a['request']['until'][:10]}")
            if a["dispute"]:
                print(f"   disputed: {a['dispute']['why']}")
            if f["state"] == "resolved":
                print(f"   resolved {f['resolved_at']:%Y-%m-%d %H:%M}: {f['why_resolved']}")
    elif args.cmd == "norm-owner":
        record = answers.record(store, args.graph, args.key)
        decide.set_norm_owner(store, signed_in(store), args.name, record)
    elif args.cmd == "sources":
        from nomos import sources

        if args.action == "list":
            for n in sources.names(store):
                d = sources.describe(store, n)
                stale = sum(v["stale"] for v in d["scopes"].values())
                who = (
                    graph.describe(store, [d["owner"]])[d["owner"]]["label"]
                    if d["owner"]
                    else "no owner"
                )
                print(f"{n:32} {len(d['scopes']):4} scopes ({stale} stale)  {who}  "
                      f"approved: {', '.join(d['approved']) or '(scopes read)'}")  # fmt: skip
        elif args.action == "requests":
            # What whoever runs the collectors should run next.
            for r in sources.requests(store, open_only=True):
                print(f"{r['id']}  {r['source']:24} {r['scope']:32} by {r['requested_by']}  "
                      f"{r['at']:%Y-%m-%d %H:%M}")  # fmt: skip
        elif args.action == "owner" and args.source and len(args.rest) == 2:
            person = answers.person_of(store, answers.record(store, *args.rest))
            sources.set_owner(store, signed_in(store), args.source, person)
        elif args.action == "approve" and args.source and len(args.rest) == 1:
            sources.approve(store, signed_in(store), args.source, args.rest[0])
        else:
            print("nomos sources owner SOURCE GRAPH KEY, or nomos sources approve SOURCE PATTERN")
            return 2
    elif args.cmd == "feeds":
        from nomos import feedhealth

        for f in feedhealth.feeds(store):
            at = f"{f['read_at']:%Y-%m-%d %H:%M}" if f["read_at"] else "never"
            mark = "  STALE" if f["stale"] else ""
            print(f"{f['publisher']:20} {f['feed']:20} read {at}{mark}")
    elif args.cmd == "team-lead":
        if bool(args.lead) == args.clear:
            print("name a lead with --lead GRAPH KEY, or --clear")
            return 2
        lead = answers.record(store, *args.lead) if args.lead else None
        decide.set_team_lead(
            store, signed_in(store), answers.record(store, args.graph, args.key), lead
        )
    elif args.cmd == "teams":
        for t in teams.leads(store):
            print(f"{t['team']:40} led by {t['lead']}  (named by {t['named_by']})")
        for t in teams.unled(store):
            print(f"{graph.describe(store, [t])[t]['label']:40} owns things and has no lead")
    elif args.cmd == "bind":
        ident = decide.propose_binding(
            store, signed_in(store), args.sub_control, args.item_class, args.norms, args.why
        )
        print(f"{ident} proposed; its sub-control's owner approves it")
    elif args.cmd == "binding":
        b = controls.binding_id(args.binding)
        if args.verb == "retire":
            v = decide.retire_binding(store, signed_in(store), b)
        else:
            v = decide.decide_binding(store, signed_in(store), b, args.verb == "approve")
        print(f"{controls.bnd(b)} version {v}: {args.verb}d")
    elif args.cmd == "bindings":
        for b in controls.listing(store):
            print(f"{b['id']}  {b['sub_control']} on {b['class']}")
            for v in b["versions"]:
                print(
                    f"   v{v['version']} {v['state']:9} {', '.join(v['norms'])}  ({v['rationale']})"
                )
    elif args.cmd == "unbindable":
        reason = None if args.reason == "clear" else args.reason
        decide.mark_unbindable(store, signed_in(store), args.sub_control, reason)
    elif args.cmd == "controls":
        for (system, sub), r in sorted(controls.results(store).items()):
            c = r["coverage"]
            note = f" ({r['unbound_reason']})" if r["unbound_reason"] else ""
            exc = f" under {r['exception']}" if r["exception"] else ""
            print(
                f"{system} {sub:16} {r['result']}{note}{exc}  "
                f"{c['evaluated']}/{c['in_scope']} evaluated, {c['deviating']} deviating"
            )
    elif args.cmd == "export":
        from nomos import exports

        when = feeds._as_of(store, args.as_of)
        if args.format == "oscal":
            print(json.dumps(exports.oscal(store, when), indent=2, sort_keys=True))
        else:
            for event in exports.ocsf(store, when):
                print(json.dumps(event, sort_keys=True))
    elif args.cmd == "tiers":
        worded = systems.tiers(store)
        if not worded:
            print("no wording read from Pallas yet (nomos collect pallas criticality-tiers)")
        for tier, t in worded.items():
            print(f"{tier}  (version {t['version']}, from {t['effective_from']})")
            print(f"  {t['definition']}")
            for r in t["rules"]:
                print(f"  - {r}")
    elif args.cmd == "severity-rule":
        from nomos import severity

        if args.reason is not None:
            if args.steps is None:
                print("give the number of steps, 0 to 3", file=sys.stderr)
                return 2
            decide.set_severity_rule(store, signed_in(store), args.reason, args.steps)
        for reason, steps in severity.rule(store).items():
            print(f"{reason:20} raises by {steps}")
    elif args.cmd == "bootstrap":
        import getpass

        decide.bootstrap(store, answers.record(store, args.graph, args.key), getpass.getuser())
    elif args.cmd in ("grant", "revoke"):
        record = answers.record(store, args.graph, args.key)
        getattr(decide, args.cmd)(store, signed_in(store), record, args.role)
    elif args.cmd in ("grant-feed", "revoke-feed"):
        act = decide.grant_feed if args.cmd == "grant-feed" else decide.revoke_feed
        act(store, signed_in(store), args.client, args.feed)
        done = "granted" if args.cmd == "grant-feed" else "revoked"
        print(
            f"{done}: {args.client} may {'' if done == 'granted' else 'no longer '}read {args.feed}"
        )
    elif args.cmd == "feed-grants":
        for g in decide.feed_grants(store):
            print(f"{g['client']:40} {g['feed']:20} since {g['granted_at']:%Y-%m-%d}")
    elif args.cmd == "decisions":
        for d in decide.ledger(store):
            who = d["by"] or d["via"].get("by", "-")
            agent = f" via {d['via']['actor']}" if d["via"].get("actor") else ""
            print(f"{d['at']:%Y-%m-%d %H:%M} {d['action']:15} {d['subject']:40} {who}{agent}")
    elif args.cmd == "answer":
        body = {k: getattr(args, k) for k in ("why", "instead", "until", "note")}
        p = signed_in(store, args.token_file)
        got = api.answer(store, p, answers.finding_id(store, args.finding), args.what, body)
        print(f"{got['finding']} {got['state']}")
    elif args.cmd == "dev-token":
        issuer = os.environ.get("NOMOS_ISSUER", "")
        if not issuer.startswith("file:") or not os.environ.get("NOMOS_AUDIENCE"):
            print("dev-token needs NOMOS_ISSUER=file:PATH and NOMOS_AUDIENCE")
            return 1
        print(
            auth.DevIssuer(issuer.removeprefix("file:")).token(
                os.environ["NOMOS_AUDIENCE"], email=args.email, client=args.client, actor=args.agent
            )
        )
    elif args.cmd == "route":
        channels = _channels(args)
        if args.channel not in channels:
            print(_missing(args.channel))
            return 1
        channel = channels[args.channel]
        default = None
        if args.default:
            default = reconcile.view_item(store, *args.default)
            if default is None:
                print(f"no record {args.default[1]} in {args.default[0]}")
                return 1
        counts = route.route(store, channel, default, dry_run=args.dry_run,
                             channels=channels)  # fmt: skip
        for event, notice, *_ in counts.pop("plan", []):
            to = notice.to.label if notice.to else "nobody"
            print(f"would {event:6} [{notice.severity}] {notice.title} on {notice.item} -> {to}")
        for what, n in counts.items():
            print(f"{what:10} {n}")
    elif args.cmd == "notify":
        from nomos import notify

        channels = _channels(args)
        if args.channel not in channels:
            print(_missing(args.channel))
            return 1
        counts = notify.send(store, channels, args.channel, dry_run=args.dry_run)
        for kind, person, what in counts.pop("plan", []):
            to = route._who(store, person, "owner").label
            said = what[3] if kind == "message" else f"{len(what[0])} messages, {what[1]}"
            print(f"would send {kind:7} to {to}: {said}")
        for what, n in counts.items():
            print(f"{what:10} {n}")
    elif args.cmd == "actuate":
        from nomos import actuate
        from nomos.collect import aws

        writers = {}
        if args.aws_profile:
            writers["aws"] = aws.boto3_fetch(args.aws_profile)
        elif args.aws_file:
            writers["aws"] = aws.file_fetch(args.aws_file)
        if args.github:
            writers["github"] = route.gh_call
        counts = actuate.run(store, writers)
        if not writers:
            print("no write identity given: verifying only; nothing is applied or undone")
        for what, n in sorted(counts.items()):
            print(f"{what:16} {n}")
    elif args.cmd == "remediations":
        from nomos import actuate

        for (rid,) in store.conn.execute("SELECT id FROM remediation ORDER BY id").fetchall():
            r = actuate.get(store, rid)
            last = r["steps"][-1]
            why = last["detail"].get("why") or last["detail"].get("waiting") or ""
            print(f"#{rid} {r['state']:10} {r['action']} on {r['item_key']} "
                  f"({r['change_ref'] or 'no change record'}) {why}".rstrip())  # fmt: skip
    elif args.cmd == "replies":
        from nomos import replies

        counts = replies.read(store, route.gh_call, dry_run=args.dry_run)
        for _finding, ref, c, got in counts.pop("plan", []):
            said = got[1] if got[0] == "refused" else got[0]
            print(f"would record on {ref} from @{c['user']['login']}: {said}")
        for what, n in counts.items():
            print(f"{what:10} {n}")
    elif args.cmd == "schedule":
        return _schedule(store, args)
    elif args.cmd == "routing":
        for r in route.routing(store):
            print(
                f"#{r['finding']} {r['state']:8} {r['event']:6} {r['recipient'] or '-':12} "
                f"{r['basis'] or '':7} {r['channel']} {r['ref'] or ''}"
            )
    elif args.cmd == "feed":
        lines = (
            feeds.changes(store, args.name, args.after)
            if args.after
            else feeds.snapshot(store, args.name)
        )
        for line in lines:
            print(json.dumps(line, sort_keys=True))
    elif args.cmd == "agents":
        return _agents(store, args)
    elif args.cmd == "mcp-job":
        from nomos import jobs, mcp

        job = jobs.get(store, jobs.job_id(args.job))
        if job is None:
            print(f"no job {args.job}", file=sys.stderr)
            return 2
        mcp.serve_stdio(store, auth.job_principal(job["id"], job["role"]), sys.stdin, sys.stdout)
    elif args.cmd in ("serve", "serve-feeds"):
        import uvicorn

        from nomos import web

        try:
            verifier = auth.Verifier.from_env()
        except auth.Unauthenticated as e:
            print(e)
            return 1
        import getpass

        static = feeds.tokens_from_env()
        if static and not auth.static_tokens_allowed():
            print("NOMOS_FEED_TOKENS is ignored: static tokens are for development, and need ")
            print("NOMOS_ALLOW_STATIC_TOKENS=1")
            static = {}
        if recorded := decide.record_feed_readers(
            store, auth.readers_from_env(), getpass.getuser()
        ):
            print("recorded feed grants from NOMOS_FEED_READERS: " + ", ".join(recorded))
        readers = static or auth.feed_readers(store, verifier, decide.FeedGrants(store))
        settings = web.WebSettings.from_env()
        if problems := settings.problems():
            settings = None
            print("not serving the web view: " + "; ".join(problems))
        served = "the web view, feeds" if settings else "feeds"
        print(f"serving {served}, answers and /mcp on http://{args.host}:{args.port}/")
        uvicorn.run(
            web.server(store, api.app(store, verifier, readers), settings),
            host=args.host,
            port=args.port,
        )
    return 0


def _agents(store: Store, args) -> int:
    from nomos import agents, evalbar, jobs
    from nomos.agents import runners

    # NOMOS_AGENT_MODEL, where set, is the model the eval bar holds them to.
    model = args.model or evalbar.current_model()
    if args.action == "queue":
        for role, queued in jobs.queue_all(store).items():
            print(f"{len(queued)} {role} jobs queued: {' '.join(map(jobs.ident, queued))}")
    elif args.action == "jobs":
        for j in jobs.listing(store):
            failure = f"  {j['failure']}" if j["failure"] else ""
            print(
                f"{jobs.ident(j['id'])}  {j['role']:<10} {j['status']:<9} "
                f"findings {j['findings']}, calls {j['calls']}, groups {j['groups']}, "
                f"briefings {j['briefings']}{failure}"
            )
    elif args.action == "sync":
        print(json.dumps(runners.sync_managed_agents(_anthropic(), model=model)))
    else:
        if args.backend == "claude-code":
            runner = agents.ClaudeCodeRunner(timeout=args.timeout, model=args.model)
        elif args.backend == "claude-api":
            runner = runners.ClaudeApiRunner(store, _anthropic(), model=model, timeout=args.timeout)
        else:
            runner = runners.ManagedAgentsRunner(
                store, _anthropic(), max_cost_usd=args.max_cost, timeout=args.timeout
            )
        for done in agents.run_queued(store, runner, args.limit):
            print(json.dumps(done))
    return 0


def _schedule(store: Store, args) -> int:
    from nomos import schedule

    if args.action != "status" and not args.file:
        print(f"schedule {args.action} needs the schedule file", file=sys.stderr)
        return 2
    plan = schedule.load(args.file) if args.file else None
    if args.action == "check":
        for t in [*plan.sources, *([plan.cycle] if plan.cycle else [])]:
            for argv in t.steps:
                print(f"{t.name:20} every {t.every}  nomos {' '.join(argv)}")
    elif args.action == "status":
        for t in schedule.status(store, plan):
            last = f"{t['last']:%Y-%m-%d %H:%M}" if t["last"] else "never run"
            nxt = f", next {t['next']:%Y-%m-%d %H:%M}" if t["next"] else ""
            failing = f", failed {t['failing']} in a row" if t["failing"] else ""
            print(f"{t['task']:20} {last} {t['outcome'] or ''}{failing}{nxt}")
    elif args.action == "once":
        if not schedule.lock(store):
            print("another scheduler is running on this database", file=sys.stderr)
            return 1
        ran = schedule.once(store, plan)
        for r in ran:
            print(f"{r['task']}: nomos {' '.join(r['argv'])}: {r['outcome']}")
        return 1 if any(r["outcome"] != "ok" for r in ran) else 0
    else:
        schedule.forever(store, plan, report=lambda line: print(line, flush=True))
    return 0


def _eval_draft(args, store: Store) -> int:
    """Drafting a case, and a person confirming one (STACK 119)."""
    from pathlib import Path

    from nomos import agents
    from nomos.evals import casedraft, draft

    try:
        if args.cmd == "eval-confirm":
            who = signed_in(store)
            if who.kind != "person":
                print("A person confirms a case, signed in as themselves.", file=sys.stderr)
                return 2
            path = draft.confirm(Path(args.draft), args.held_out)
            print(f"Confirmed; the case is {path}.")
            return 0
        if args.list or not args.proposal:
            print(json.dumps(draft.waiting(store), indent=2))
            return 0
        model = args.model or agents.DEFAULT_MODEL
        ask = (
            casedraft.claude_api_ask(model)
            if args.backend == "claude-api"
            else casedraft.claude_code_ask(model)
        )
        path = draft.draft(store, args.proposal, ask)
    except (casedraft.DraftFailed, OSError, ValueError) as e:
        print(f"No: {e}", file=sys.stderr)
        return 2
    print(f"Draft kept at {path}. Read it, then: nomos eval-confirm {path}")
    return 0


def _eval(args) -> dict:
    """Evaluations run in their own database, NOMOS_EVAL_DATABASE_URL, which
    each run empties; never the store Nomos runs on."""
    from datetime import UTC, datetime
    from pathlib import Path

    from nomos import agents, evals
    from nomos.agents import runners
    from nomos.evals import grade

    if args.record_from:
        return _record_saved(args)
    grader = None
    if args.grade or args.regrade:
        model = args.grader_model or grade.DEFAULT_GRADER_MODEL
        grader = (
            grade.ClaudeApiGrader(_anthropic(), model)
            if args.grader == "claude-api"
            else grade.ClaudeCodeGrader(model)
        )
    progress = lambda line: print(line, file=sys.stderr, flush=True)  # noqa: E731
    if args.regrade:
        source = Path(args.regrade)
        results = evals.regrade(json.loads(source.read_text()), grader, progress)
        out = Path(args.out) if args.out else source.parent
        out.mkdir(parents=True, exist_ok=True)
        (out / "graded.json").write_text(json.dumps(results, indent=2, default=str))
        return evals.summarize(results) | {"results": str(out / "graded.json")}
    scenarios = evals.load_scenarios(args.role, args.scenario)
    if not scenarios:
        raise SystemExit("no scenarios")
    instructions = Path(args.instructions).read_text() if args.instructions else None
    dsn = os.environ.get("NOMOS_EVAL_DATABASE_URL", evals.DEFAULT_DSN)

    def make_runner(store):
        if args.backend == "claude-api":
            model = args.model or agents.DEFAULT_MODEL
            return runners.ClaudeApiRunner(store, _anthropic(), model=model, timeout=args.timeout)
        return agents.ClaudeCodeRunner(timeout=args.timeout, model=args.model, database_url=dsn)

    results = evals.run_all(
        scenarios,
        lambda: evals.empty_store(dsn),
        make_runner,
        repeat=args.repeat,
        instructions=instructions,
        progress=progress,
        grader=grader,
    )
    out = Path(args.out or f".nomos/evals/{datetime.now(UTC):%Y%m%dT%H%M%SZ}")
    out.mkdir(parents=True, exist_ok=True)
    (out / "results.json").write_text(json.dumps(results, indent=2, default=str))
    summary = evals.summarize(results) | {"results": str(out / "results.json")}
    if args.record:
        summary["recorded"] = _record_eval(args, results)
    return summary


def _record_saved(args) -> dict:
    """Record runs made earlier: each role's tally is counted again from the
    runs, and every run must be one of its role's own scenarios."""
    from pathlib import Path

    from nomos import evalbar, evals

    if not args.model:
        raise SystemExit("--record-from needs --model: the file does not say which one ran")
    try:
        results = json.loads(Path(args.record_from).read_text())
        runs = [(r["role"], r["scenario"], bool(r["passed"])) for r in results]
    except (OSError, ValueError, KeyError, TypeError):
        raise SystemExit(f"{args.record_from} is not a results.json from `nomos eval`") from None
    if not runs:
        raise SystemExit("the file holds no runs")
    known = {(s.role, s.name) for s in evals.load_scenarios()}
    if stray := sorted(f"{role}/{name}" for role, name, _ in runs if (role, name) not in known):
        raise SystemExit(f"not Nomos's scenarios: {', '.join(stray)}")
    if args.role and {role for role, _, _ in runs} != {args.role}:
        raise SystemExit(f"the file holds runs of roles other than {args.role}")
    clean = [{"role": role, "scenario": name, "passed": ok} for role, name, ok in runs]
    return {"roles": evalbar.by_role(clean), "recorded": _record_eval(args, clean)}


def _record_eval(args, results: list[dict]) -> list[dict]:
    """Each role's result, kept where Nomos runs, as whoever is signed in."""
    from nomos import evalbar

    dsn = os.environ.get("NOMOS_DATABASE_URL")
    if not dsn or dsn == os.environ.get("NOMOS_EVAL_DATABASE_URL"):
        raise SystemExit("--record needs NOMOS_DATABASE_URL, the store Nomos runs on")
    # The API runner's default is known; Claude Code's is whatever its login has.
    api = args.backend == "claude-api"
    model = (args.model or evalbar.current_model()) if api else args.model
    if not model:
        raise SystemExit("--record needs --model: the result counts only for that model")
    store = Store(dsn)
    try:
        me = signed_in(store)
        return [
            evalbar.record(store, me, role, model, r["runs"], r["passed"], r["by_scenario"])
            for role, r in evalbar.by_role(results).items()
        ]
    finally:
        store.close()


def _anthropic():
    try:
        import anthropic
    except ImportError:
        raise SystemExit("install the agents extra: pip install 'nomos[agents]'") from None
    return anthropic.Anthropic()


if __name__ == "__main__":
    raise SystemExit(main())
