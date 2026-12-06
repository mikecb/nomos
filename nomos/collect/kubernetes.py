"""The Kubernetes collector: one cluster per run, read through its API.

What it reads is what the first cluster norms need (norms/k8s), and the
cluster's place in the inventory, and no more:

    the cluster     its name (as the person reading calls it) and the
                    Kubernetes version it reports
    namespaces      each namespace, `part_of` the cluster, and who owns it
                    by its owner label, as GCP's are (an address there, or a
                    name with `--owner-domain`, names a person)
    service         each service account, `part_of` its namespace, and
    accounts        whether it has its token mounted into pods by default
                    (`automount_token`; Kubernetes's default is yes)
    roles           each ClusterRole and Role as a Role, with what it
                    `allows`, one fact per rule, verb and resource, as
                    `<verb> <group>/<resource>` (`get /secrets`, `* apps/*`);
                    an aggregated ClusterRole's rules are as the API reports
                    them, already gathered
    bindings        each subject of each ClusterRoleBinding and RoleBinding
                    as a grant (an Entitlement) `grants_to` the subject, `on`
                    the cluster or the namespace, `defined_by` the role, with
                    its `member` (`User:ana@x.org`, `Group:ops`,
                    `ServiceAccount:ns/name`) and `member_type`. A user named
                    by an address is a person, linked by verified email to
                    the directory's; any other user or group is a name, and
                    is kept as one
    workloads       each Deployment, StatefulSet, DaemonSet, Job and CronJob
                    as a Workload, `part_of` its namespace, `runs_as` its
                    service account, with its images, and whether any of its
                    containers is `privileged`, or it shares the node's
                    network, process or IPC namespace (`host_network`,
                    `host_pid`, `host_ipc`), and whether it mounts its
                    service account's token (`automount_token`, where the pod
                    says; otherwise its service account decides)

Pods themselves are not read: they come and go with their workloads, which
say what they are. Secrets and ConfigMaps are not read at all.

It asserts into `observed/kubernetes`, in three scopes per cluster, each
read whole: the cluster and its namespaces and service accounts
(`k8s:<cluster>`), its RBAC (`k8s:<cluster>/rbac`), and its workloads
(`k8s:<cluster>/workloads`). A list the API refuses leaves the predicates
behind it uncovered, never guessed.

The collector is given a `fetch`, not a credential. `kubectl_fetch` reads
through `kubectl get --raw` and whatever kubeconfig context it is given, so
the cluster's own sign-in (a cloud's, OIDC, a token) is kubectl's business;
`file_fetch` reads responses recorded to a file.
"""

from __future__ import annotations

import json
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field

from nomos.collect import http, lit
from nomos.collect.gcp import owner_of
from nomos.store import Assertion, RunStats, Store

GRAPH = "observed/kubernetes"
OWNER_LABEL = "owner"
WORKLOADS = {
    "deployments": ("apis/apps/v1/deployments", "k8s_deployment"),
    "statefulsets": ("apis/apps/v1/statefulsets", "k8s_statefulset"),
    "daemonsets": ("apis/apps/v1/daemonsets", "k8s_daemonset"),
    "jobs": ("apis/batch/v1/jobs", "k8s_job"),
    "cronjobs": ("apis/batch/v1/cronjobs", "k8s_cronjob"),
}
WORKLOAD = [
    "name", "part_of", "runs_as", "image", "privileged", "host_network", "host_pid",
    "host_ipc", "automount_token",
]  # fmt: skip
ROLE = ["name", "allows", "part_of"]
GRANT = ["role", "member", "member_type", "grants_to", "on", "defined_by"]
NAMESPACE = ["name", "part_of", "owner_label", "owned_by"]
ACCOUNT = ["name", "part_of", "automount_token", "service_account"]

# fetch(path) -> the whole response, every page of it. `path` is the API
# path without its leading slash: `api/v1/namespaces`.
Fetch = Callable[[str], dict]


class Refused(Exception):
    """The cluster refused the call to these credentials."""


def _kubectl(cmd: list[str]):
    """One `kubectl get --raw`: (a status for the transport to read, None,
    the completed process). The API server's 429, and its 503 ('unable to
    handle the request'), are tried again later; kubectl's message is the
    only place either shows."""
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode == 0:
        return 200, None, p
    err = p.stderr
    if "TooManyRequests" in err or "(429)" in err:
        return 429, None, p
    if "ServiceUnavailable" in err or "unable to handle the request" in err:
        return 503, None, p
    return 0, None, p


def kubectl_fetch(
    context: str | None = None, kubectl: str = "kubectl", transport: http.Transport | None = None
) -> Fetch:
    """Read through `kubectl get --raw`, a page of 500 at a time, each
    request paced and retried as every collector's is (http.py). Not run
    against a cluster from here."""
    transport = transport or http.Transport()

    def one(path: str) -> dict:
        cmd = [kubectl, "get", "--raw", "/" + path]
        if context:
            cmd[1:1] = ["--context", context]
        p = transport.call(lambda: _kubectl(cmd))[2]
        if p.returncode != 0:
            if "Forbidden" in p.stderr or "Unauthorized" in p.stderr:
                raise Refused(path)
            raise RuntimeError(f"{path}: {p.stderr.strip()[:200]}")
        return json.loads(p.stdout)

    def fetch(path: str) -> dict:
        sep = "&" if "?" in path else "?"
        out = one(f"{path}{sep}limit=500")
        token = (out.get("metadata") or {}).get("continue")
        while token:
            page = one(f"{path}{sep}limit=500&continue={token}")
            out.setdefault("items", []).extend(page.get("items", []))
            token = (page.get("metadata") or {}).get("continue")
        return out

    return fetch


def file_fetch(path: str) -> Fetch:
    """Responses recorded to a JSON file, keyed by path. A recorded
    {"kind": "Status", "code": 403} is refused, as is a path not recorded."""
    with open(path) as f:
        return dict_fetch(json.load(f))


def dict_fetch(recorded: dict) -> Fetch:
    def fetch(path: str) -> dict:
        got = recorded.get(path)
        if got is None or (isinstance(got, dict) and got.get("kind") == "Status"):
            raise Refused(path)
        return got

    return fetch


@dataclass
class Reading:
    scope: str
    assertions: list[Assertion] = field(default_factory=list)
    uncovered: set[str] = field(default_factory=set)
    refused: list[str] = field(default_factory=list)
    namespaces: int = 0
    accounts: int = 0
    roles: int = 0
    grants: int = 0
    workloads: int = 0


def allows(rules: list[dict]) -> list[str]:
    """What a role's rules allow, as `<verb> <group>/<resource>`: the core
    group is empty, so `get /secrets`. Non-resource URLs as `<verb> url:<path>`.
    Resource names a rule is limited to are not read: a rule allows what it
    names on anything."""
    out = set()
    for r in rules or []:
        verbs = r.get("verbs") or []
        for v in verbs:
            for g in r.get("apiGroups") or []:
                for res in r.get("resources") or []:
                    out.add(f"{v} {g}/{res}")
            for url in r.get("nonResourceURLs") or []:
                out.add(f"{v} url:{url}")
    return sorted(out)


def _pod_spec(obj: dict, kind: str) -> dict:
    spec = obj.get("spec") or {}
    if kind == "k8s_cronjob":
        spec = ((spec.get("jobTemplate") or {}).get("spec")) or {}
    return ((spec.get("template") or {}).get("spec")) or {}


def read_cluster(
    fetch: Fetch, cluster: str, owner_label: str = OWNER_LABEL, owner_domain: str | None = None
) -> list[Reading]:
    ckey = f"k8s:cluster:{cluster}"
    base, rbac, work = (
        Reading(f"k8s:{cluster}"),
        Reading(f"k8s:{cluster}/rbac"),
        Reading(f"k8s:{cluster}/workloads"),
    )
    # A label is an address and nothing more: the cluster does not say
    # whether someone still works here.
    base.uncovered.add("active")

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

    say(base, ckey, "Account", "k8s_cluster", "name", cluster)
    say(base, ckey, "Account", "k8s_cluster", "cluster_name", cluster)
    version = get(base, ["version"], "version")
    if version:
        say(base, ckey, "Account", "k8s_cluster", "version", version.get("gitVersion"))

    def ns_key(ns):
        return f"k8s:namespace:{cluster}/{ns}"

    def sa_key(ns, name):
        return f"k8s:service_account:{cluster}/{ns}/{name}"

    namespaces = get(base, NAMESPACE, "api/v1/namespaces") or {}
    for n in namespaces.get("items", []):
        meta = n.get("metadata") or {}
        name = meta.get("name")
        if not name:
            continue
        base.namespaces += 1
        key = ns_key(name)
        say(base, key, "Account", "k8s_namespace", "name", name)
        say(base, key, "Account", "k8s_namespace", "part_of", ckey, True)
        value, email = owner_of(meta.get("labels"), owner_label, owner_domain)
        if value and "@" in value:
            value, email = value, value.lower()
        say(base, key, "Account", "k8s_namespace", "owner_label", value)
        if email:
            person = f"k8s:person:{cluster}:{email}"
            say(base, person, "Person", "k8s_owner_label", "verified_email", email)
            say(base, key, "Account", "k8s_namespace", "owned_by", person, True)

    automount: dict[tuple[str, str], bool] = {}
    accounts = get(base, ACCOUNT, "api/v1/serviceaccounts") or {}
    for a in accounts.get("items", []):
        meta = a.get("metadata") or {}
        ns, name = meta.get("namespace"), meta.get("name")
        if not ns or not name:
            continue
        base.accounts += 1
        key = sa_key(ns, name)
        mount = a.get("automountServiceAccountToken", True) is not False
        automount[(ns, name)] = mount
        say(base, key, "Account", "k8s_service_account", "name", name)
        say(
            base, key, "Account", "k8s_service_account", "service_account", f"{cluster}/{ns}/{name}"
        )
        say(base, key, "Account", "k8s_service_account", "part_of", ns_key(ns), True)
        say(base, key, "Account", "k8s_service_account", "automount_token", mount)

    def role_key(kind, ns, name):
        return (
            f"k8s:cluster_role:{cluster}/{name}"
            if kind == "ClusterRole"
            else f"k8s:role:{cluster}/{ns}/{name}"
        )

    for path, kind in (
        ("apis/rbac.authorization.k8s.io/v1/clusterroles", "ClusterRole"),
        ("apis/rbac.authorization.k8s.io/v1/roles", "Role"),
    ):
        got = get(rbac, ROLE, path) or {}
        for r in got.get("items", []):
            meta = r.get("metadata") or {}
            ns, name = meta.get("namespace"), meta.get("name")
            if not name:
                continue
            rbac.roles += 1
            key = role_key(kind, ns, name)
            typ = "k8s_cluster_role" if kind == "ClusterRole" else "k8s_role"
            say(rbac, key, "Role", typ, "name", name)
            say(rbac, key, "Role", typ, "part_of", ns_key(ns) if ns else ckey, True)
            for a in allows(r.get("rules")):
                say(rbac, key, "Role", typ, "allows", a)

    for path, kind in (
        ("apis/rbac.authorization.k8s.io/v1/clusterrolebindings", "ClusterRoleBinding"),
        ("apis/rbac.authorization.k8s.io/v1/rolebindings", "RoleBinding"),
    ):
        got = get(rbac, GRANT, path) or {}
        for b in got.get("items", []):
            meta = b.get("metadata") or {}
            ns, bname = meta.get("namespace"), meta.get("name")
            ref = b.get("roleRef") or {}
            if not bname or not ref.get("name"):
                continue
            on = ns_key(ns) if ns else ckey
            typ = "k8s_cluster_role_binding" if kind == "ClusterRoleBinding" else "k8s_role_binding"
            role = role_key(ref.get("kind", "ClusterRole"), ns, ref["name"])
            for s in b.get("subjects") or []:
                skind, sname = s.get("kind"), s.get("name")
                if not skind or not sname:
                    continue
                if skind == "ServiceAccount":
                    sns = s.get("namespace") or ns
                    member, target = f"ServiceAccount:{sns}/{sname}", sa_key(sns, sname)
                    rbac.assertions.append(Assertion(
                        "+", target, "Account", "k8s_service_account", rbac.scope,
                        "service_account", False, lit(f"{cluster}/{sns}/{sname}")))  # fmt: skip
                elif skind == "User":
                    member = f"User:{sname}"
                    if "@" in sname:
                        target = f"k8s:person:{cluster}:{sname.lower()}"
                        say(rbac, target, "Person", "k8s_user", "verified_email", sname.lower())
                    else:
                        target = f"k8s:user:{cluster}:{sname}"
                        say(rbac, target, "Account", "k8s_user", "name", sname)
                else:
                    member = f"Group:{sname}"
                    target = f"k8s:group:{cluster}:{sname}"
                    say(rbac, target, "Team", "k8s_group", "name", sname)
                gkey = f"k8s:grant:{cluster}/{ns or ''}/{bname}:{member}"
                rbac.grants += 1
                for pred, value, is_item in (
                    ("binding", bname, False),
                    ("role", ref["name"], False),
                    ("member", member, False),
                    ("member_type", skind, False),
                    ("grants_to", target, True),
                    ("on", on, True),
                    ("defined_by", role, True),
                ):
                    say(rbac, gkey, "Entitlement", typ, pred, value, is_item)

    for _, (path, typ) in WORKLOADS.items():
        got = get(work, WORKLOAD, path) or {}
        for w in got.get("items", []):
            meta = w.get("metadata") or {}
            ns, name = meta.get("namespace"), meta.get("name")
            if not ns or not name:
                continue
            # A Job a CronJob made is the CronJob's: it says what it is.
            if typ == "k8s_job" and any(
                o.get("kind") == "CronJob" for o in meta.get("ownerReferences") or []
            ):
                continue
            work.workloads += 1
            key = f"k8s:{typ.removeprefix('k8s_')}:{cluster}/{ns}/{name}"
            spec = _pod_spec(w, typ)

            def wl(pred, value, is_item=False, key=key, typ=typ):
                say(work, key, "Workload", typ, pred, value, is_item)

            wl("name", name)
            wl("part_of", ns_key(ns), True)
            sa = spec.get("serviceAccountName") or "default"
            wl("runs_as", sa_key(ns, sa), True)
            containers = (spec.get("containers") or []) + (spec.get("initContainers") or [])
            for c in containers:
                wl("image", c.get("image"))
            wl("privileged", any(
                ((c.get("securityContext") or {}).get("privileged") is True) for c in containers))  # fmt: skip
            wl("host_network", spec.get("hostNetwork") is True)
            wl("host_pid", spec.get("hostPID") is True)
            wl("host_ipc", spec.get("hostIPC") is True)
            pod_says = spec.get("automountServiceAccountToken")
            if pod_says is not None:
                wl("automount_token", pod_says is True)
            elif (ns, sa) in automount:
                wl("automount_token", automount[(ns, sa)])
            elif "automount_token" not in base.uncovered:
                # Its service account was not listed: Kubernetes's default.
                wl("automount_token", True)
    return [base, rbac, work]


def collect(
    store: Store,
    fetch: Fetch,
    cluster: str,
    owner_label: str = OWNER_LABEL,
    owner_domain: str | None = None,
) -> list[tuple[RunStats, Reading]]:
    out = []
    for reading in read_cluster(fetch, cluster, owner_label, owner_domain):
        stats = store.collect(
            GRAPH, [reading.scope], reading.assertions, uncovered=reading.uncovered
        )
        out.append((stats, reading))
    return out
