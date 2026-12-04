from __future__ import annotations

import json
from pathlib import Path

from nomos import reconcile, rules
from nomos.collect import kubernetes as k8s
from tests.test_github import said
from tests.test_rules import opa  # noqa: F401

NORMS = Path(__file__).parents[1] / "norms" / "k8s"
C = "prod"
RBAC = "apis/rbac.authorization.k8s.io/v1"


def meta(name, ns=None, **more):
    return {"metadata": {"name": name, **({"namespace": ns} if ns else {}), **more}}


def pod(sa=None, privileged=False, **spec):
    out = {"containers": [{"name": "app", "image": "ghcr.io/x/web@sha256:abc",
                           "securityContext": {"privileged": privileged}}], **spec}  # fmt: skip
    if sa:
        out["serviceAccountName"] = sa
    return {"template": {"spec": out}}


def recorded(**over):
    """A cluster with namespace `shop`, which dana owns, and `kube-system`.
    `web` runs as its own account, `worker` as the default, and the node
    agent shares the node's network and process namespace and is
    privileged. ana is bound to cluster-admin; a deployer role allows all
    of apps; the cluster's own roles and binding are there too."""
    out = {
        "version": {"gitVersion": "v1.30.2"},
        "api/v1/namespaces": {"items": [
            meta("shop", labels={"owner": "dana", "team": "x"}), meta("kube-system")]},
        "api/v1/serviceaccounts": {"items": [
            meta("default", "shop"), {**meta("web", "shop"), "automountServiceAccountToken": False},
            meta("default", "kube-system")]},
        f"{RBAC}/clusterroles": {"items": [
            {**meta("cluster-admin"), "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]},
            {**meta("system:node"), "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["*"]}]}]},
        f"{RBAC}/roles": {"items": [
            {**meta("deployer", "shop"), "rules": [
                {"apiGroups": ["apps"], "resources": ["*"], "verbs": ["get", "update"]},
                {"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}]}]},
        f"{RBAC}/clusterrolebindings": {"items": [
            {**meta("cluster-admin"), "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
             "subjects": [{"kind": "Group", "name": "system:masters"}]},
            {**meta("ana-admin"), "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
             "subjects": [{"kind": "User", "name": "Ana@Example.org"}]}]},
        f"{RBAC}/rolebindings": {"items": [
            {**meta("deploy", "shop"), "roleRef": {"kind": "Role", "name": "deployer"},
             "subjects": [{"kind": "ServiceAccount", "name": "web"}, {"kind": "Group", "name": "ops"}]}]},
        "apis/apps/v1/deployments": {"items": [
            {**meta("web", "shop"), "spec": pod("web")}, {**meta("worker", "shop"), "spec": pod()}]},
        "apis/apps/v1/statefulsets": {"items": []},
        "apis/apps/v1/daemonsets": {"items": [
            {**meta("node-agent", "kube-system"),
             "spec": pod("default", privileged=True, hostNetwork=True, hostPID=True)}]},
        "apis/batch/v1/jobs": {"items": [
            {**meta("nightly-1", "shop", ownerReferences=[{"kind": "CronJob", "name": "nightly"}]),
             "spec": pod()}]},
        "apis/batch/v1/cronjobs": {"items": [
            {**meta("nightly", "shop"), "spec": {"jobTemplate": {"spec": pod("web")}}}]},
    }  # fmt: skip
    out.update(over)
    return {k: v for k, v in out.items() if v is not None}


def readings(**over):
    return k8s.read_cluster(k8s.dict_fetch(recorded(**over)), C, owner_domain="example.org")


def test_a_cluster_is_read_as_facts():
    base, rbac, work = readings()
    assert [r.scope for r in (base, rbac, work)] == [
        f"k8s:{C}",
        f"k8s:{C}/rbac",
        f"k8s:{C}/workloads",
    ]
    assert said(base, f"k8s:cluster:{C}")["version"] == ["v1.30.2"]
    shop = said(base, f"k8s:namespace:{C}/shop")
    assert shop["owner_label"] == ["dana"] and shop["owned_by"] == [
        f"k8s:person:{C}:dana@example.org"
    ]
    assert said(base, f"k8s:service_account:{C}/shop/web")["automount_token"] == [False]
    assert said(rbac, f"k8s:role:{C}/shop/deployer")["allows"] == [
        "get /pods", "get apps/*", "update apps/*"]  # fmt: skip
    ana = said(rbac, f"k8s:grant:{C}//ana-admin:User:Ana@Example.org")
    assert ana["role"] == ["cluster-admin"] and ana["grants_to"] == [
        f"k8s:person:{C}:ana@example.org"
    ]
    assert said(rbac, f"k8s:person:{C}:ana@example.org") == {"verified_email": ["ana@example.org"]}
    sa_grant = said(rbac, f"k8s:grant:{C}/shop/deploy:ServiceAccount:shop/web")
    assert sa_grant["on"] == [f"k8s:namespace:{C}/shop"]
    assert sa_grant["defined_by"] == [f"k8s:role:{C}/shop/deployer"]
    agent = said(work, f"k8s:daemonset:{C}/kube-system/node-agent")
    assert agent["privileged"] == [True] and agent["host_network"] == [True]
    assert agent["host_pid"] == [True] and agent["host_ipc"] == [False]
    web = said(work, f"k8s:deployment:{C}/shop/web")
    assert web["runs_as"] == [f"k8s:service_account:{C}/shop/web"]
    assert web["automount_token"] == [False] and web["image"] == ["ghcr.io/x/web@sha256:abc"]
    # The job a cronjob made is the cronjob's.
    assert work.workloads == 4


def test_a_refused_list_is_uncovered_in_its_own_scope():
    base, rbac, work = readings(**{f"{RBAC}/rolebindings": {"kind": "Status", "code": 403}})
    assert "grants_to" in rbac.uncovered and not base.uncovered - {"active"}
    assert rbac.refused == [f"{RBAC}/rolebindings"] and not work.uncovered


def test_kubectl_reads_every_page(tmp_path):
    script = tmp_path / "kubectl"
    script.write_text(
        "#!/bin/sh\n"
        'case "$*" in\n'
        '  *continue=t1*) echo \'{"items": [{"n": 2}], "metadata": {}}\' ;;\n'
        '  *forbidden*) echo "Error from server (Forbidden)" >&2; exit 1 ;;\n'
        '  *) echo \'{"items": [{"n": 1}], "metadata": {"continue": "t1"}}\' ;;\n'
        "esac\n"
    )
    script.chmod(0o755)
    fetch = k8s.kubectl_fetch("ctx", kubectl=str(script))
    assert fetch("api/v1/namespaces")["items"] == [{"n": 1}, {"n": 2}]
    try:
        fetch("forbidden")
        raise AssertionError("not refused")
    except k8s.Refused:
        pass


def by_norm(store):
    out = {}
    for n, k, r, _ in rules.results(store):
        if n.startswith("nomos.norms.k8s."):
            out.setdefault(n.removeprefix("nomos.norms.k8s."), {})[k] = r
    return out


def test_the_norms_on_one_cluster(store, opa):  # noqa: F811
    rules.adopt(store, rules.load_norms(NORMS, opa), "ana")
    k8s.collect(store, k8s.dict_fetch(recorded()), C, owner_domain="example.org")
    reconcile.reconcile(store)
    rules.evaluate(store, opa)
    got = by_norm(store)
    assert got["cluster_admin"] == {f"k8s:grant:{C}//ana-admin:User:Ana@Example.org": "deviates",
                                    f"k8s:grant:{C}//cluster-admin:Group:system:masters": "conforms"}  # fmt: skip
    assert got["role_wildcards"][f"k8s:role:{C}/shop/deployer"] == "deviates"
    assert got["role_wildcards"][f"k8s:cluster_role:{C}/system:node"] == "conforms"
    assert got["default_service_account"] == {
        f"k8s:deployment:{C}/shop/web": "conforms",
        f"k8s:deployment:{C}/shop/worker": "deviates",
        f"k8s:daemonset:{C}/kube-system/node-agent": "deviates",
        f"k8s:cronjob:{C}/shop/nightly": "conforms",
    }
    assert got["privileged"][f"k8s:daemonset:{C}/kube-system/node-agent"] == "deviates"
    assert got["host_namespaces"][f"k8s:daemonset:{C}/kube-system/node-agent"] == "deviates"
    assert got["host_namespaces"][f"k8s:deployment:{C}/shop/web"] == "conforms"


def test_every_kubernetes_norm_names_its_reference(opa):  # noqa: F811
    norms = rules.load_norms(NORMS, opa)
    assert len(norms) == 5
    for n in norms:
        assert n.meta["origin"] == "cis" and n.meta["references"]
        for r in n.meta["references"]:
            assert r["benchmark"] == "CIS Kubernetes Benchmark" and r["version"] == "1.9.0"


def test_the_command_reads_a_recording(store, tmp_path, monkeypatch, capsys):
    from nomos import cli
    from tests.conftest import TEST_DSN

    path = tmp_path / "cluster.json"
    path.write_text(json.dumps(recorded()))
    monkeypatch.setenv("NOMOS_DATABASE_URL", TEST_DSN)
    assert cli.main(["collect", "kubernetes", C, "--file", str(path)]) == 0
    out = capsys.readouterr().out
    assert f"k8s:{C}/rbac:" in out and f"k8s:{C}/workloads:" in out
