from __future__ import annotations

from datetime import date

import pytest

from nomos import reconcile, rules
from nomos.collect import gcp, usage
from tests.test_gcp import NORMS, SA, P, recorded
from tests.test_github import said
from tests.test_rules import opa  # noqa: F401

SINCE, UNTIL = date(2026, 11, 1), date(2026, 11, 30)
EDITOR = ["storage.buckets.get", "storage.objects.get", "run.services.get"]
ROLES = {
    "iam/v1/roles/editor": {"name": "roles/editor", "includedPermissions": EDITOR},
    "iam/v1/roles/owner": {"name": "roles/owner", "includedPermissions": ["resourcemanager.projects.delete"]},
}  # fmt: skip


def resource(name, last, count=3):
    return {"resource": name, "count": count, "first": "2026-11-02T08:00:00Z", "last": last}


def behaviour(used=("storage.buckets.get",), **over):
    """What `petrify show --json` writes of the project's audit log: the
    deploy account read a bucket's metadata, and was refused deleting a
    service; ana and a system principal acted too."""
    doc = {
        "petrify": "behavior", "version": 1, "provider": "gcp", "formats": ["gcp-audit"],
        "first": "2026-11-02T08:00:00Z", "last": "2026-11-20T09:30:00Z",
        "subjects": [
            {"subject": SA, "events": 7,
             "allowed": [{"permission": p, "calls": 3, "resources": [
                 resource("projects/_/buckets/site", "2026-11-20T09:30:00Z"),
                 resource("*", "2026-11-12T23:59:00Z")]} for p in used],
             "denied": [{"permission": "run.services.delete", "calls": 1,
                         "resources": [resource("projects/shop-prod/services/api", "2026-11-03T12:00:00Z", 1)]}]},
            {"subject": "ana@example.org", "events": 2,
             "allowed": [{"permission": "resourcemanager.projects.delete", "calls": 1, "resources": []}]},
            {"subject": "system:anonymous", "events": 1, "allowed": [], "denied": []},
        ],
        "limits": [{"format": "gcp-audit", "id": "data-access", "permissions": None,
                    "text": "Data Access audit logs ... are off by default"}],
        "notes": [{"note": "skipped an audit entry", "count": 4}],
    }  # fmt: skip
    doc.update(over)
    return doc


def test_the_log_is_kept_as_usage_and_no_more():
    r = usage.read(behaviour(), P, SINCE, UNTIL)
    assert r.scope == f"usage:gcp:{P}" and (r.accounts, r.people, r.others) == (1, 1, 1)
    window = said(r, f"usage:gcp:{P}")
    # Data Access logs were not said to be on: no permission can be called unused.
    assert window == {
        "on": [f"gcp:project:{P}"], "window_from": ["2026-11-01"], "window_to": ["2026-11-30"],
        "unrecorded": ["*"]}  # fmt: skip
    assert said(r, f"gcp:project:{P}") == {"project_id": [P]}
    assert said(r, f"gcp:service_account:{SA}") == {"service_account_email": [SA]}
    profile = said(r, f"usage:gcp:{P}:{SA}")
    # The day last used, never the time or how often; a refusal kept apart.
    assert profile == {
        "of": [f"gcp:service_account:{SA}"], "on": [f"gcp:project:{P}"],
        "used": ["storage.buckets.get"],
        "last_used": [["storage.buckets.get", "2026-11-20"]],
        "used_on": [["storage.buckets.get", "projects/_/buckets/site"]],
        "refused": ["run.services.delete"]}  # fmt: skip
    # People's use is not read at all.
    assert not any("ana" in a.s_key for a in r.assertions)

    r = usage.read(behaviour(), P, SINCE, UNTIL, recorded=["data-access"])
    assert "unrecorded" not in said(r, f"usage:gcp:{P}")


@pytest.mark.parametrize(
    ("over", "since", "said_"),
    [
        ({"version": 2}, SINCE, "version 2"),
        ({"provider": "aws"}, SINCE, "only Google Cloud"),
        ({"petrify": None}, SINCE, "not petrify"),
        ({}, date(2026, 11, 10), "outside the window"),
    ],
)
def test_what_is_refused(over, since, said_):
    with pytest.raises(usage.Unreadable, match=said_):
        usage.read(behaviour(**over), P, since, UNTIL)
    with pytest.raises(usage.Unreadable, match="no such limit of this log: data"):
        usage.read(behaviour(), P, SINCE, UNTIL, recorded=["data"])


def results(store, opa, *docs, recorded=("data-access",)):  # noqa: F811
    rules.adopt(store, rules.load_norms(NORMS / "usage", opa), "ana")
    gcp.collect(store, gcp.dict_fetch(recorded_project()), P)
    for doc in docs:
        usage.collect(store, doc, P, SINCE, UNTIL, list(recorded))
    reconcile.reconcile(store)
    rules.evaluate(store, opa)
    return {
        k: (r, u)
        for n, k, r, u in rules.results(store)
        if n == "nomos.norms.usage.unused_permissions"
    }


def recorded_project():
    return recorded(**ROLES)


EDITOR_GRANT = f"gcp:grant:{P}:roles/editor:serviceAccount:{SA}"


def only(found):
    """The one grant the norm selects: the deploy account's editor role."""
    assert len(found) == 1, found
    return next(iter(found.values()))


def test_an_unused_permission_of_a_role_is_excess(store, opa):  # noqa: F811
    result, unknown = only(results(store, opa, behaviour()))
    assert (result, unknown) == ("deviates", [])
    finding = store.conn.execute("SELECT kind FROM finding").fetchall()
    assert finding == [("excess",)]


def test_a_role_used_whole_conforms(store, opa):  # noqa: F811
    assert only(results(store, opa, behaviour(used=EDITOR))) == ("conforms", [])


def test_what_the_log_does_not_record_is_unknown_not_unused(store, opa):  # noqa: F811
    result, unknown = only(results(store, opa, behaviour(), recorded=()))
    assert result == "unknown"
    assert unknown == ["undecided: 2 of the role's permissions are ones the log does not record"]


def test_a_project_whose_log_was_not_read_is_unknown(store, opa):  # noqa: F811
    result, unknown = only(results(store, opa))
    assert result == "unknown"
    assert unknown == ["undecided: no audit log of the project's use has been read"]


def test_a_later_window_replaces_the_earlier(store, opa):  # noqa: F811
    assert only(results(store, opa, behaviour(), behaviour(used=EDITOR)))[0] == "conforms"
    held = store.conn.execute(
        "SELECT count(*) FROM item i JOIN dict_graph g ON g.id = i.g "
        "WHERE g.name = %s AND i.class = 'Usage'",
        (usage.GRAPH,),
    ).fetchone()
    assert held == (1,)


def test_the_command_reads_petrifys_file(store, tmp_path, monkeypatch, capsys):
    import json

    from nomos import cli
    from tests.conftest import TEST_DSN

    monkeypatch.setenv("NOMOS_DATABASE_URL", TEST_DSN)
    path = tmp_path / "behaviour.json"
    path.write_text(json.dumps(behaviour()))
    args = ["collect", "usage", P, "--file", str(path), "--since", "2026-11-01"]
    assert cli.main([*args, "--until", "2026-11-30"]) == 0
    out = capsys.readouterr().out
    assert f"usage:gcp:{P}: 1 service accounts" in out
    assert "not recorded by the log: *" in out and "1 people's use not read" in out
    assert cli.main([*args, "--until", "2026-11-30", "--recorded", "data-access"]) == 0
    assert "not recorded" not in capsys.readouterr().out
    # Without the window, and with use outside it.
    assert cli.main(args) == 2
    assert cli.main([*args, "--until", "2026-11-05"]) == 2
    assert "outside the window" in capsys.readouterr().err
