from __future__ import annotations

from datetime import date

import pytest

from nomos import reconcile, rules
from nomos.collect import gcp, okta, sign_in
from nomos.collect import workspace as ws
from tests.test_gcp import NORMS, P
from tests.test_gcp import recorded as project_recorded
from tests.test_github import said
from tests.test_rules import opa  # noqa: F401
from tests.test_usage import ROLES

NORM = "nomos.norms.usage.dormant_access"
READ = date(2026, 11, 30)
OWNER_GRANT = f"gcp:grant:{P}:roles/owner:user:Ana@Example.org"
BO_GRANT = f"gcp:grant:{P}:roles/editor:user:bo@example.org"
CY_GRANT = f"gcp:grant:{P}:roles/iam.serviceAccountUser:user:cy@example.org"


def okta_users():
    """ana last signed in in July; bo last week; cy never, with an account
    made long ago; and someone with no address."""
    return {sign_in.OKTA: [
        {"id": "1", "created": "2024-01-01T00:00:00.000Z", "lastLogin": "2026-07-01T08:00:00.000Z",
         "profile": {"email": "Ana@Example.org", "login": "ana"}},
        {"id": "2", "created": "2024-01-01T00:00:00.000Z", "lastLogin": "2026-11-25T08:00:00.000Z",
         "profile": {"email": "bo@example.org"}},
        {"id": "3", "created": "2025-03-01T00:00:00.000Z", "lastLogin": None,
         "profile": {"email": "cy@example.org"}},
        {"id": "4", "created": "2025-03-01T00:00:00.000Z", "profile": {"login": "svc"}},
    ]}  # fmt: skip


def test_the_last_day_each_person_signed_in_is_kept_and_no_more():
    r = sign_in.read(okta.dict_fetch(okta_users()), "okta", "corp", reported=READ)
    assert r.scope == "usage:sign_in:okta:corp" and (r.people, r.never) == (3, 1)
    assert said(r, f"{r.scope}:ana@example.org") == {
        "of": [f"{r.scope}:person:ana@example.org"],
        "personal": [True],
        "source": ["okta"],
        "reported": ["2026-11-30"],
        "last_sign_in": ["2026-07-01"],
        "account_created": ["2024-01-01"],
    }
    assert "last_sign_in" not in said(r, f"{r.scope}:cy@example.org")
    assert said(r, f"{r.scope}:person:ana@example.org") == {"verified_email": ["ana@example.org"]}


def test_entra_and_workspace_say_it_their_own_way():
    entra = {sign_in.ENTRA: {"value": [
        {"id": "a", "mail": "Dana@Example.org", "createdDateTime": "2024-05-01T00:00:00Z",
         "signInActivity": {"lastSignInDateTime": "2026-08-01T00:00:00Z",
                            "lastNonInteractiveSignInDateTime": "2026-11-01T00:00:00Z"}},
        {"id": "b", "userPrincipalName": "guest_x#EXT#@t.onmicrosoft.com", "userType": "Guest"},
    ]}}  # fmt: skip
    assert sign_in.people("entra", entra[sign_in.ENTRA]) == [
        ("dana@example.org", "2026-11-01", "2024-05-01")
    ]
    workspace = {"users": [
        {"primaryEmail": "ed@example.org", "lastLoginTime": "1970-01-01T00:00:00.000Z",
         "creationTime": "2025-01-01T00:00:00.000Z"}]}  # fmt: skip
    assert sign_in.people("workspace", workspace) == [("ed@example.org", None, "2025-01-01")]
    r = sign_in.read(ws.dict_fetch({sign_in.workspace_path("my_customer"): workspace}),
                     "workspace", "corp", reported=READ)  # fmt: skip
    assert r.never == 1


def test_refused_the_sign_ins_are_unknown_not_none():
    r = sign_in.read(gcp.dict_fetch({}), "workspace", "corp", reported=READ)
    assert "last_sign_in" in r.uncovered and r.refused == [sign_in.workspace_path("my_customer")]
    with pytest.raises(ValueError, match="not github"):
        sign_in.read(gcp.dict_fetch({}), "github", "x")


def results(store, opa):  # noqa: F811
    rules.adopt(store, rules.load_norms(NORMS / "usage", opa), "ana")
    gcp.collect(store, gcp.dict_fetch(project_recorded(**ROLES)), P)
    sign_in.collect(store, okta.dict_fetch(okta_users()), "okta", "corp", reported=READ)
    reconcile.reconcile(store)
    rules.evaluate(store, opa)
    return {k: (r, u) for n, k, r, u in rules.results(store) if n == NORM}


def test_access_held_by_someone_who_does_not_sign_in_is_unused(store, opa):  # noqa: F811
    found = results(store, opa)
    assert found[OWNER_GRANT] == ("deviates", [])
    assert found[BO_GRANT] == ("conforms", [])
    assert found[CY_GRANT] == ("deviates", [])
    rows = store.conn.execute("SELECT deviations FROM finding WHERE norm = %s", (NORM,)).fetchall()
    reasons = sorted(d["reason"] for (ds,) in rows for d in ds)
    assert all(d["personal"] for (ds,) in rows for d in ds)
    assert reasons[0].endswith(
        "last signed in on 2026-07-01, more than 90 days before 2026-11-30, by okta"
    )
    assert "has never signed in, by okta" in reasons[1]


def test_without_the_sign_ins_it_is_unknown(store, opa):  # noqa: F811
    rules.adopt(store, rules.load_norms(NORMS / "usage", opa), "ana")
    gcp.collect(store, gcp.dict_fetch(project_recorded(**ROLES)), P)
    reconcile.reconcile(store)
    rules.evaluate(store, opa)
    found = {k: r for n, k, r, u in rules.results(store) if n == NORM}
    assert found[OWNER_GRANT] == "unknown"


def test_the_command_asks_for_people_and_reads_a_recording(store, tmp_path, monkeypatch, capsys):
    import json

    from nomos import cli
    from tests.conftest import TEST_DSN

    path = tmp_path / "okta.json"
    path.write_text(json.dumps(okta_users()))
    monkeypatch.setenv("NOMOS_DATABASE_URL", TEST_DSN)
    assert cli.main(["collect", "sign-in", "okta", "corp", "--file", str(path)]) == 2
    assert "read only when asked: add --people" in capsys.readouterr().err
    assert cli.main(["collect", "sign-in", "okta", "corp", "--file", str(path), "--people"]) == 0
    out = capsys.readouterr().out
    assert "usage:sign_in:okta:corp: 3 people's last sign-in, 1 never" in out
