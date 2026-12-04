from __future__ import annotations

from nomos import decide, rules
from tests.test_answers import PLACED, G, rec, w2  # noqa: F401
from tests.test_auth import issuer  # noqa: F401
from tests.test_rules import opa  # noqa: F401
from tests.test_tools import item_key, use, world  # noqa: F401

NAMED = """# METADATA
# title: A datastore is not called db9
# custom:
#   nomos:
#     select: {class: Datastore}
#     reads: {name: one}
#     severity: low
package nomos.norms.test.named

deviation contains {"reason": "it is called db9"} if input.item.attrs.name == "db9"
"""


def kept(store):
    """What a what-if must leave as it was."""
    return (
        store.conn.execute("SELECT count(*) FROM finding").fetchone(),
        store.conn.execute("SELECT name, version, retired_at FROM norm ORDER BY 1, 2").fetchall(),
        store.conn.execute("SELECT count(*) FROM evaluation").fetchone(),
        store.conn.execute("SELECT count(*) FROM identity_link").fetchone(),
        store.conn.execute("SELECT count(*) FROM item").fetchone(),
        store.conn.execute("SELECT count(*) FROM decision").fetchone(),
    )


def test_a_new_norm_shows_what_it_would_open_and_keeps_nothing(store, world, issuer):  # noqa: F811
    decide.bootstrap(store, rec(store, "dee"), by="operator")
    before = kept(store)
    out = use(store, issuer, "dee", "what_if", changes=[{"type": "add_norm", "rego": NAMED}])
    assert out["hypothetical"] is True and out["closed"] == []
    (opened,) = out["opened"]
    assert opened["norm"] == "nomos.norms.test.named"
    assert opened["item"]["id"] == item_key(store, "db9")
    assert opened["observed"]["untrusted_reasons"] == ["it is called db9"]
    assert opened["owner"] is not None and out["by_owner"][opened["owner"]]["opened"] == 1
    assert kept(store) == before
    assert "nomos.norms.test.named" not in {n.name for n in rules.adopted(store)}


def test_a_changed_fact_and_a_retired_norm(store, world, issuer):  # noqa: F811
    decide.bootstrap(store, rec(store, "dee"), by="operator")
    before = kept(store)
    db9 = item_key(store, "db9")
    # The norm would open on db9, but not if db9 were called something else.
    out = use(store, issuer, "dee", "what_if", changes=[
        {"type": "add_norm", "rego": NAMED},
        {"type": "change_fact", "item": db9, "predicate": "name", "value": "db10"},
    ])  # fmt: skip
    assert out["opened"] == []
    # Retiring `placed` closes every one of its findings.
    out = use(store, issuer, "dee", "what_if", changes=[{"type": "retire_norm", "norm": PLACED}])
    closed = {f["item"]["id"] for f in out["closed"]}
    assert item_key(store, "w2") in closed and out["opened"] == []
    assert kept(store) == before


def test_what_the_caller_may_not_see_is_counted_not_shown(store, world, issuer):  # noqa: F811
    out = use(store, issuer, "bob", "what_if", changes=[{"type": "retire_norm", "norm": PLACED}])
    shown = {f["item"]["id"] for f in out["closed"]}
    assert item_key(store, "db9") not in shown and item_key(store, "w2") in shown
    assert out["not_shown"] > 0
    # Nor may a fact be changed on what the caller cannot see.
    db9 = item_key(store, "db9")
    got = use(store, issuer, "bob", "what_if",
              changes=[{"type": "change_fact", "item": db9, "predicate": "name", "value": "x"}])  # fmt: skip
    assert got["error"] == "not_found"


def test_what_cannot_be_asked_says_so(store, world, issuer):  # noqa: F811
    for change, says in (
        ({"type": "add_binding"}, "not supported by what_if yet"),
        ({"type": "retire_norm", "norm": "nomos.norms.none"}, "is not adopted"),
        ({"type": "add_norm", "rego": "package x"}, "one Rego module with a nomos declaration"),
        ({"type": "bogus"}, "no such change"),
    ):
        got = use(store, issuer, "bob", "what_if", changes=[change])
        assert got["error"] == "invalid_input" and says in got["message"]
    got = use(store, issuer, "bob", "what_if", changes=["retire"])
    assert got["error"] == "invalid_input"


def test_the_command(store, world, tmp_path, monkeypatch, capsys):  # noqa: F811
    from nomos import cli
    from nomos.store import Store
    from tests.conftest import TEST_DSN

    path = tmp_path / "named.rego"
    path.write_text(NAMED)
    monkeypatch.setenv("NOMOS_DATABASE_URL", TEST_DSN)
    # The command's clock is the test's, as the facts' are.
    monkeypatch.setattr(cli, "Store", lambda dsn: Store(dsn, store.clock))
    assert cli.main(["what-if", "--norm", str(path)]) == 0
    out = capsys.readouterr().out
    assert "opened low nomos.norms.test.named on itm_" in out and "it is called db9" in out
    assert "nomos.norms.test.named" not in {n.name for n in rules.adopted(store)}
