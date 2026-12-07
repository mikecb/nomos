"""Documents, instances and mappings (TOOLS 2.1, 2.3; STACK 87)."""

from __future__ import annotations

from nomos import decide, documents, instances, mappings, reconcile, tools
from nomos.collect import lit
from nomos.store import Assertion
from tests.test_answers import PLACED, G, rec, w2  # noqa: F401
from tests.test_auth import issuer, principal  # noqa: F401
from tests.test_rules import opa  # noqa: F401
from tests.test_tools import item_key, use, world  # noqa: F401


def test_a_document_is_read_by_who_sees_what_carries_it(store, world, issuer):  # noqa: F811
    body = documents.canonical({"Statement": [{"Effect": "Allow", "Action": "s3:*"}]})
    h = documents.put(store, body)
    assert documents.put(store, body) == h  # kept once

    def carried_by(*held):
        store.collect(G, ["s9"], [
            Assertion("+", k, c, "t", "s9", "policy_document", False, lit(h))
            for k, c in held], complete=False)  # fmt: skip
        reconcile.reconcile(store)

    # On db9 alone, it is not bob's to read; nor is a hash nothing carries.
    carried_by(("db9", "Datastore"))
    assert use(store, issuer, "bob", "get_document", hash=h)["error"] == "not_found"
    assert use(store, issuer, "cy", "get_document", hash=h)["size"] == len(body)
    assert use(store, issuer, "bob", "get_document", hash="sha256:00")["error"] == "not_found"
    # On w2 too, bob is shown w2, which he sees, and only told of db9.
    carried_by(("w2", "Workload"))
    got = use(store, issuer, "bob", "get_document", hash=h)
    assert got["observed"]["untrusted_body"] == body and not got["truncated"]
    assert [x["id"] for x in got["held_by"]] == [item_key(store, "w2")]
    assert got["held_by"][0]["predicate"] == "policy_document" and got["size"] == len(body)
    assert got["held_by_not_visible"] == 1


def test_the_instances_of_a_template(store, world, issuer):  # noqa: F811
    seen = [{"template": "w2", "instance": "shop/w2-a", "place": "n1", "version": "7d9",
             "started": "2026-12-01T09:00:00Z"}]  # fmt: skip
    assert instances.log(store, G, "s1", seen)["started"] == 1
    got = use(store, issuer, "bob", "get_instances", item=item_key(store, "w2"))
    (one,) = got["instances"]
    assert one["running"] and one["started"] == "2026-12-01T09:00:00Z" and got["total"] == 1
    assert one["observed"] == {"untrusted_instance": "shop/w2-a", "untrusted_place": "n1",
                               "untrusted_version": "7d9"}  # fmt: skip
    got = use(store, issuer, "bob", "get_instances", item=item_key(store, "w2"),
              since="2026-12-02", until="2026-12-01")  # fmt: skip
    assert got["field"] == "until"
    db9 = item_key(store, "db9")
    assert use(store, issuer, "bob", "get_instances", item=db9)["error"] == "not_found"


def mapped(store, issuer, who="bob", **args):  # noqa: F811
    p = principal(store, issuer, email=f"{who}@example.org", actor=args.pop("_actor", None))
    args = {"evidence": "e", "rationale": "r", "idempotency_key": str(sorted(args.items()))} | args
    try:
        return tools.call(store, p, "propose_mapping", args)
    except tools.ToolError as e:
        return e.payload()


def test_a_type_and_a_relationship_are_mapped(store, world, issuer, opa):  # noqa: F811
    # A source gives a queue it has no class for, in bob's repository.
    store.collect("x", ["x1"], [
        Assertion("+", "q1", "Unmapped", "x:queue", "x1", "name", False, lit("q1")),
        Assertion("+", "q1", "Unmapped", "x:queue", "x1", "x:lives_in", True, "other"),
        Assertion("+", "other", "Repository", "t", "x1", "name", False, lit("other")),
    ])  # fmt: skip
    reconcile.link(store, store.item_id("x", "other"), rec(store, "other"), "test")
    reconcile.reconcile(store)
    q1 = reconcile.view_item(store, "x", "q1")
    assert mappings.listing(store)["unmapped_types"] == [{"type": "x:queue", "records": 1}]

    # Not a class, not a type any source gives, not a verb.
    for args, field in (({"to": "Queue", "name": "x:queue", "of": "type"}, "to"),
                        ({"to": "Datastore", "name": "x:nothing", "of": "type"}, "name"),
                        ({"to": "lives_in", "name": "x:lives_in", "of": "predicate"}, "to"),
                        ({"to": "part_of", "name": "part_of", "of": "predicate"}, "name")):  # fmt: skip
        got = mapped(store, issuer, **args)
        assert (got["error"], got.get("field")) == ("invalid_input", field), (args, got)

    # The relationship moves no finding, so is mapped at once: part_of now
    # says q1 is in the repository, as the source's own name still does.
    got = mapped(store, issuer, of="predicate", name="x:lives_in", to="part_of", _actor="agent:x")
    assert got["outcome"] == "applied" and got["observed"]["untrusted_name"] == "x:lives_in"
    reconcile.reconcile(store)
    said = {p for p, _ in store.conn.execute(
        "SELECT dp.name, f.o FROM fact_current f JOIN dict_predicate dp ON dp.id = f.p "
        "WHERE f.s = %s AND f.o_is_item", (q1,))}  # fmt: skip
    assert said == {"x:lives_in", "part_of"}

    # As a Datastore it is held to a norm it was not, so the class waits on
    # Nomos's owners, with what it would open.
    got = mapped(store, issuer, of="type", name="x:queue", to="Datastore", _actor="agent:x")
    assert got["outcome"] == "proposed" and got["decided_by"] == "Nomos's owners"
    assert got["effect"]["opens"] >= 1
    cls = "SELECT class FROM item WHERE id = %s"
    assert store.conn.execute(cls, (q1,)).fetchone()[0] == "Unmapped"
    assert use(store, issuer, "bob", "decide_proposal", proposal=got["proposal"],
               approve=True, idempotency_key="b", rationale="r")["error"] == "not_found"  # fmt: skip
    decide.bootstrap(store, rec(store, "dee"), by="operator")
    done = use(store, issuer, "dee", "decide_proposal", proposal=got["proposal"], approve=True,
               idempotency_key="d", rationale="r")  # fmt: skip
    assert done["state"] == "accepted", done
    (cls_, key) = store.conn.execute("SELECT class, key FROM item WHERE id = %s", (q1,)).fetchone()
    assert cls_ == "Datastore" and key.startswith("itm_")
    listing = mappings.listing(store)
    assert listing["types"][0]["class"] == "Datastore" and not listing["unmapped_types"]
    assert listing["predicates"][0]["verb"] == "part_of"
    # Mapped already, so the same again is refused.
    again = mapped(store, issuer, of="type", name="x:queue", to="Datastore", idempotency_key="2")
    assert again["error"] == "invalid_input" and "already" in again["message"]
    # And the norm that holds Datastores now reaches it.
    from nomos import rules

    rules.evaluate(store, opa)
    assert any(f["item"] == "q1" and f["norm"] == PLACED for f in rules.findings(store))
