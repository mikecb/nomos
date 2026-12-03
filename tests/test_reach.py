from __future__ import annotations

from datetime import timedelta

import pytest

from nomos import decide, reconcile, tools
from tests.test_auth import AUD, issuer, principal  # noqa: F401
from tests.test_systems import G, thing


def estate():
    """ana owns an account; a repository is in it, a workflow in that, a job
    in that. The account is in an organisation, as is bob's repository.
    lee holds a grant on ana's repository, which ana's own sight does not
    reach: a grant is not something she owns."""
    return [
        *thing("ana", "Person", verified_email="ana@example.org"),
        *thing("bob", "Person", verified_email="bob@example.org"),
        *thing("lee", "Person", verified_email="lee@example.org"),
        *thing("org", "Account"),
        *thing("acct", "Account", part_of=("org",), owned_by=("ana",)),
        *thing("repo", "Repository", part_of=("acct",)),
        *thing("flow", "Workload", part_of=("repo",)),
        *thing("job", "Workload", part_of=("flow",)),
        *thing("theirs", "Repository", part_of=("org",), owned_by=("bob",)),
        *thing("g-lee", "Entitlement", grants_to=("lee",), on=("repo",)),
    ]


@pytest.fixture
def world(store):
    store.collect(G, ["s1"], estate())
    reconcile.reconcile(store)
    return store.coverage()[(store.graph(G), "s1")][0]  # when it was read


def key(store, k):
    v = reconcile.view_item(store, G, k)
    return store.conn.execute("SELECT key FROM item WHERE id = %s", (v,)).fetchone()[0]


def reach(store, issuer, name, item, **args):  # noqa: F811
    p = principal(store, issuer, email=f"{name}@example.org")
    try:
        return tools.call(store, p, "reach", {"item": key(store, item)} | args)
    except tools.ToolError as e:
        return e.payload()


def labels(got):
    return [[x["observed"]["untrusted_label"] for x in [p["far"]]][0] for p in got["paths"]]


def test_what_an_item_is_part_of_shortest_first(store, world, issuer):  # noqa: F811
    got = reach(store, issuer, "ana", "job", direction="from", along=["part_of"], paths=2)
    assert got["reaches"] == 4 and labels(got) == ["flow", "repo"]
    assert got["truncated"] and got["complete"] and got["known"] == "current"
    assert not got["stopped_at_authority"]
    (one, two) = got["paths"]
    assert two["items"] == [key(store, k) for k in ("job", "flow", "repo")]
    assert [h["verb"] for h in two["hops"]] == ["part_of", "part_of"]
    assert {h["known"] for h in two["hops"]} == {"current"}
    assert two["hops"][0]["sources"] == [G]


def test_what_can_reach_it_stops_at_what_the_caller_may_not_see(store, world, issuer):  # noqa: F811
    got = reach(store, issuer, "ana", "repo", along=["part_of", "on"])
    # flow and job are hers; lee's grant is not, and is not named.
    assert got["reachable_from"] == 2 and got["stopped_at_authority"]
    assert key(store, "g-lee") not in str(got)
    # A Nomos owner sees everything, so the search goes on.
    decide.bootstrap(store, store.item_id(G, "bob"), by="operator")
    got = reach(store, issuer, "bob", "repo", along=["part_of", "on"])
    assert got["reachable_from"] == 3 and not got["stopped_at_authority"]
    # ...and on to the person behind the grant, walking `grants_to` backwards.
    got = reach(store, issuer, "bob", "repo", along=["on", "^grants_to"], **{"from": {"class": "Person"}})  # fmt: skip
    assert got["reachable_from"] == 1 and labels(got) == ["lee"]
    (path,) = got["paths"]
    assert path["items"] == [key(store, k) for k in ("lee", "g-lee", "repo")]
    assert [h["verb"] for h in path["hops"]] == ["grants_to", "on"]


def test_only_to_items_of_a_kind(store, world, issuer):  # noqa: F811
    some = {"from": {"class": "Workload"}}
    assert reach(store, issuer, "ana", "repo", along=["part_of"], **some)["reachable_from"] == 2
    one = {"from": {"class": "Workload", "where": {"name": "job"}}}
    got = reach(store, issuer, "ana", "repo", along=["part_of"], **one)
    assert got["reachable_from"] == 1 and labels(got) == ["job"]
    got = reach(store, issuer, "ana", "job", direction="from", along=["part_of"],
                avoiding={"class": ["Repository"]})  # fmt: skip
    assert got["reaches"] == 1 and labels(got) == ["flow"]


def test_stale_hops_and_unknown_absence(store, world, issuer):  # noqa: F811
    nothing = reach(store, issuer, "ana", "repo", direction="from", along=["depends_on"])
    assert (nothing["reaches"], nothing["known"], nothing["gaps"]) == (0, "current", [])

    store.clock.now += timedelta(days=3)
    got = reach(store, issuer, "ana", "job", direction="from", along=["part_of"])
    assert got["known"] == "stale" and {h["known"] for p in got["paths"] for h in p["hops"]} == {
        "stale"
    }
    assert got["paths"][0]["hops"][0]["last_seen"] == tools._t(world)
    # That nothing is there is no longer known, and the gap is named.
    nothing = reach(store, issuer, "ana", "repo", direction="from", along=["depends_on"])
    assert nothing["known"] == "unknown" and not nothing["complete"]
    assert nothing["gaps"] == [
        {"reason": "not_read", "verb": "depends_on", "item": key(store, "repo")}
    ]


@pytest.mark.parametrize(
    "args, error, field",
    [
        ({"along": ["part_of"], "to": {"class": "X"}}, "invalid_input", "to"),
        ({"along": ["part_of"], "from": {"where": {"a": 1}}}, "invalid_input", "from"),
        ({"along": ["^"]}, "invalid_input", "along"),
        ({"along": ["part_of"], "avoiding": {"tag": "x"}}, "invalid_input", "avoiding"),
        ({"along": ["part_of"], "avoiding": {"system": ["sys_NONE"]}}, "not_found", None),
        ({"along": "part_of"}, "invalid_input", "along"),
    ],
)
def test_bad_questions(store, world, issuer, args, error, field):  # noqa: F811
    got = reach(store, issuer, "ana", "repo", **args)
    assert got["error"] == error and got.get("field") == field


def test_an_item_the_caller_cannot_see_is_not_found(store, world, issuer):  # noqa: F811
    assert reach(store, issuer, "ana", "theirs", along=["part_of"])["error"] == "not_found"
