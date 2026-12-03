from __future__ import annotations

import shutil
from datetime import timedelta
from pathlib import Path

import pytest

from nomos import rules
from nomos.collect import lit
from nomos.store import Assertion
from tests.test_rules import opa  # noqa: F401
from tests.test_systems import G, estate, thing

NORM = Path(__file__).parents[1] / "norms" / "people" / "leaver_access.rego"
LEAVERS = "nomos.norms.people.leaver_access"


def grant(key, holder, on="repo"):
    return thing(key, "Entitlement", role="write", grants_to=(holder,), on=(on,))


def norms(tmp_path, *modules, opa):  # noqa: F811
    for i, m in enumerate(modules):
        (tmp_path / f"n{i}.rego").write_text(m)
    return rules.load_norms(tmp_path, opa)


@pytest.fixture
def leavers(store, tmp_path, opa):  # noqa: F811
    shutil.copy(NORM, tmp_path / NORM.name)
    rules.adopt(store, rules.load_norms(tmp_path, opa), "ana")


def code_host(store, holder):
    """A collaborator read from the code host alone, on the same repository:
    a scope of its own, which cannot see whether anyone has left."""
    store.collect(
        G,
        [f"code:{holder}"],
        [
            Assertion("+", holder, "Person", "github_user", f"code:{holder}", "login", False,
                      lit(holder)),
            Assertion("+", f"g-{holder}", "Entitlement", "t", f"code:{holder}", "grants_to", True,
                      holder),
            Assertion("+", f"g-{holder}", "Entitlement", "t", f"code:{holder}", "on", True, "repo"),
        ],
        uncovered={"active"},
    )  # fmt: skip


def result(store):
    rows = [(k, (r, u)) for n, k, r, u in rules.results(store) if n == LEAVERS]
    assert len({k for k, _ in rows}) == len(rows), "two items with one label"
    return dict(rows)


def test_someone_who_has_left_and_still_holds_access(store, leavers, opa):  # noqa: F811
    people = [thing("lee", "Person", active=False), thing("dana", "Person", active=True)]
    store.collect(G, ["s1"], estate(*people, grant("g-lee", "lee"), grant("g-dana", "dana")))
    rules.evaluate(store, opa)
    got = result(store)
    assert got["repo"][0] == "deviates" and got["other"] == ("conforms", [])
    (f,) = [f for f in rules.findings(store) if f["norm"] == LEAVERS]
    assert f["severity"] == "high" and f["item"] == "repo"
    (d,) = f["deviations"]
    assert d["reason"] == "lee has left and can still reach it: lee -> g-lee -> repo"

    # lee's access is removed: the finding closes.
    store.collect(G, ["s1"], estate(*people, grant("g-dana", "dana")))
    rules.evaluate(store, opa)
    assert result(store)["repo"] == ("conforms", [])
    assert not [f for f in rules.findings(store) if f["norm"] == LEAVERS]


def test_a_holder_no_directory_knows_leaves_it_unknown(store, leavers, opa):  # noqa: F811
    store.collect(G, ["s1"], estate(thing("dana", "Person", active=True), grant("g-dana", "dana")))
    code_host(store, "ghost")
    rules.evaluate(store, opa)
    # Nomos cannot say whether ghost has left, so it cannot say nobody has.
    assert result(store)["repo"] == ("unknown", ["paths.leavers"])
    assert result(store)["other"] == ("conforms", [])

    # A leaver found is a deviation all the same: that path is there.
    store.collect(
        G,
        ["s1"],
        estate(thing("dana", "Person", active=True), thing("lee", "Person", active=False),
               grant("g-dana", "dana"), grant("g-lee", "lee")),
    )  # fmt: skip
    rules.evaluate(store, opa)
    assert result(store)["repo"][0] == "deviates"


def test_no_path_is_not_known_once_the_sources_are_stale(store, leavers, opa):  # noqa: F811
    store.collect(G, ["s1"], estate(thing("dana", "Person", active=True), grant("g-d", "dana")))
    rules.evaluate(store, opa)
    assert result(store)["repo"] == ("conforms", [])
    store.clock.now += timedelta(days=3)
    rules.evaluate(store, opa)
    assert result(store)["repo"] == ("unknown", ["paths.leavers"])


AVOIDING = """# METADATA
# title: What a person can reach, other than through a grant of admin
# custom:
#   nomos:
#     select: {class: Person}
#     paths:
#       reach:
#         from: item
#         to: {class: Repository}
#         along: ["^grants_to", "on"]
#         avoiding: {class: Admin}
#     severity: low
package nomos.test.reach

deviation contains {"reason": concat(",", [p.far.label | some p in input.paths.reach])} if {
\tcount(input.paths.reach) > 0
}
"""


def test_paths_from_the_item_avoiding_a_class(store, tmp_path, opa):  # noqa: F811
    rules.adopt(store, norms(tmp_path, AVOIDING, opa=opa), "ana")
    admin = thing("g-admin", "Admin", grants_to=("ana",), on=("other",))
    store.collect(G, ["s1"], estate(thing("bob", "Person"), grant("g-ana", "ana"), admin))
    rules.evaluate(store, opa)
    got = {k: (r, u) for n, k, r, u in rules.results(store) if n == "nomos.test.reach"}
    assert got == {"ana": ("deviates", []), "bob": ("conforms", [])}
    (f,) = rules.findings(store)
    assert f["deviations"][0]["reason"] == "repo"  # not `other`, reached only through Admin


@pytest.mark.parametrize(
    "spec, says",
    [
        ("{from: item, to: item, along: [on]}", "from the item or to it"),
        ("{from: {class: X}, to: {class: Y}, along: [on]}", "from the item or to it"),
        ("{from: {where: {a: 1}}, to: item, along: [on]}", "names the class"),
        ("{from: {class: X}, to: item, along: []}", "along named relationships"),
        ('{from: {class: X}, to: item, along: ["^"]}', "along named relationships"),
        ("{from: {class: X}, to: item, along: [on], avoiding: {tag: x}}", "by class or system"),
    ],
)
def test_a_path_question_is_checked_when_loaded(tmp_path, opa, spec, says):  # noqa: F811
    module = f"""# METADATA
# title: t
# custom:
#   nomos:
#     select: {{class: Repository}}
#     paths:
#       p: {spec}
#     severity: low
package nomos.test.bad

deviation contains "x" if false
"""
    with pytest.raises(ValueError, match=says):
        norms(tmp_path, module, opa=opa)
