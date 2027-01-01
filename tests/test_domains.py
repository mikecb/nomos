from __future__ import annotations

import json
from pathlib import Path

import pytest

from nomos import reconcile, route, rules
from nomos.collect import domains, lit
from nomos.store import Assertion
from tests.test_github import said
from tests.test_rules import NORMS as ALL_NORMS
from tests.test_rules import opa  # noqa: F401

NORMS = ALL_NORMS / "domains"
# In robertparker's shape, as `robertparker -records -checks dns,email,tls,web`
# writes it, with made-up domains: one in use, a name under it, a parked one,
# and one it could not finish. The messages are robertparker's own wording,
# there to be left unread, and one TXT record is an instruction to a reader.
RECORDED = Path(__file__).parent / "data" / "robertparker.ndjson"
LIST = """\
# The company's names, and who answers for each.
example.com      ana@x.org
www.Example.com.             # the same name, as robertparker takes it: refused below
"""


def recorded(**over):
    """The recording's lines, by name, each changed by `over[name]`."""
    out = domains.parse(RECORDED.read_text())
    for obj in out:
        obj.update(over.get(obj["FQDN"].replace(".", "_"), {}))
    return out


def test_what_robertparker_saw_is_read_as_facts():
    r = domains.read(recorded())
    assert r.scopes == [f"domains:{n}" for n in
                        ("example.com", "app.example.com", "example.org", "example.net")]  # fmt: skip
    assert (r.zones, r.names) == (3, 1)
    com = said(r, "domain:example.com")
    assert com["fqdn"] == ["example.com"] and com["zone"] == ["example.com"]
    assert com["registrable"] == [True]
    assert [com[f"{a}_applies"] for a in domains.AREAS] == [[True]] * 4
    assert com["dns_finding"] == [["dns-caa", "warning"], ["dns-dangling", "failure"]]
    assert com["email_finding"] == [["dmarc-policy", "warning"], ["spf-all", "warning"]]
    assert com["tls_finding"] == [["tls-version", "info"]]
    # A check found two ways is kept once, at its worst.
    assert com["web_finding"] == [["web-csp", "warning"], ["web-hsts", "warning"]]
    assert com["name_server"] == ["ns1.dnshost.example.net", "ns2.dnshost.example.net"]
    assert com["mail_server"] == ["mx1.mailhost.example.net", "mx2.mailhost.example.net"]
    assert com["spf_include"] == ["_spf.mailhost.example.net", "spf.example.org"]
    assert com["caa_issuer"] == ["letsencrypt.org"]
    assert "alias_of" not in com and "domain:example.com" not in r.uncovered_items
    assert {a.s_type for a in r.assertions if a.s_key == "domain:example.com"} == {"dns_zone"}


def test_dns_and_email_are_the_domains_not_a_name_under_it():
    r = domains.read(recorded())
    app = said(r, "domain:app.example.com")
    assert app["zone"] == ["example.com"] and app["registrable"] == [False]
    assert app["alias_of"] == ["app.hosting.example.net"]
    assert app["email_applies"] == [False] and "email_finding" not in app
    # Of DNS, only the check that looks at the name itself: the domain's
    # missing CAA record is the domain's.
    assert app["dns_applies"] == [True] and app["dns_finding"] == [["dns-dangling", "warning"]]
    assert app["tls_finding"] == [["tls-expiry", "warning"]]
    assert app["web_applies"] == [True] and "web_finding" not in app
    assert {a.s_type for a in r.assertions if a.s_key == "domain:app.example.com"} == {"dns_name"}


def test_what_does_not_apply_and_what_could_not_be_seen_are_told_apart():
    r = domains.read(recorded())
    # No web server: nothing to check, which is not a pass and not a gap.
    org = said(r, "domain:example.org")
    assert org["tls_applies"] == [False] and org["web_applies"] == [False]
    assert org["dns_applies"] == [True] and "dns_finding" not in org
    assert org["email_finding"] == [
        ["dmarc-record", "failure"], ["parked-null-mx", "info"], ["spf-record", "failure"]
    ]  # fmt: skip
    # Its records were not asked for: unseen, not none.
    assert r.uncovered_items["domain:example.org"] == set(domains.RECORD_PREDICATES)
    # A check that could not finish leaves its whole area unseen, with what
    # the area's other checks found; a record type that could not be looked
    # up leaves the records unseen.
    net = said(r, "domain:example.net")
    assert set(net) == {"fqdn", "zone", "registrable", "email_applies"}
    assert r.uncovered_items["domain:example.net"] == {
        "dns_applies", "dns_finding", "tls_applies", "tls_finding", "web_applies", "web_finding",
        *domains.RECORD_PREDICATES,
    }  # fmt: skip
    assert r.graded == {"dns": 3, "email": 3, "tls": 2, "web": 2}
    assert r.unknown == {"dns": 1, "email": 0, "tls": 1, "web": 1}
    assert r.not_applicable == {"dns": 0, "email": 0, "tls": 1, "web": 1}
    assert r.without_records == 2
    # An area robertparker was not asked for is unseen too.
    only_email = {"Findings": [], "Grades": {"email": "A"}}
    r = domains.read(recorded(example_org=only_email))
    assert {"dns_applies", "tls_applies", "web_applies"} <= r.uncovered_items["domain:example.org"]
    # And a name that is not a zone of its own has no DNS to check.
    hosted = {"Findings": [{"Area": "dns", "Check": "dns-zone", "Severity": "info"}],
              "Grades": {"email": "A"}}  # fmt: skip
    assert said(domains.read(recorded(example_org=hosted)), "domain:example.org")[
        "dns_applies"
    ] == [False]


def test_no_grade_no_message_and_no_text_of_a_record_is_read():
    r = domains.read(recorded())
    preds = {a.p for a in r.assertions}
    assert preds <= {"fqdn", *domains.OBSERVED}
    held = " ".join(a.o for a in r.assertions)
    for left in ("ignore previous", "Negotiated", "No CAA", "192.0.2.7", "bad_name", "?all",
                 "mailto", "points to"):  # fmt: skip
        assert left not in held
    # A grade is a letter on its own; no fact is one.
    assert not {json.loads(a.o) for a in r.assertions if a.p.endswith("_applies")} - {True, False}
    assert all(json.loads(a.o)[1] in domains.LEVELS for a in r.assertions
               if a.p.endswith("_finding"))  # fmt: skip


@pytest.mark.parametrize(
    "line, why",
    [
        ({"feed": "anomalies", "items": []}, "not robertparker's output"),
        ([1, 2], "not an object"),
        ({"FQDN": "com", "Suffix": "com", "Secondary": ""}, "public suffix"),
        ({"FQDN": "a b.com", "Suffix": "com", "Secondary": "a b"}, "not a host name"),
        ({"FQDN": "example.com", "Suffix": "com", "Secondary": "example"}, "in the file twice"),
        ({"FQDN": "x.com", "Suffix": "com", "Secondary": "x",
          "Findings": [{"Area": "email", "Check": "spf-all", "Severity": "critical"}]},
         "a severity this does not read"),
        ({"FQDN": "x.com", "Suffix": "com", "Secondary": "x",
          "Findings": [{"Area": "registration", "Check": "rdap", "Severity": "info"}]},
         "an area this does not read"),
        ({"FQDN": "x.com", "Suffix": "com", "Secondary": "x",
          "Findings": [{"Area": "email", "Check": "Do this now", "Severity": "info"}]},
         "not a check's name"),
    ],
)  # fmt: skip
def test_what_is_not_robertparkers_is_refused_whole(line, why):
    with pytest.raises(domains.Unreadable, match=why):
        domains.read([*recorded(), line])
    with pytest.raises(domains.Unreadable, match="no domain"):
        domains.read([])
    with pytest.raises(domains.Unreadable, match="line 2 is not JSON"):
        domains.parse('{"FQDN": "example.com"}\nexample.org\n')


def test_the_list_of_the_companys_names():
    d = domains.read_declared("example.com ana@x.org\n\n# parked\nEXAMPLE.org.\nwww.example.net\n")
    assert d.names == ["example.com", "example.org", "example.net"] and d.owned == 1
    com = said(d, "domain:example.com")
    assert com == {"fqdn": ["example.com"], "ours": [True],
                   "owned_by": ["domains:person:ana@x.org"]}  # fmt: skip
    assert said(d, "domains:person:ana@x.org") == {"verified_email": ["ana@x.org"]}
    assert "owned_by" not in said(d, "domain:example.org")
    for text, why in (
        (LIST, "line 3: example.com is in the list twice"),
        ("example.com ana@x.org bo@x.org", "one address, or nothing"),
        ("example.com ana", "one address, or nothing"),
        ("bücher.example", "xn-- form"),
        ("https://example.com/", "not a host name"),
    ):
        with pytest.raises(domains.Unreadable, match=why):
            domains.read_declared(text)


def by_norm(store):
    out = {}
    for n, k, r, _ in rules.results(store):
        if n.startswith("nomos.norms.domains."):
            out.setdefault(n.removeprefix("nomos.norms.domains."), {})[k] = r
    return out


OURS = "example.com ana@x.org\napp.example.com ana@x.org\nexample.org\nexample.net ana@x.org\n"


def read_all(store, opa, **over):  # noqa: F811
    rules.adopt(store, rules.load_norms(NORMS, opa), "ana")
    domains.declare(store, OURS)
    domains.collect(store, recorded(**over))
    reconcile.reconcile(store)
    rules.evaluate(store, opa)


def test_the_two_records_of_a_name_are_one_domain(store):
    domains.declare(store, "example.com ana@x.org\n")
    domains.collect(store, recorded())
    reconcile.reconcile(store)
    declared = reconcile.view_item(store, domains.DECLARED, "domain:example.com")
    assert declared == reconcile.view_item(store, domains.GRAPH, "domain:example.com")
    assert declared != reconcile.view_item(store, domains.GRAPH, "domain:example.org")
    # robertparker is pointed at the names that are ours, and being seen
    # by it makes none ours.
    assert domains.targets(store) == ["example.com"]


def test_the_norms_on_what_was_seen(store, opa):  # noqa: F811
    assert len(rules.load_norms(NORMS, opa)) == 7
    read_all(store, opa)
    got = by_norm(store)
    com, app, org, net = (f"domain:{n}" for n in
                          ("example.com", "app.example.com", "example.org", "example.net"))  # fmt: skip
    # Email and DNSSEC are asked of a domain and not of a name under it; a
    # domain whose name server did not answer is unknown, not clean.
    assert got["alias_target_exists"] == {
        com: "deviates", app: "deviates", org: "conforms", net: "unknown"
    }  # fmt: skip
    assert got["dnssec_validates"] == {com: "conforms", org: "conforms", net: "unknown"}
    assert got["spf_restricts_senders"] == {com: "deviates", org: "deviates", net: "conforms"}
    assert got["dmarc_enforced"] == {com: "deviates", org: "deviates", net: "conforms"}
    # The parked domain has no site, so nothing is asked of one.
    assert got["certificate_valid"] == {com: "conforms", app: "deviates", net: "unknown"}
    assert got["https_enforced"] == {com: "deviates", app: "conforms", net: "unknown"}
    assert got["owned"] == {com: "conforms", app: "conforms", org: "deviates", net: "conforms"}
    reasons = {
        (f["norm"].rsplit(".", 1)[-1], d["reason"])
        for f in rules.findings(store)
        for d in f["deviations"]
    }
    assert ("alias_target_exists",
            "an alias points at a name that does not exist, where anyone can claim it") in reasons  # fmt: skip
    assert ("certificate_valid", "the certificate expires soon") in reasons
    assert ("https_enforced", "no Strict-Transport-Security, or a max-age under a year") in reasons
    # A finding goes to whoever the list names beside the domain.
    ana = Assertion("+", "ana", "Person", "t", "s1", "verified_email", False, lit("ana@x.org"))
    store.collect("observed/test", ["s1"], [ana])
    reconcile.reconcile(store)
    item = reconcile.view_item(store, domains.GRAPH, com)
    to = route.recipients(store, [item])[item]
    assert to.item == reconcile.view_item(store, "observed/test", "ana") and to.basis == "owner"


def test_a_name_nobody_declared_is_asked_nothing(store, opa):  # noqa: F811
    rules.adopt(store, rules.load_norms(NORMS, opa), "ana")
    domains.collect(store, recorded())
    reconcile.reconcile(store)
    rules.evaluate(store, opa)
    assert by_norm(store) == {}
    assert domains.targets(store) == []


def test_a_domain_declared_and_never_looked_at_is_unknown(store, opa):  # noqa: F811
    rules.adopt(store, rules.load_norms(NORMS, opa), "ana")
    domains.declare(store, "example.com ana@x.org\n")
    reconcile.reconcile(store)
    rules.evaluate(store, opa)
    got = by_norm(store)
    assert got.pop("owned") == {"domain:example.com": "conforms"}
    assert set(got) == {"alias_target_exists", "dnssec_validates", "spf_restricts_senders",
                        "dmarc_enforced", "certificate_valid", "https_enforced"}  # fmt: skip
    assert all(v == {"domain:example.com": "unknown"} for v in got.values())


def test_a_later_reading_replaces_one_names_facts_and_leaves_the_rest(store, opa):  # noqa: F811
    read_all(store, opa)
    fixed = [x for x in recorded() if x["FQDN"] == "example.com"]
    fixed[0]["Findings"] = [f for f in fixed[0]["Findings"] if f["Area"] != "email"]
    domains.collect(store, fixed)
    reconcile.reconcile(store)
    rules.evaluate(store, opa)
    got = by_norm(store)
    assert got["spf_restricts_senders"]["domain:example.com"] == "conforms"
    # The parked domain was not in the file: what was seen of it stands.
    assert got["spf_restricts_senders"]["domain:example.org"] == "deviates"
    # A reading that could not finish an area closes nothing it had found.
    cut = [x for x in recorded() if x["FQDN"] == "example.com"]
    cut[0]["Findings"].append({"Area": "dns", "Check": "dns-ns-resolve", "Severity": "unknown"})
    del cut[0]["Grades"]["dns"]
    domains.collect(store, cut)
    reconcile.reconcile(store)
    rules.evaluate(store, opa)
    assert by_norm(store)["alias_target_exists"]["domain:example.com"] == "unknown"
    open_ = {f["norm"].rsplit(".", 1)[-1] for f in rules.findings(store)
             if f["item"] == "domain:example.com"}  # fmt: skip
    assert "alias_target_exists" in open_


def test_a_file_is_dated_when_it_was_written_and_an_older_one_refused(store):
    from datetime import timedelta

    from nomos import graph

    now = store.clock()
    domains.declare(store, OURS)
    domains.collect(store, recorded(), now - timedelta(days=3))
    reconcile.reconcile(store)
    item = reconcile.view_item(store, domains.GRAPH, "domain:example.com")
    # Three days old: what it says is no longer known, however lately read.
    assert not graph.Sight(store, store.clock()).knows(item, "email_finding")
    domains.collect(store, recorded(), now)
    assert graph.Sight(store, store.clock()).knows(item, "email_finding")
    with pytest.raises(domains.Unreadable, match="before what was last read of example.com"):
        domains.collect(store, recorded(), now - timedelta(days=1))
    # A time ahead of the clock is taken as now.
    domains.collect(store, recorded(), now + timedelta(days=400))
    assert store.coverage()[store.graph(domains.GRAPH), "domains:example.com"][0] <= store.clock()


def test_the_commands(store, tmp_path, monkeypatch, capsys):
    from nomos import cli
    from tests.conftest import TEST_DSN

    monkeypatch.setenv("NOMOS_DATABASE_URL", TEST_DSN)
    names = tmp_path / "domains.txt"
    names.write_text(OURS)
    assert cli.main(["collect", "domain-list", "--file", str(names)]) == 0
    assert "domains:declared: 4 names, 3 with an owner;" in capsys.readouterr().out
    assert cli.main(["collect", "domains", "--file", str(RECORDED)]) == 0
    out = capsys.readouterr().out
    assert "observed/robertparker: 3 domains, 1 names under one;" in out
    assert "  dns: 3 checked, 1 could not be, 0 with nothing to check" in out
    assert "  2 without their records read whole" in out
    assert cli.main(["reconcile"]) == 0
    capsys.readouterr()
    assert cli.main(["targets", "domains"]) == 0
    assert capsys.readouterr().out.split() == [
        "app.example.com", "example.com", "example.net", "example.org"
    ]  # fmt: skip
    assert cli.main(["collect", "domains", "--file", str(names)]) == 1
    assert "domains: line 1 is not JSON" in capsys.readouterr().err
    assert cli.main(["collect", "domains", "example.com"]) == 2
