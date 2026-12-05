from __future__ import annotations

import hashlib
import http.server
import json
import shutil
import ssl
import subprocess
import threading
from pathlib import Path

import pytest

from nomos import reconcile, route, rules, systems
from nomos.collect import lit, unifi
from nomos.store import Assertion
from tests.test_github import said
from tests.test_rules import NORMS as ALL_NORMS
from tests.test_rules import opa  # noqa: F401
from tests.test_systems import members

NORMS = Path(__file__).parents[1] / "norms" / "unifi"
# Recorded from a console's responses, every name, address, MAC and id
# replaced, trimmed to a few of each, with a guest network, a network in a
# zone of its own, an open WLAN, an old one and two port forwards added in
# the same shapes. Its secrets are fakes, there to be left unread.
RECORDING = Path(__file__).parent / "data" / "unifi_recorded.json"
C, S = "home", "default"
AT = f"{C}/{S}"
SITE = f"unifi:site:{AT}"
POLICIES = "v2/api/site/default/firewall-policies"


def uid(n):
    return f"00000000-0000-4000-8000-{n:012d}"


def recorded(**over):
    out = json.loads(RECORDING.read_text())
    out.update(over)
    return {k: v for k, v in out.items() if v is not None}


def readings(**over):
    return unifi.read_site(unifi.dict_fetch(recorded(**over)), C, S)


def test_a_site_is_read_as_facts():
    base, clients, fw = readings()
    assert [r.scope for r in (base, clients, fw)] == [
        f"unifi:{AT}",
        f"unifi:{AT}/clients",
        f"unifi:{AT}/firewall",
    ]
    assert (base.devices, base.networks, base.wlans) == (4, 4, 6)
    assert (clients.clients, fw.zones, fw.port_forwards, fw.policies) == (4, 7, 2, 6)
    site = said(base, SITE)
    assert site["auto_upgrade"] == [False] and site["ssh_enabled"] == [True]
    assert site["ssh_password_auth"] == [True] and site["default_security_posture"] == ["ALLOW_ALL"]
    ap = said(base, f"unifi:device:{AT}/02:1a:2b:00:00:04")
    assert ap["upgradable"] == [True] and ap["upgrade_to"] == ["8.9.1.20500"]
    assert ap["mac_address"] == ["02:1a:2b:00:00:04"] and ap["part_of"] == [SITE]
    assert said(base, f"unifi:device:{AT}/02:1a:2b:00:00:02")["end_of_life"] == [True]
    things = said(base, f"unifi:network:{AT}/{uid(203)}")
    assert things["zone"] == ["IoT"] and things["vlan"] == [40]
    assert things["part_of"] == [f"unifi:zone:{AT}/{uid(120)}"]
    wan = said(base, f"unifi:network:{AT}/{uid(204)}")
    assert wan["purpose"] == ["wan"] and "isolated" not in wan
    home = said(base, f"unifi:wlan:{AT}/{uid(301)}")
    assert home["ssid"] == ["home"] and home["security"] == ["wpapsk"]
    assert home["part_of"] == [f"unifi:network:{AT}/{uid(201)}"]
    visitors = said(base, f"unifi:wlan:{AT}/{uid(304)}")
    assert visitors["security"] == ["open"] and "wpa_mode" not in visitors
    nas = said(clients, f"unifi:client:{AT}/02:1a:2b:00:00:81")
    assert nas["hostname"] == ["nas"] and nas["name"] == ["Storage"] and nas["wired"] == [True]
    assert nas["attached_to"] == [f"unifi:device:{AT}/02:1a:2b:00:00:02"]
    assert nas["connects_to"] == [f"unifi:network:{AT}/{uid(201)}"]
    assert nas["switch_port"] == [7] and nas["last_seen"] == ["2026-12-05"]
    assert nas["part_of"] == [SITE]
    phone = said(clients, f"unifi:client:{AT}/02:1a:2b:00:00:84")
    assert phone["ssid"] == ["visitors"] and phone["guest"] == [True]
    media = said(fw, f"unifi:port_forward:{AT}/{uid(701)}")
    assert media["external_port"] == ["32400"] and media["destination_ip"] == ["10.20.0.20"]
    assert media["source"] == ["any"]
    assert said(fw, f"unifi:port_forward:{AT}/{uid(702)}")["source"] == ["198.51.100.0/24"]
    mine = said(fw, f"unifi:firewall_policy:{AT}/{uid(610)}")
    assert mine["action"] == ["ALLOW"] and mine["predefined"] == [False]
    assert mine["source_zone"] == ["IoT"] and mine["destination_zone"] == ["internal"]
    assert mine["from_zone"] == [f"unifi:zone:{AT}/{uid(120)}"]
    returning = said(fw, f"unifi:firewall_policy:{AT}/{uid(602)}")
    assert returning["connection_state"] == ["RESPOND_ONLY"] and returning["predefined"] == [True]


def test_no_secret_is_read():
    """The recording carries a passphrase, SSH's password, the console's own
    keys, a PPPoE password and someone's 802.1X identity, as fakes. None of
    them is in any fact, and no `x_` field is a predicate."""
    raw = RECORDING.read_text()
    assert raw.count("FAKE-SECRET-") >= 15 and "someone@example.org" in raw
    for reading in readings():
        for a in reading.assertions:
            assert "FAKE-SECRET" not in a.o and "FAKE-SECRET" not in a.s_key
            assert "someone@example.org" not in a.o
            assert not a.p.startswith("x_")
            assert a.p not in {"rx_bytes", "tx_bytes", "signal", "oui", "dev_cat"}


def test_a_refused_or_missing_call_is_uncovered_in_its_own_scope():
    base, clients, fw = readings(
        **{"api/s/default/stat/sta": {"status": 401}, POLICIES: {"status": 404}}
    )
    assert "hostname" in clients.uncovered and clients.refused == [
        "api/s/default/stat/sta (refused)"
    ]
    assert "action" in fw.uncovered and fw.refused == [f"{POLICIES} (not found)"]
    assert not base.uncovered and clients.clients == 0 and fw.port_forwards == 2


def test_without_zones_a_network_is_part_of_the_site():
    """A console too old for zone-based firewalls has no zones: which zone a
    network is in, and which a policy is between, is unknown."""
    base, _, fw = readings(**{"v2/api/site/default/firewall/zone": {"status": 404}})
    assert "zone" in base.uncovered and "from_zone" in fw.uncovered
    assert said(base, f"unifi:network:{AT}/{uid(201)}")["part_of"] == [SITE]


def test_the_key_goes_to_the_console_and_errors_are_told_apart():
    asked = []

    def opener(url, headers):
        asked.append((url, headers))
        status = {"denied": 401, "gone": 404, "broken": 500}.get(url.rsplit("/", 1)[-1], 200)
        return status, b'{"meta": {"rc": "ok"}, "data": []}'

    fetch = unifi.unifi_fetch("https://192.0.2.1/", "k3y", opener=opener)
    assert fetch("api/s/default/stat/device") == {"meta": {"rc": "ok"}, "data": []}
    assert asked[0] == (
        "https://192.0.2.1/proxy/network/api/s/default/stat/device",
        {"X-API-KEY": "k3y", "Accept": "application/json"},
    )
    with pytest.raises(unifi.Refused):
        fetch("denied")
    with pytest.raises(unifi.Missing):
        fetch("gone")
    with pytest.raises(RuntimeError):
        fetch("broken")
    with pytest.raises(ValueError):
        unifi.unifi_fetch("http://192.0.2.1", "k3y", opener=opener)


def test_a_fingerprint_however_written():
    hexed = "2f" * 32
    assert unifi.fingerprint(":".join(["2F"] * 32)) == hexed
    assert unifi.fingerprint("sha256:" + hexed.upper()) == hexed
    with pytest.raises(ValueError):
        unifi.fingerprint("2f:2f")


@pytest.fixture
def console(tmp_path):
    """A console with a self-signed certificate: (url, its fingerprint, the
    requests it was sent)."""
    if not shutil.which("openssl"):
        pytest.skip("no openssl to make a certificate")
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-nodes", "-subj", "/CN=unifi.local", "-days", "1", "-keyout", str(key),
         "-out", str(cert)],
        check=True, capture_output=True,
    )  # fmt: skip
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 - http.server's name
            seen.append((self.path, self.headers.get("X-API-KEY")))
            body = b'{"meta": {"rc": "ok"}, "data": []}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    der = ssl.PEM_cert_to_DER_cert(cert.read_text())
    yield f"https://127.0.0.1:{server.server_port}", hashlib.sha256(der).hexdigest(), seen
    server.shutdown()


def test_a_pinned_certificate_is_trusted_and_no_other(console):
    url, pin, seen = console
    assert unifi.unifi_fetch(url, "k3y", pin=pin)("api/s/default/stat/device")["data"] == []
    assert seen == [("/proxy/network/api/s/default/stat/device", "k3y")]
    # The wrong pin, or none against a certificate nothing has signed: the
    # key is never sent.
    with pytest.raises(unifi.Untrusted):
        unifi.unifi_fetch(url, "k3y", pin="00" * 32)("api/s/default/stat/device")
    with pytest.raises(ssl.SSLCertVerificationError):
        unifi.unifi_fetch(url, "k3y")("api/s/default/stat/device")
    assert len(seen) == 1


def by_norm(store):
    out = {}
    for n, k, r, _ in rules.results(store):
        if n.startswith("nomos.norms.unifi."):
            out.setdefault(n.removeprefix("nomos.norms.unifi."), {})[k] = r
    return out


def test_the_norms_on_one_site(store, opa):  # noqa: F811
    norms = rules.load_norms(NORMS, opa)
    assert len(norms) == 5
    rules.adopt(store, norms, "ana")
    unifi.collect(store, unifi.dict_fetch(recorded()), C, S)
    reconcile.reconcile(store)
    rules.evaluate(store, opa)
    got = by_norm(store)
    wlan = f"unifi:wlan:{AT}/"
    assert got["wlan_encryption"] == {
        wlan + uid(301): "conforms",
        wlan + uid(302): "conforms",
        wlan + uid(303): "conforms",
        wlan + uid(304): "deviates",  # open
        wlan + uid(305): "deviates",  # WPA1 and TKIP accepted
    }
    assert got["wlan_wpa3"][wlan + uid(303)] == "deviates"
    assert got["wlan_wpa3"][wlan + uid(301)] == "conforms"
    assert got["wlan_wpa3"][wlan + uid(304)] == "conforms"
    # The disabled forward is not asked; nobody owns the site.
    assert got["port_forward_owned"] == {f"unifi:port_forward:{AT}/{uid(701)}": "deviates"}
    device = f"unifi:device:{AT}/02:1a:2b:00:00:0"
    assert got["firmware_current"] == {
        device + "1": "conforms",
        device + "2": "deviates",  # end of life
        device + "3": "conforms",
        device + "4": "deviates",  # behind, and the site does not upgrade by itself
    }
    net = f"unifi:network:{AT}/"
    assert got["network_isolation"] == {
        net + uid(201): "conforms",
        net + uid(202): "deviates",  # a guest network in Internal
        net + uid(203): "deviates",  # IoT, let into Internal by a policy
        net + uid(204): "conforms",
    }
    # The site's suggested system, confirmed with an owner, accounts for the
    # port forward.
    (cid,) = systems.suggest(store)
    systems.confirm(store, cid, "ana", owner=ana(store))
    rules.evaluate(store, opa)
    assert by_norm(store)["port_forward_owned"][f"unifi:port_forward:{AT}/{uid(701)}"] == "conforms"


def ana(store):
    store.collect("observed/test", ["s1"], [
        Assertion("+", "ana", "Person", "t", "s1", "verified_email", False, lit("ana@x.org"))])  # fmt: skip
    reconcile.reconcile(store)
    return store.item_id("observed/test", "ana")


def test_a_candidate_is_suggested_for_each_site_once(store):
    for console in (C, "cabin", "barn"):
        unifi.collect(store, unifi.dict_fetch(recorded()), console, S)
    unifi.collect(store, unifi.dict_fetch(recorded()), C, "annex")
    # The barn's site is in a system already, made by hand.
    barn = {"under": {"graph": unifi.graph_of("barn"), "key": f"unifi:site:barn/{S}"}}
    systems.confirm(store, systems.propose(store, "barn", barn, "ana", ana(store)), "ana")
    made = systems.suggest(store)
    assert len(made) == 3
    assert systems.suggest(store) == []
    got = {s["name"]: s for s in systems.listing(store) if s["state"] == "candidate"}
    assert set(got) == {"home", "cabin", "home/annex"}
    home = got["home"]
    assert home["rule"] == {"under": {"graph": unifi.graph_of(C), "key": SITE}}
    assert home["proposed_by"] == "rule:one-system-per-unifi-site"
    assert home["owner"] is None  # UniFi records none
    assert home["members"] == 0  # a candidate places nothing


def test_the_site_system_holds_the_site_and_its_findings_reach_its_owner(store, opa):  # noqa: F811
    rules.adopt(store, rules.load_norms(NORMS, opa), "ana")
    rules.adopt(store, rules.load_norms(ALL_NORMS / "inventory", opa), "ana")
    unifi.collect(store, unifi.dict_fetch(recorded()), C, S)
    reconcile.reconcile(store)
    rules.evaluate(store, opa)
    wpa2 = reconcile.view_item(store, unifi.graph_of(C), f"unifi:wlan:{AT}/{uid(303)}")
    assert route.recipients(store, [wpa2])[wpa2] is None

    (cid,) = systems.suggest(store)
    systems.confirm(store, cid, "ana", owner=ana(store))
    rules.evaluate(store, opa)
    # Everything read from the site is in it: devices, clients, networks,
    # WLANs, zones, policies and forwards, and the site itself.
    every = {k for _, k, *_ in store.select_items(unifi.graph_of(C))}
    assert members(store, cid) == every
    assert {k.split(":")[1] for k in every} == {
        "site", "device", "client", "network", "wlan", "zone", "firewall_policy", "port_forward"
    }  # fmt: skip
    # So none of it is unowned or unplaced, and the WPA2-only WLAN's finding
    # goes to the site's owner.
    inventory = {
        (n.rsplit(".", 1)[-1], r)
        for n, k, r, _ in rules.results(store)
        if n.rsplit(".", 1)[-1] in ("owned", "placed") and k.startswith("unifi:")
    }
    assert inventory == {("owned", "conforms"), ("placed", "conforms")}
    assert by_norm(store)["wlan_wpa3"][f"unifi:wlan:{AT}/{uid(303)}"] == "deviates"
    to = route.recipients(store, [wpa2])[wpa2]
    assert to.item == reconcile.view_item(store, "observed/test", "ana") and to.basis == "owner"


def test_the_policies_not_read_leave_isolation_unknown(store, opa):  # noqa: F811
    rules.adopt(store, rules.load_norms(NORMS, opa), "ana")
    unifi.collect(store, unifi.dict_fetch(recorded(**{POLICIES: {"status": 403}})), C, S)
    reconcile.reconcile(store)
    rules.evaluate(store, opa)
    got = by_norm(store)["network_isolation"]
    assert got[f"unifi:network:{AT}/{uid(203)}"] == "unknown"
    # The guest network in Internal deviates on what is known of it.
    assert got[f"unifi:network:{AT}/{uid(202)}"] == "deviates"


def test_the_command_reads_a_recording(store, tmp_path, monkeypatch, capsys):
    from nomos import cli
    from tests.conftest import TEST_DSN

    path = tmp_path / "console.json"
    path.write_text(json.dumps(recorded(**{"api/s/default/stat/sta": {"status": 401}})))
    monkeypatch.setenv("NOMOS_DATABASE_URL", TEST_DSN)
    assert cli.main(["collect", "unifi", C, "--file", str(path)]) == 0
    out = capsys.readouterr().out
    assert f"unifi:{AT}: 4 devices, 4 networks, 6 WLANs;" in out
    assert f"unifi:{AT}/firewall: 7 zones, 6 policies, 2 port forwards;" in out
    assert "refused: api/s/default/stat/sta" in out
    monkeypatch.delenv("NOMOS_UNIFI_KEY", raising=False)
    assert cli.main(["collect", "unifi", C, "--url", "https://192.0.2.1"]) == 2
    monkeypatch.setenv("NOMOS_UNIFI_KEY", "k3y")
    assert cli.main(["collect", "unifi", C, "--url", "http://192.0.2.1"]) == 2
    assert cli.main(["collect", "unifi", C, "--url", "https://192.0.2.1", "--pin", "ab"]) == 2
