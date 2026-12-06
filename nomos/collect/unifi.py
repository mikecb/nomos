"""The UniFi collector: one site of a UniFi OS console per run, read through
the Network application's API with a read-only API key.

What it reads is what the first UniFi norms need (norms/unifi), and the
network's place in the inventory, and no more:

    the site        its name, the Network application's version and whether
                    an update is available, and the settings that bear on
                    security: whether devices upgrade their firmware by
                    themselves (`auto_upgrade`), whether SSH to the devices
                    is on and takes a password, UPnP, the default posture of
                    the firewall, intrusion prevention, and backups
    devices         each gateway, switch and access point as a Host
                    (`unifi_device`), `part_of` the site: its name, model,
                    type, MAC and serial number, address, firmware, whether
                    it can be upgraded and to what, whether its model is at
                    end of life, and whether it is adopted and connected
    clients         each client connected now as a Host (`unifi_client`),
                    `part_of` the site: its MAC, hostname, the name it was
                    given, address, whether it is wired, the SSID it joined,
                    the network it `connects_to`, the device it is
                    `attached_to` (and the switch port), and the day it was
                    last seen
    networks        each network as a Network (`unifi_network`), `part_of` its
                    firewall zone: purpose, subnet, VLAN, DHCP, whether it is
                    isolated and may reach the internet
    WLANs           each WLAN as a Network (`unifi_wlan`), `part_of` the
                    network it carries: SSID, whether it is on, its security,
                    WPA mode and cipher, WPA3, protected management frames,
                    whether it is hidden or for guests, and client isolation
    zones           each firewall zone as a Network (`unifi_zone`)
    port forwards   each as a NetworkRule (`unifi_port_forward`): protocol,
                    the WAN and port it listens on, where it forwards to, and
                    the sources it accepts
    firewall        each zone-based firewall policy as a NetworkRule
    policies        (`unifi_firewall_policy`): its action, the connections
                    it applies to (all, return traffic only, or the states
                    named), the zones it is `from_zone` and `to_zone` (and
                    their names), what it matches on each side, whether it
                    is the console's own (`predefined`), and whether it logs

Nothing secret is read. Each object is read by the fields named here and
no others, so a WLAN's passphrase, a RADIUS secret, SSH's password and
the console's own keys (UniFi names most of them `x_...`) never reach a
fact. Two `x_` fields are flags, not secrets, and are read as flags: whether
SSH is on and whether it takes a password. Of clients, nothing about their
traffic, signal or fingerprint is read: a client is a MAC, a name and where
it is connected.

It asserts into `observed/unifi/<name>`, where the name is what the person
reading calls the console, in three scopes per site, each read whole: the
site, its devices, networks and WLANs (`unifi:<name>/<site>`), its clients
(`unifi:<name>/<site>/clients`), and its firewall, zones, policies and port
forwards (`unifi:<name>/<site>/firewall`). A call refused (403), or not
found (404, a console too old for zone-based firewalls), leaves the
predicates behind it uncovered, never guessed. Policies not read leave each
zone unable to say what points from it (`^from_zone`), so whether a network
is let into another is unknown, not "nothing".

The collector is given a `fetch`, not a key. `unifi_fetch` reads over HTTPS
with the key in the `X-API-KEY` header, and either the system's trust store
or the SHA-256 fingerprint of the console's certificate (`pin`), which is
how a console's own self-signed certificate is trusted; it never sends the
key to a certificate it has not checked. `file_fetch` reads responses
recorded to a file.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import ssl
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import urlsplit

from nomos.collect import NotSignedIn, lit
from nomos.collect.http import TIMEOUT, Transport
from nomos.store import Assertion, RunStats, Store

PREFIX = "proxy/network/"
SITE = ["network_version", "network_update_available", "console_version"]
SETTINGS = [
    "auto_upgrade", "auto_upgrade_hour", "ssh_enabled", "ssh_password_auth", "upnp_enabled",
    "default_security_posture", "ips_mode", "autobackup",
]  # fmt: skip
DEVICE = [
    "name", "mac_address", "serial_number", "model", "device_type", "ip_address", "firmware",
    "upgradable", "upgrade_to", "end_of_life", "adopted", "connected", "part_of",
]  # fmt: skip
CLIENT = [
    "mac_address", "hostname", "name", "ip_address", "wired", "ssid", "connects_to",
    "attached_to", "switch_port", "guest", "last_seen", "part_of",
]  # fmt: skip
NETWORK = [
    "name", "enabled", "purpose", "subnet", "vlan", "dhcp", "isolated", "internet_access",
    "zone", "part_of",
]  # fmt: skip
WLAN = [
    "ssid", "enabled", "security", "wpa_mode", "encryption", "wpa3", "wpa3_transition", "pmf",
    "hidden", "guest", "client_isolation", "part_of",
]  # fmt: skip
ZONE = ["name", "zone_key", "part_of"]
FORWARD = [
    "name", "enabled", "protocol", "wan", "external_port", "destination_ip",
    "destination_port", "source", "logging", "part_of",
]  # fmt: skip
POLICY = [
    "name", "enabled", "action", "predefined", "logging", "protocol", "connection_state",
    "connection_states", "from_zone", "to_zone", "source_zone", "destination_zone",
    "source_matching", "destination_matching", "index", "part_of",
]  # fmt: skip

# fetch(path) -> the decoded response. `path` is relative to the Network
# application, without its leading slash: `api/s/default/stat/device`.
Fetch = Callable[[str], object]

# opener(url, headers) -> (status, body)
Opener = Callable[[str, dict], tuple[int, bytes]]


class Refused(Exception):
    """The console refused the call to this key."""


class Missing(Exception):
    """The console has no such thing: an endpoint this version lacks."""


class Untrusted(Exception):
    """The console's certificate is not the one it was pinned to."""


def graph_of(name: str) -> str:
    return f"observed/unifi/{name}"


def fingerprint(pin: str) -> str:
    """A SHA-256 fingerprint as hex, however it was written: `AB:CD:...`,
    `abcd...`, or `sha256:...`."""
    hexed = pin.lower().removeprefix("sha256:").replace(":", "").strip()
    if len(hexed) != 64 or any(c not in "0123456789abcdef" for c in hexed):
        raise ValueError("a pin is the SHA-256 fingerprint of the console's certificate")
    return hexed


def https_opener(pin: str | None = None, timeout: float = TIMEOUT) -> Opener:
    """GET over HTTPS. Without a pin, the system's trust store and the
    host's name decide, as anywhere. With one, the certificate the console
    presents must have that SHA-256 fingerprint, whatever signed it and
    whatever name it carries; it is checked before the request (and the
    key) is sent."""
    want = fingerprint(pin) if pin else None
    ctx = ssl.create_default_context()
    if want:
        # The pin is the trust decision; the chain and the name are not
        # consulted, as a console's self-signed certificate has neither.
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    def opener(url: str, headers: dict) -> tuple[int, bytes]:
        u = urlsplit(url)
        if u.scheme != "https" or not u.hostname:
            raise ValueError("the console is read over https only")
        conn = http.client.HTTPSConnection(u.hostname, u.port or 443, context=ctx, timeout=timeout)
        try:
            conn.connect()
            if want:
                der = conn.sock.getpeercert(binary_form=True) or b""
                if hashlib.sha256(der).hexdigest() != want:
                    raise Untrusted(f"{u.hostname}: its certificate is not the one pinned")
            conn.request("GET", u.path + (f"?{u.query}" if u.query else ""), headers=headers)
            r = conn.getresponse()
            return r.status, r.read()
        finally:
            conn.close()

    return opener


def unifi_fetch(
    url: str, key: str, pin: str | None = None, opener: Opener | None = None,
    transport: Transport | None = None,
) -> Fetch:  # fmt: skip
    """Read the Network application of the UniFi OS console at `url`
    (`https://192.168.1.1`), with an API key. `opener` stands in for the
    network in the tests."""
    opener = opener or https_opener(pin)
    transport = transport or Transport()
    if not url.startswith("https://"):
        raise ValueError("the console is read over https only")
    base = url.rstrip("/") + "/" + PREFIX
    headers = {"X-API-KEY": key, "Accept": "application/json"}

    def fetch(path: str):
        def send():
            status, body = opener(base + path, headers)
            return status, None, body

        status, _, body = transport.call(send)
        if status == 401:
            raise NotSignedIn("The UniFi console", path)
        if status == 403:
            raise Refused(path)
        if status == 404:
            raise Missing(path)
        if status != 200:
            raise RuntimeError(f"{path}: HTTP {status}")
        return json.loads(body)

    return fetch


def dict_fetch(recorded: dict) -> Fetch:
    """Responses keyed by path. A recorded {"status": 404} is missing, any
    other recorded status refused; a call not recorded is refused."""

    def fetch(path: str):
        if path not in recorded:
            raise Refused(path)
        got = recorded[path]
        if isinstance(got, dict) and set(got) == {"status"}:
            raise Missing(path) if got["status"] == 404 else Refused(path)
        return got

    return fetch


def file_fetch(path: str) -> Fetch:
    with open(path) as f:
        return dict_fetch(json.load(f))


@dataclass
class Reading:
    scope: str
    assertions: list[Assertion] = field(default_factory=list)
    uncovered: set[str] = field(default_factory=set)
    refused: list[str] = field(default_factory=list)
    devices: int = 0
    clients: int = 0
    networks: int = 0
    wlans: int = 0
    zones: int = 0
    port_forwards: int = 0
    policies: int = 0


def _mac(value) -> str | None:
    return value.strip().lower() if isinstance(value, str) and value.strip() else None


def _day(epoch) -> str | None:
    if not isinstance(epoch, (int, float)) or epoch <= 0:
        return None
    return datetime.fromtimestamp(epoch, UTC).date().isoformat()


def _flag(value) -> bool | None:
    return value if isinstance(value, bool) else None


def _zone_key(zone: dict) -> str | None:
    """How a zone is named in facts: UniFi's key for its own zones
    (`internal`, `external`, `hotspot`, `dmz`, ...), the name for a zone of
    the site's own."""
    return zone.get("zone_key") or zone.get("name")


def read_site(fetch: Fetch, name: str, site: str = "default") -> list[Reading]:
    at = f"{name}/{site}"
    base = Reading(f"unifi:{at}")
    clients = Reading(f"unifi:{at}/clients")
    fw = Reading(f"unifi:{at}/firewall")
    skey = f"unifi:site:{at}"

    def say(out, subject, cls, typ, pred, value, is_item=False):
        if value is None or value == "":
            return
        o = value if is_item else lit(value)
        out.assertions.append(Assertion("+", subject, cls, typ, out.scope, pred, is_item, o))

    def get(out, preds, path):
        try:
            got = fetch(path)
        except Refused:
            out.uncovered.update(preds)
            out.refused.append(f"{path} (refused)")
            return None
        except Missing:
            out.uncovered.update(preds)
            out.refused.append(f"{path} (not found)")
            return None
        # The classic API wraps its lists; the v2 API does not.
        return got.get("data", []) if isinstance(got, dict) and "meta" in got else got

    def site_says(pred, value):
        say(base, skey, "Account", "unifi_site", pred, value)

    site_says("name", site)
    site_says("console", name)
    info = get(base, SITE, f"api/s/{site}/stat/sysinfo")
    if info:
        i = info[0]
        site_says("network_version", i.get("version"))
        site_says("network_update_available", _flag(i.get("update_available")))
        site_says("console_version", i.get("console_display_version"))

    settings = get(base, SETTINGS, f"api/s/{site}/rest/setting")
    if settings is not None:
        by = {s.get("key"): s for s in settings if isinstance(s, dict)}
        mgmt = by.get("mgmt", {})
        site_says("auto_upgrade", _flag(mgmt.get("auto_upgrade")))
        site_says("auto_upgrade_hour", mgmt.get("auto_upgrade_hour"))
        # Flags, whatever UniFi's prefix; the password beside them is not read.
        site_says("ssh_enabled", _flag(mgmt.get("x_ssh_enabled")))
        site_says("ssh_password_auth", _flag(mgmt.get("x_ssh_auth_password_enabled")))
        site_says("upnp_enabled", _flag(by.get("usg", {}).get("upnp_enabled")))
        site_says(
            "default_security_posture",
            by.get("global_network", {}).get("default_security_posture"),
        )
        site_says("ips_mode", by.get("ips", {}).get("ips_mode"))
        site_says("autobackup", _flag(by.get("super_mgmt", {}).get("autobackup_enabled")))

    def device_key(mac):
        return f"unifi:device:{at}/{mac}"

    for d in get(base, DEVICE, f"api/s/{site}/stat/device") or []:
        mac = _mac(d.get("mac"))
        if not mac:
            continue
        base.devices += 1
        key = device_key(mac)

        def dev(pred, value, is_item=False, key=key):
            say(base, key, "Host", "unifi_device", pred, value, is_item)

        dev("name", d.get("name"))
        dev("mac_address", mac)
        dev("serial_number", d.get("serial"))
        dev("model", d.get("model"))
        dev("device_type", d.get("type"))
        dev("ip_address", d.get("ip"))
        dev("firmware", d.get("version"))
        dev("upgradable", _flag(d.get("upgradable")))
        if d.get("upgradable") is True:
            dev("upgrade_to", d.get("upgrade_to_firmware"))
        dev("end_of_life", _flag(d.get("model_in_eol")))
        dev("adopted", _flag(d.get("adopted")))
        dev("connected", d.get("state") == 1)
        dev("part_of", skey, True)

    # Zones are the firewall's, and read with it; a network is part of its
    # zone, and of the site where zones are not known.
    zones: dict[str, tuple[str, str]] = {}  # id -> (item key, zone key)
    listed = get(fw, ZONE, f"v2/api/site/{site}/firewall/zone")
    if listed is None:
        base.uncovered.add("zone")
        fw.uncovered.update(["from_zone", "to_zone", "source_zone", "destination_zone"])
    for z in listed or []:
        zid = z.get("_id")
        if not zid:
            continue
        fw.zones += 1
        zkey = f"unifi:zone:{at}/{zid}"
        zones[zid] = (zkey, _zone_key(z))
        say(fw, zkey, "Network", "unifi_zone", "name", z.get("name"))
        say(fw, zkey, "Network", "unifi_zone", "zone_key", _zone_key(z))
        say(fw, zkey, "Network", "unifi_zone", "part_of", skey, True)

    def network_key(nid):
        return f"unifi:network:{at}/{nid}"

    for n in get(base, NETWORK, f"api/s/{site}/rest/networkconf") or []:
        nid = n.get("_id")
        if not nid:
            continue
        base.networks += 1
        key = network_key(nid)

        def net(pred, value, is_item=False, key=key):
            say(base, key, "Network", "unifi_network", pred, value, is_item)

        purpose = n.get("purpose")
        net("name", n.get("name"))
        net("enabled", _flag(n.get("enabled")))
        net("purpose", purpose)
        net("subnet", n.get("ip_subnet"))
        if n.get("vlan_enabled") is True:
            net("vlan", n.get("vlan"))
        if purpose != "wan":
            net("dhcp", n.get("dhcpd_enabled") is True)
            # Off unless the console says on: older ones do not offer it.
            net("isolated", n.get("network_isolation_enabled") is True)
            net("internet_access", n.get("internet_access_enabled") is not False)
        zone = zones.get(n.get("firewall_zone_id") or "")
        if zone:
            net("zone", zone[1])
            net("part_of", zone[0], True)
        else:
            net("part_of", skey, True)

    for w in get(base, WLAN, f"api/s/{site}/rest/wlanconf") or []:
        wid = w.get("_id")
        if not wid:
            continue
        base.wlans += 1
        key = f"unifi:wlan:{at}/{wid}"

        def wlan(pred, value, is_item=False, key=key):
            say(base, key, "Network", "unifi_wlan", pred, value, is_item)

        wlan("ssid", w.get("name"))
        wlan("enabled", _flag(w.get("enabled")))
        wlan("security", w.get("security"))
        if w.get("security") in ("wpapsk", "wpaeap"):
            wlan("wpa_mode", w.get("wpa_mode"))
            wlan("encryption", w.get("wpa_enc"))
            wlan("wpa3", w.get("wpa3_support") is True)
            wlan("wpa3_transition", w.get("wpa3_transition") is True)
        wlan("pmf", w.get("pmf_mode"))
        wlan("hidden", w.get("hide_ssid") is True)
        wlan("guest", w.get("is_guest") is True)
        wlan("client_isolation", w.get("l2_isolation") is True)
        if w.get("networkconf_id"):
            wlan("part_of", network_key(w["networkconf_id"]), True)
        else:
            wlan("part_of", skey, True)

    for c in get(clients, CLIENT, f"api/s/{site}/stat/sta") or []:
        mac = _mac(c.get("mac"))
        if not mac:
            continue
        clients.clients += 1
        key = f"unifi:client:{at}/{mac}"

        def client(pred, value, is_item=False, key=key):
            say(clients, key, "Host", "unifi_client", pred, value, is_item)

        wired = c.get("is_wired") is True
        client("mac_address", mac)
        client("hostname", c.get("hostname"))
        client("name", c.get("name"))
        client("ip_address", c.get("ip"))
        client("wired", wired)
        if not wired:
            client("ssid", c.get("essid"))
        if c.get("network_id"):
            client("connects_to", network_key(c["network_id"]), True)
        uplink = _mac(c.get("sw_mac") if wired else c.get("ap_mac"))
        if uplink:
            client("attached_to", device_key(uplink), True)
        if wired:
            client("switch_port", c.get("sw_port"))
        client("guest", c.get("is_guest") is True)
        # The day, not the moment: a client seen every run would otherwise
        # be a new fact every run.
        client("last_seen", _day(c.get("last_seen")))
        # Part of the site, as its devices are, so it is in the site's system
        # and owned through it. Of the site, not of its network: a client
        # moves between networks and stays on the site, and the network it
        # is on is not always said. `connects_to` and `attached_to` say where.
        client("part_of", skey, True)

    for p in get(fw, FORWARD, f"api/s/{site}/rest/portforward") or []:
        pid = p.get("_id")
        if not pid:
            continue
        fw.port_forwards += 1
        key = f"unifi:port_forward:{at}/{pid}"

        def fwd(pred, value, is_item=False, key=key):
            say(fw, key, "NetworkRule", "unifi_port_forward", pred, value, is_item)

        fwd("name", p.get("name"))
        fwd("enabled", _flag(p.get("enabled")))
        fwd("protocol", p.get("proto"))
        fwd("wan", p.get("pfwd_interface"))
        fwd("external_port", p.get("dst_port"))
        fwd("destination_ip", p.get("fwd"))
        fwd("destination_port", p.get("fwd_port"))
        if p.get("src_limiting_enabled") is True:
            group = p.get("src_firewall_group_id")
            src = (
                f"group:{group}" if p.get("src_limiting_type") == "firewall_group" else p.get("src")
            )
            fwd("source", src or "any")
        else:
            fwd("source", "any")
        fwd("logging", p.get("log") is True)
        fwd("part_of", skey, True)

    # Refused, what each zone lets out is unknown, and nothing else: the
    # zones say they cannot see the policies that point from them (`^`).
    for p in get(fw, POLICY + ["^from_zone"], f"v2/api/site/{site}/firewall-policies") or []:
        pid = p.get("_id")
        if not pid:
            continue
        fw.policies += 1
        key = f"unifi:firewall_policy:{at}/{pid}"

        def pol(pred, value, is_item=False, key=key):
            say(fw, key, "NetworkRule", "unifi_firewall_policy", pred, value, is_item)

        pol("name", p.get("name"))
        pol("enabled", _flag(p.get("enabled")))
        pol("action", p.get("action"))
        pol("predefined", p.get("predefined") is True)
        pol("logging", p.get("logging") is True)
        pol("protocol", p.get("protocol"))
        # ALL, RESPOND_ONLY (return traffic only), or CUSTOM with its states.
        pol("connection_state", p.get("connection_state_type"))
        if p.get("connection_state_type") == "CUSTOM":
            for state in p.get("connection_states") or []:
                pol("connection_states", state)
        pol("index", p.get("index"))
        for side, item_pred, name_pred in (
            ("source", "from_zone", "source_zone"),
            ("destination", "to_zone", "destination_zone"),
        ):
            end = p.get(side) or {}
            zone = zones.get(end.get("zone_id") or "")
            if zone:
                pol(item_pred, zone[0], True)
                pol(name_pred, zone[1])
            pol(f"{side}_matching", end.get("matching_target"))
        pol("part_of", skey, True)
    return [base, clients, fw]


def collect(
    store: Store, fetch: Fetch, name: str, site: str = "default"
) -> list[tuple[RunStats, Reading]]:
    out = []
    for reading in read_site(fetch, name, site):
        stats = store.collect(
            graph_of(name), [reading.scope], reading.assertions, uncovered=reading.uncovered
        )
        out.append((stats, reading))
    return out
