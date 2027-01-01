"""The domains reader: how a domain is set up, as robertparker saw it from
outside, and the hand-kept list of which names are the company's (DESIGN
6.9.1).

robertparker (github.com/mikecb/robertparker) reads a domain's public DNS
and makes the requests a browser would, and writes what it found, one JSON
object per domain (`robertparker -records -checks dns,email,tls,web`). It
runs outside Nomos, on the names Nomos gives it (`nomos targets domains`),
and only its account reaches Nomos. This keeps less of it:

    the name        a Domain item, keyed by the name in ASCII as robertparker
                    splits it: a registrable domain (`dns_zone`) or a host
                    name under one (`dns_name`), with its `fqdn`, the
                    `zone` it is in, and whether it is the `registrable`
                    domain itself.
    each area       of `dns`, `email`, `tls` and `web`: whether it applies
                    (`<area>_applies`), and each check that found something,
                    once, at its worst (`<area>_finding`, [check, level]).
                    A check robertparker ran and says nothing of was met:
                    it writes only what it found.
    records         the zone's name servers, its mail servers, the domains
                    its SPF record includes, the authorities its CAA records
                    let issue, and what a name is an alias of.

Grades, the messages written for a person, addresses and every other
record are dropped before anything is written. A message and a TXT record
are text someone else chose (DESIGN 3): of a TXT record only the names an
SPF record includes are kept, and only where each is a well-formed name.

What robertparker could not say is unknown, never a pass. An area is known
only where robertparker graded it. One with a check that could not finish,
and one it was not asked for, are left uncovered for that name alone. An
area it ran and found nothing to check does not apply (a name with no web
server, one that is not a zone of its own): `<area>_applies` is false, and
a norm leaves the name out. robertparker checks DNS and email for the
registrable domain whatever name it is given, so they are read only from
the domain itself: to a host name under it email does not apply, and of
DNS only the one check that looks at the name itself is kept (an alias
left pointing at nothing, `dns-dangling`).

Each name is a scope of its own, `domains:<name>`, read whole: a later file
replaces what an earlier one said of that name, and a name a file leaves
out is neither confirmed nor closed.

robertparker cannot say whose a name is, and being seen does not make one
ours. That comes from a declaration: a hand-kept list, one name to a line
with, optionally, the address of whoever owns it, read into
`declared/domains` in one scope, read whole. A record there says `ours`
and who it is `owned_by`, and says nothing of how the name is set up. The
identity rule `domain-by-fqdn` links the two records of one name.

robertparker's output carries no version and does not name the tool, so a
file is known only by its shape. Nor does it say when robertparker looked:
the command takes the time the file was last written, so reading one file
again does not make what it says look fresh.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime

from nomos.collect import lit
from nomos.store import Assertion, RunStats, Store

GRAPH = "observed/robertparker"
DECLARED = "declared/domains"
DECLARED_SCOPE = "domains:declared"
CLASS = "Domain"
AREAS = ("dns", "email", "tls", "web")
# robertparker checks DNS and email for the registrable domain, whatever it
# is given. Of a host name under one it checks only these, in these areas.
OF_THE_NAME = {"dns": {"dns-dangling"}, "email": set()}
# The finding, at `info`, by which robertparker says it ran an area and
# found nothing there to check. It always grades email.
NOTHING_TO_CHECK = {"dns": "dns-zone", "tls": "tls-site", "web": "web-site"}
# From worst: each check is kept once, at its worst, as robertparker grades it.
LEVELS = ("failure", "warning", "info")
RECORDS = {"NS": "name_server", "MX": "mail_server", "CNAME": "alias_of"}
RECORD_PREDICATES = (*RECORDS.values(), "spf_include", "caa_issuer")
# Everything this says of how a name is set up: what a source that only
# names a domain cannot see.
OBSERVED = (
    "zone",
    "registrable",
    *(f"{area}_{what}" for area in AREAS for what in ("applies", "finding")),
    *RECORD_PREDICATES,
)

_NAME = re.compile(
    r"(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?"
)
_CHECK = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+){0,7}")
_SPF = re.compile(r"(?:include:|redirect=)(\S+)")
# A CAA record as robertparker writes it: flags, tag, the value in quotes.
_CAA = re.compile(r'\d+ issue(?:wild)? "\s*([^";\s]*)')


class Unreadable(ValueError):
    """Not robertparker's output, or not a list of names."""


@dataclass
class Reading:
    scopes: list[str] = field(default_factory=list)
    assertions: list[Assertion] = field(default_factory=list)
    uncovered_items: dict[str, set[str]] = field(default_factory=dict)
    zones: int = 0
    names: int = 0
    # How many names had each area graded, could not have it finished, or
    # had nothing for it to apply to.
    graded: dict[str, int] = field(default_factory=lambda: dict.fromkeys(AREAS, 0))
    unknown: dict[str, int] = field(default_factory=lambda: dict.fromkeys(AREAS, 0))
    not_applicable: dict[str, int] = field(default_factory=lambda: dict.fromkeys(AREAS, 0))
    without_records: int = 0


@dataclass
class Declared:
    assertions: list[Assertion] = field(default_factory=list)
    names: list[str] = field(default_factory=list)
    owned: int = 0


def key_of(name: str) -> str:
    return f"domain:{name}"


def scope_of(name: str) -> str:
    return f"domains:{name}"


def well_formed(name: str) -> str | None:
    """The name, lower case and without a trailing dot, if it is a host
    name in ASCII (an internationalised one in its `xn--` form)."""
    name = name.strip().lower().removesuffix(".")
    return name if _NAME.fullmatch(name) else None


def _names(obj: dict) -> tuple[str, str, bool]:
    """(the name, its registrable domain, whether it is that domain), in
    ASCII, from robertparker's split of it."""
    suffix, second, under = obj.get("Suffix"), obj.get("Secondary"), obj.get("Tertiary") or []
    if not isinstance(obj.get("FQDN"), str) or not isinstance(suffix, str):
        raise Unreadable("not robertparker's output (no FQDN and Suffix)")
    if not isinstance(under, list) or not all(isinstance(label, str) for label in under):
        raise Unreadable(f"{obj['FQDN']!r}: Tertiary is not a list of labels")
    if not isinstance(second, str) or not second:
        raise Unreadable(f"{obj['FQDN']!r} is a public suffix, not a name under one")
    zone = well_formed(f"{second}.{suffix}")
    name = well_formed(".".join([*under, second, suffix]))
    if not zone or not name:
        raise Unreadable(f"{obj['FQDN']!r} is not a host name")
    return name, zone, not under


def _findings(obj: dict, name: str) -> dict[str, dict[str, str]]:
    """{area: {check: its worst level, or "unknown"}}. A severity or a
    check's name this does not know is refused, not guessed at."""
    out: dict[str, dict[str, str]] = {}
    found = obj.get("Findings") or []
    if not isinstance(found, list):
        raise Unreadable(f"{name}: Findings is not a list")
    for f in found:
        if not isinstance(f, dict):
            raise Unreadable(f"{name}: a finding that is not an object")
        area, check, level = f.get("Area"), f.get("Check"), f.get("Severity")
        if area not in AREAS:
            raise Unreadable(f"{name}: a finding in an area this does not read: {area!r}")
        if not isinstance(check, str) or not _CHECK.fullmatch(check):
            raise Unreadable(f"{name}: not a check's name: {check!r}")
        if level != "unknown" and level not in LEVELS:
            raise Unreadable(f"{name}: a severity this does not read: {level!r}")
        worst = out.setdefault(area, {})
        before = worst.get(check)
        if before == "unknown" or level == "unknown":
            worst[check] = "unknown"
        elif before is None or LEVELS.index(level) < LEVELS.index(before):
            worst[check] = level
    return out


def _records(obj: dict, name: str) -> dict[str, set[str]] | None:
    """{predicate: the names}, or None where the records were not read
    whole: not asked for, or some type could not be looked up. Only
    well-formed names are kept."""
    records = obj.get("Records")
    if not isinstance(records, dict) or obj.get("RecordFailures"):
        return None
    out: dict[str, set[str]] = {pred: set() for pred in RECORD_PREDICATES}
    for rtype, values in records.items():
        if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            raise Unreadable(f"{name}: {rtype} records are not a list of text")
        if rtype in RECORDS:
            for value in values:
                # An MX record is a preference and a host; a null MX names none.
                host = well_formed(value.split()[-1]) if value.split() else None
                if host:
                    out[RECORDS[rtype]].add(host)
        elif rtype == "CAA":
            for value in values:
                m = _CAA.match(value.lower())
                if m and (host := well_formed(m.group(1))):
                    out["caa_issuer"].add(host)
        elif rtype == "TXT":
            for value in values:
                if value.lower().startswith("v=spf1"):
                    for target in _SPF.findall(value.lower()):
                        if host := well_formed(target):
                            out["spf_include"].add(host)
    return out


def read(lines: list[dict]) -> Reading:
    """robertparker's account of each name, one object to a name."""
    r = Reading()
    seen: set[str] = set()
    for obj in lines:
        if not isinstance(obj, dict):
            raise Unreadable("not robertparker's output: a line that is not an object")
        name, zone, is_zone = _names(obj)
        if name in seen:
            raise Unreadable(f"{name} is in the file twice")
        seen.add(name)
        key, scope = key_of(name), scope_of(name)
        typ = "dns_zone" if is_zone else "dns_name"
        r.scopes.append(scope)
        r.zones, r.names = r.zones + is_zone, r.names + (not is_zone)

        def say(pred, value, key=key, typ=typ, scope=scope):
            r.assertions.append(Assertion("+", key, CLASS, typ, scope, pred, False, lit(value)))

        say("fqdn", name)
        say("zone", zone)
        say("registrable", is_zone)
        blind: set[str] = set()
        findings = _findings(obj, name)
        grades = obj.get("Grades") or {}
        if not isinstance(grades, dict):
            raise Unreadable(f"{name}: Grades is not an object")
        for area in AREAS:
            applies, finding = f"{area}_applies", f"{area}_finding"
            found = findings.get(area, {})
            mine = None if is_zone else OF_THE_NAME.get(area)
            if mine is not None and not mine:
                say(applies, False)
            elif "unknown" in found.values():
                r.unknown[area] += 1
                blind.update((applies, finding))
            elif area in grades:
                r.graded[area] += 1
                say(applies, True)
                for check, level in sorted(found.items()):
                    if mine is None or check in mine:
                        say(finding, [check, level])
            elif found.get(NOTHING_TO_CHECK.get(area, "")) == "info":
                r.not_applicable[area] += 1
                say(applies, False)
            else:
                # Not asked for, or left off where another area failed.
                blind.update((applies, finding))
        records = _records(obj, name)
        if records is None:
            r.without_records += 1
            blind.update(RECORD_PREDICATES)
        else:
            for pred, hosts in records.items():
                for host in sorted(hosts):
                    say(pred, host)
        if blind:
            r.uncovered_items[key] = blind
    if not r.scopes:
        raise Unreadable("no domain in the file")
    return r


def parse(text: str) -> list[dict]:
    """robertparker's default output: one JSON object to a line."""
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError as e:
            raise Unreadable(f"line {n} is not JSON: {e.msg}") from e
    return out


def collect(
    store: Store, lines: list[dict], observed_at: datetime | None = None
) -> tuple[RunStats, Reading]:
    """`observed_at` is when robertparker looked, which its output does not
    say: the time its file was written. A file older than what was last
    read of a name in it is refused, not read over the newer."""
    reading = read(lines)
    if observed_at is not None:
        observed_at = min(observed_at, store.clock())
        seen, g = store.coverage(), store.graph(GRAPH)
        for scope in reading.scopes:
            if (g, scope) in seen and seen[g, scope][0] > observed_at:
                raise Unreadable(
                    f"written {observed_at:%Y-%m-%d %H:%M}, before what was last read of "
                    f"{scope.removeprefix('domains:')} ({seen[g, scope][0]:%Y-%m-%d %H:%M})"
                )
    stats = store.collect(
        GRAPH,
        reading.scopes,
        reading.assertions,
        observed_at=observed_at,
        uncovered_items=reading.uncovered_items,
    )
    return stats, reading


def read_declared(text: str) -> Declared:
    """The hand-kept list: a name to a line, then, optionally, the address
    of whoever owns it. `#` starts a comment. A leading `www.` is dropped,
    as robertparker drops it, so the two name one thing."""
    d = Declared()
    for n, raw in enumerate(text.splitlines(), 1):
        words = raw.split("#", 1)[0].split()
        if not words:
            continue
        name = well_formed(words[0].lower().removeprefix("www."))
        if not name:
            raise Unreadable(
                f"line {n}: not a host name in ASCII (an internationalised name goes in its "
                f"xn-- form): {words[0]!r}"
            )
        if name in d.names:
            raise Unreadable(f"line {n}: {name} is in the list twice")
        owner = words[1].lower() if len(words) > 1 else None
        if len(words) > 2 or (owner and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", owner)):
            raise Unreadable(f"line {n}: after the name comes one address, or nothing")
        d.names.append(name)
        key = key_of(name)

        def say(subject, cls, typ, pred, value, is_item=False):
            o = value if is_item else lit(value)
            d.assertions.append(Assertion("+", subject, cls, typ, DECLARED_SCOPE, pred, is_item, o))

        say(key, CLASS, "declared_domain", "fqdn", name)
        say(key, CLASS, "declared_domain", "ours", True)
        if owner:
            d.owned += 1
            person = f"domains:person:{owner}"
            say(person, "Person", "declared_owner", "verified_email", owner)
            say(key, CLASS, "declared_domain", "owned_by", person, is_item=True)
    return d


def declare(store: Store, text: str) -> tuple[RunStats, Declared]:
    declared = read_declared(text)
    # The list says whose a name is and nothing of how it is set up; and a
    # person named in it is an address, which does not say they still work
    # here (as an owner tag does not, STACK 35).
    stats = store.collect(
        DECLARED, [DECLARED_SCOPE], declared.assertions, uncovered=[*OBSERVED, "active"]
    )
    return stats, declared


def targets(store: Store) -> list[str]:
    """The names that are the company's, from the reconciled view: what
    robertparker is to be pointed at."""
    from nomos.reconcile import VIEW

    ids = [row[0] for row in store.select_items(VIEW, CLASS)]
    out: set[str] = set()
    for attrs in store.attributes(ids, ["fqdn", "ours"]).values():
        ours = {json.loads(v) for v, is_item, *_ in attrs.get("ours", []) if not is_item}
        if ours == {True}:
            out.update(json.loads(v) for v, is_item, *_ in attrs.get("fqdn", []) if not is_item)
    return sorted(out)
