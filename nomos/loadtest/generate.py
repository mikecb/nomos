"""A synthetic estate at the size in DESIGN 5.6.

At scale 1.0: 200,000 servers, 50,000 endpoints, 20,000 people and
5,000,000 cloud resources. It is made of chunks; each chunk is what one
collector run over one scope would send, as COPY text for Store.stage_text.

Everything is a pure function of (scale, chunk, epoch), so a later epoch
re-reads the same scope with a stated share of it changed.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from dataclasses import dataclass

CLOUD_PER_ACCOUNT = 5000
HOSTS_PER_FLEET = 5000
PEOPLE_PER_ORG = 2000

CLOUD_KINDS = [
    ("Workload", "vm"),
    ("Workload", "function"),
    ("Datastore", "database"),
    ("Datastore", "bucket"),
    ("Network", "subnet"),
    ("Network", "load_balancer"),
    ("Identity", "role"),
    ("Entitlement", "policy"),
]
REGIONS = [f"region-{i}" for i in range(20)]

# At epoch e > 0: one resource in CHANGE_EVERY has an attribute changed, one in
# GONE_EVERY is gone, relative to epoch 0.
CHANGE_EVERY = 50
GONE_EVERY = 200


@dataclass(frozen=True)
class Chunk:
    graph: str
    scope: str
    kind: str  # 'cloud' | 'hosts' | 'people'
    index: int


def _mix(i: int, salt: int) -> int:
    x = (i * 0x9E3779B97F4A7C15 + salt * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
    x ^= x >> 31
    x = (x * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    return x ^ (x >> 29)


class Estate:
    def __init__(self, scale: float = 1.0, alike: bool = True):
        self.scale = scale
        self.alike = alike
        self.servers = int(200_000 * scale)
        self.endpoints = int(50_000 * scale)
        self.people = max(int(20_000 * scale), 10)
        self.cloud = int(5_000_000 * scale)
        self.hosts = self.servers + self.endpoints
        # Hosts mostly alike: one image per hundred hosts. Mostly different:
        # every host its own.
        self.images = max(self.hosts // 100, 1) if alike else self.hosts
        self.groups = max(int(5000 * scale), 20)

    def chunks(self) -> list[Chunk]:
        out = []
        for a in range(-(-self.cloud // CLOUD_PER_ACCOUNT)):
            out.append(Chunk("observed/cloud", f"acct-{a}", "cloud", a))
        for f in range(-(-self.hosts // HOSTS_PER_FLEET)):
            out.append(Chunk("observed/osquery", f"fleet-{f}", "hosts", f))
        for o in range(-(-self.people // PEOPLE_PER_ORG)):
            out.append(Chunk("observed/directory", f"org-{o}", "people", o))
        return out

    # -- text for one chunk --------------------------------------------------

    def text(self, chunk: Chunk, epoch: int = 0) -> str:
        return "\n".join(getattr(self, f"_{chunk.kind}")(chunk, epoch))

    def _cloud(self, c: Chunk, epoch: int) -> Iterator[str]:
        lo = c.index * CLOUD_PER_ACCOUNT
        hi = min(lo + CLOUD_PER_ACCOUNT, self.cloud)
        span = hi - lo
        acct = f"acct:{c.index}"
        yield f"+\t{acct}\tAccount\tcloud_account\t{c.scope}\tname\tf\taccount-{c.index}"
        for i in range(lo, hi):
            h = _mix(i, 1)
            if epoch and _mix(i, 1000 + epoch) % GONE_EVERY == 0:
                continue
            cls, typ = CLOUD_KINDS[h % len(CLOUD_KINDS)]
            key = f"res:{i}"
            head = f"+\t{key}\t{cls}\t{typ}\t{c.scope}\t"
            size = (h >> 8) % 100
            if epoch and _mix(i, 2000 + epoch) % CHANGE_EVERY == 0:
                size = (size + epoch) % 100 + 100
            yield f"{head}name\tf\t{typ}-{i}"
            yield f"{head}arn\tf\tarn:cloud:{c.index}:{typ}/{i:09d}"
            yield f"{head}region\tf\t{REGIONS[(h >> 16) % 20]}"
            yield f"{head}created\tf\t2026-{1 + (h >> 20) % 12:02d}-{1 + (h >> 24) % 28:02d}"
            yield f"{head}encrypted\tf\t{'true' if (h >> 28) % 10 else 'false'}"
            yield f"{head}public\tf\t{'false' if (h >> 32) % 25 else 'true'}"
            yield f"{head}tag_env\tf\t{('prod', 'stage', 'dev')[(h >> 36) % 3]}"
            yield f"{head}tag_team\tf\tteam-{(h >> 40) % 500}"
            yield f"{head}size\tf\t{size}"
            yield f"{head}part_of\tt\t{acct}"
            yield f"{head}connects_to\tt\tres:{lo + (h >> 44) % span}"
            yield f"{head}connects_to\tt\tres:{lo + (h >> 48) % span}"
            yield f"{head}can_access\tt\tres:{lo + (h >> 52) % span}"

    def image_of(self, host: int) -> int:
        return host % self.images if self.alike else host

    def _hosts(self, c: Chunk, epoch: int) -> Iterator[str]:
        lo = c.index * HOSTS_PER_FLEET
        hi = min(lo + HOSTS_PER_FLEET, self.hosts)
        for i in range(lo, hi):
            h = _mix(i, 2)
            server = i < self.servers
            key = f"host:{i}"
            head = f"+\t{key}\tHost\t{'server' if server else 'endpoint'}\t{c.scope}\t"
            img = self.image_of(i)
            if epoch and _mix(i, 3000 + epoch) % CHANGE_EVERY == 0:
                img = self.images + i  # drifted from its image: a profile of its own
            yield f"{head}hostname\tf\thost-{i}.example.internal"
            yield f"{head}serial\tf\tSN{h % 10**12:012d}"
            yield f"{head}uuid\tf\t{h:016x}-{_mix(i, 3):016x}"
            yield f"{head}os\tf\t{('ubuntu', 'debian', 'rhel', 'windows', 'macos')[h % 5]}"
            yield f"{head}os_version\tf\t{(h >> 4) % 30}"
            yield f"{head}kernel\tf\t6.{(h >> 10) % 50}"
            yield f"{head}cpu_count\tf\t{2 ** ((h >> 16) % 6)}"
            yield f"{head}memory_gb\tf\t{2 ** ((h >> 20) % 8)}"
            yield f"{head}disk_encrypted\tf\t{'true' if (h >> 24) % 20 else 'false'}"
            yield f"{head}firewall\tf\t{'on' if (h >> 28) % 15 else 'off'}"
            for k in range(15):
                yield f"{head}setting_{k}\tf\t{(h >> (k * 3)) % 4}"
            for kind in ("software", "hardening", "services"):
                yield f"{head}has_profile_{kind}\tf\t{profile_hash(kind, img)}"
            if server:
                if self.cloud:
                    yield f"{head}runs_on\tt\tres:{h % self.cloud}"
            else:
                yield f"{head}in_custody_of\tt\tper:{h % self.people}"

    def _people(self, c: Chunk, epoch: int) -> Iterator[str]:
        lo = c.index * PEOPLE_PER_ORG
        hi = min(lo + PEOPLE_PER_ORG, self.people)
        for i in range(lo, hi):
            h = _mix(i, 4)
            key = f"per:{i}"
            head = f"+\t{key}\tPerson\tperson\t{c.scope}\t"
            yield f"{head}email\tf\tperson{i}@example.com"
            yield f"{head}team\tf\tteam-{h % 500}"
            yield f"{head}active\tf\t{'true' if (h >> 12) % 40 else 'false'}"
            yield f"{head}manager\tt\tper:{lo + (h >> 16) % (hi - lo)}"
            for d, directory in enumerate(("workspace", "okta", "entra")):
                akey = f"acct:{directory}:{i}"
                ahead = f"+\t{akey}\tIdentity\t{directory}_user\t{c.scope}\t"
                yield f"{ahead}login\tf\tperson{i}@{directory}.example.com"
                yield f"{ahead}mfa\tf\t{'true' if (h >> (20 + d)) % 12 else 'false'}"
                yield f"{ahead}status\tf\tactive"
                yield f"{ahead}belongs_to\tt\t{key}"
                for m in range(30):
                    grp = _mix(i * 97 + m, 5 + d) % self.groups
                    if epoch and _mix(i * 97 + m, 4000 + epoch) % CHANGE_EVERY == 0:
                        grp = (grp + 1) % self.groups
                    yield f"{ahead}member_of\tt\tgroup:{directory}:{grp}"

    # -- profiles ------------------------------------------------------------

    def profile_members(self, kind: str, image: int) -> list[tuple[str, str]]:
        n = {"software": 400, "hardening": 60, "services": 25}[kind]
        pred = {"software": "package", "hardening": "setting", "services": "listens"}[kind]
        out = []
        for k in range(n):
            # Most of a set is common to every image; a tenth varies by image.
            pick = _mix(image, 10 + k) % 5 if k % 10 == 0 else 0
            out.append((pred, f"{kind}-{k}:{pick}"))
        return out


def profile_hash(kind: str, image: int) -> str:
    return hashlib.blake2b(f"{kind}:{image}".encode(), digest_size=10).hexdigest()
