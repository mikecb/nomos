"""Agent definitions: version-controlled files, one a role (STACK 8).

Each names its role, the tools it holds and what it is told. None names a
backend. The tools a role holds are fixed here, before the agent reads
anything, and enforced by the tool interface, not the model (DESIGN 10.4).
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import cache
from importlib import resources

# TOOLS 4: no platform agent holds a Decide or a Draft.
HELD_TIERS = {"Read", "Write", "Job"}


@dataclass(frozen=True)
class AgentDefinition:
    role: str
    instructions: str
    tools: tuple[str, ...]


def roles() -> tuple[str, ...]:
    return tuple(
        sorted(
            f.name.removesuffix(".md")
            for f in resources.files(__package__).iterdir()
            if f.name.endswith(".md")
        )
    )


@cache
def load(role: str) -> AgentDefinition:
    from nomos import tools

    if role not in roles():
        raise ValueError(f"no agent definition for the role {role!r}")
    text = resources.files(__package__).joinpath(f"{role}.md").read_text()
    _, header, body = text.split("---", 2)
    fields = dict(
        (k.strip(), v.strip()) for k, v in (ln.split(":", 1) for ln in header.strip().splitlines())
    )
    if fields.get("role") != role:
        raise ValueError(f"{role}.md names the role {fields.get('role')!r}")
    held = tuple(t.strip() for t in fields.get("tools", "").strip("[]").split(",") if t.strip())
    for name in held:
        t = tools.TOOLS.get(name)
        if t is None:
            raise ValueError(f"{role}.md: no tool {name}")
        if t.tier not in HELD_TIERS:
            raise ValueError(f"{role}.md: a platform agent may not hold {name}, a {t.tier}")
    for needed in ("get_job", "complete_job"):
        if needed not in held:
            raise ValueError(f"{role}.md: every role holds {needed}")
    return AgentDefinition(role=role, instructions=body.strip(), tools=held)


def tools_for(role: str | None) -> frozenset[str]:
    """The tools a role holds; none for a role with no definition."""
    try:
        return frozenset(load(role).tools) if role else frozenset()
    except ValueError:
        return frozenset()
