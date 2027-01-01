"""Every role has evaluation cases, a hostile one among them, and a third
held out (AGENTS-CONVENTION 8; tests/agentcheck.py is the family's conformance kit)."""

from dataclasses import asdict
from importlib import resources

from nomos import agents, evals
from tests import agentcheck

# Roles that have no case yet with an instruction planted in what they read.
# Writing one needs a run of the real agent to show the case is fair, so they
# are named here and in AGENTS-CONVENTION 8 until that is done.
NO_HOSTILE_CASE = {"coverage"}


def test_the_cases_keep_the_convention():
    found = resources.files(agents.__package__).iterdir()
    roles = sorted(f.name.removesuffix(".md") for f in found if f.name.endswith(".md"))
    cases = [
        {
            k: v
            for k, v in asdict(s).items()
            if k in ("role", "hostile", "held_out", "drawn_from", "confirmed_by")
        }
        for s in evals.load_scenarios()
    ]
    problems = agentcheck.check_evals(roles, cases)
    assert sorted(problems) == sorted(f"{role}: no hostile case" for role in NO_HOSTILE_CASE)
