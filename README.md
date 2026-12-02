# Nomos

The record of what a company actually has and how it is configured, set
beside what it is supposed to have, with every difference reported as a
finding. One of three siblings with
[Pallas](https://github.com/mikecb/pallas) (what is expected) and
[Aletheia](https://github.com/mikecb/aletheia) (what it costs).

- [DESIGN.md](DESIGN.md): what it is and why.
- [STACK.md](STACK.md): how it is built, and the load test behind the choices.
- [FEEDS.md](FEEDS.md): what it publishes to its siblings.
- [TOOLS.md](TOOLS.md): the tool interface agents use.

## State

Phase 1 has started. What exists:

- `nomos/store`: the fact store. Temporal quads in PostgreSQL with two
  clocks, collector runs (full and differential), leads, shared profiles,
  and reads as of a past instant.
- `nomos/projection.py`: current relationships as arrays, with reach
  queries.
- `nomos/loadtest`: a synthetic estate at the design size and the
  measurements in STACK 13.

A first run at full design size is written up in STACK 13.4, with the raw
results in `docs/loadtest/`.

Not yet: the reconciler and identity, collectors, norms and evaluation,
findings, feeds, tools, agents, the actuator.

## Running it

```bash
sudo scripts/dev-db.sh        # a local PostgreSQL with the three databases
uv sync
export NOMOS_TEST_DATABASE_URL=postgresql://nomos:nomos@localhost/nomos_test
uv run pytest -q
```

The load test, at one hundredth of full size:

```bash
export NOMOS_LOAD_DATABASE_URL=postgresql://nomos:nomos@localhost/nomos_load
uv run python -m nomos.loadtest.run --scale 0.01 --variant alike
```

`--variant different` gives every host its own configuration; `--opa PATH`
adds the rule-engine benchmark.

The history test replays simulated change and checks reads of the past:

```bash
uv run python -m nomos.loadtest.history --scale 0.01 --days 60
```

## Notice

Nomos's rules may refer to recommendations in the CIS Benchmarks™ by
benchmark name, version and number. CIS Benchmarks is a trademark of the
Center for Internet Security, Inc. This repository contains no CIS content.
Nomos is an independent project and has not been authorized, sponsored or
otherwise approved by CIS.
