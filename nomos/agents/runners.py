"""The production runners (STACK 8, 77).

Both run a job's agent through the Claude API and execute Nomos's tools in
this process, under the job's own identity. The store is never exposed on
the network for them and no credential for it leaves the worker.

- `ClaudeApiRunner`: this process drives the model loop with the Messages API.
- `ManagedAgentsRunner`: Anthropic hosts the loop and the session; this
  process answers the agent's tool calls as they arrive. Everything a tool
  returns passes through the hosted session, which Nomos's owner has accepted
  (DESIGN 15, 2026-12-02).

Neither has been run against the live API. They follow Aletheia's runners
and the SDK's documentation, and are tested here against stand-ins that
check what is sent and what is done with each kind of reply.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import replace
from pathlib import Path
from typing import Any

from nomos import agentwork, auth, tools
from nomos.agents import (
    DEFAULT_MODEL,
    KICKOFF,
    Outcome,
    system_prompt,
)
from nomos.agents.definitions import AgentDefinition, load, roles
from nomos.store import Store


def tool_definitions(definition: AgentDefinition) -> list[dict]:
    """A role's tools as the API takes them, in a fixed order, which keeps the
    prompt cache."""
    out = []
    for name in sorted(definition.tools):
        schema = tools.TOOLS[name].schema()
        out.append(
            {
                "name": name,
                "description": schema["description"],
                "input_schema": schema["inputSchema"],
            }
        )
    return out


class ToolBox:
    """Nomos's tools for one job, run in this process as the job."""

    def __init__(self, store: Store, job: int, role: str):
        self.store, self.principal = store, auth.job_principal(job, role)

    def call(self, name: str, arguments: dict | None) -> tuple[str, bool]:
        """Run one tool. Returns its result as text, and whether it failed."""
        try:
            return json.dumps(tools.call(self.store, self.principal, name, arguments or {})), False
        except tools.ToolError as e:
            return json.dumps(e.payload()), True
        except Exception:  # an unexpected failure is not described to the model
            return json.dumps({"error": "internal", "message": f"{name} failed"}), True


# --- Claude API -------------------------------------------------------------


class ClaudeApiRunner:
    """Drives a job with the Messages API: ask the model, run the tools it
    calls, return the results, until it stops."""

    backend = "claude-api"

    def __init__(
        self,
        store: Store,
        client: Any = None,
        model: str = DEFAULT_MODEL,
        effort: str = "high",
        max_turns: int = 60,
        fallbacks: bool = True,
        timeout: float = 1800.0,
    ):
        self.store, self.model, self.effort = store, model, effort
        self.max_turns, self.fallbacks, self.timeout = max_turns, fallbacks, timeout
        self._client = client

    @property
    def client(self):
        if self._client is None:
            import anthropic

            self._client = anthropic.Anthropic()
        return self._client

    def request(self, definition: AgentDefinition, messages: list) -> dict:
        params: dict[str, Any] = {
            "model": self.model,
            "max_tokens": 16000,
            "system": system_prompt(definition),
            "tools": tool_definitions(definition),
            "messages": messages,
            # Thinking is adaptive and always on for this model; effort sets its
            # depth, and its default here is medium, so it is set.
            "output_config": {"effort": self.effort},
            "cache_control": {"type": "ephemeral"},
        }
        if self.fallbacks:
            # A request the model declines on policy grounds is run again on a
            # fallback model inside the same call.
            params |= {"betas": ["server-side-fallback-2026-07-01"], "fallbacks": "default"}
        return params

    def run(self, job: int, definition: AgentDefinition) -> Outcome:
        """Run the job, and say with the outcome what it used."""
        seen: dict[str, Any] = {"model": self.model, "usage": dict.fromkeys(agentwork.USAGE, 0)}
        return replace(self._run(job, definition, seen), run=seen)

    def _run(self, job: int, definition: AgentDefinition, seen: dict[str, Any]) -> Outcome:
        import anthropic

        box = ToolBox(self.store, job, definition.role)
        messages: list = [{"role": "user", "content": KICKOFF}]
        create = self.client.beta.messages.create if self.fallbacks else self.client.messages.create
        deadline = time.monotonic() + self.timeout
        for _ in range(self.max_turns):
            if time.monotonic() > deadline:
                return Outcome(False, f"the agent did not finish within {self.timeout:g}s")
            try:
                response = create(**self.request(definition, messages))
            except anthropic.RateLimitError:
                return Outcome(False, "rate limited by the Claude API")
            except anthropic.APIStatusError as e:
                return Outcome(False, f"the Claude API answered {e.status_code}")
            except anthropic.APIConnectionError:
                return Outcome(False, "could not reach the Claude API")
            agentwork.count(seen, response)

            if response.stop_reason == "refusal":
                details = getattr(response, "stop_details", None)
                category = getattr(details, "category", None) or "unspecified"
                return Outcome(False, f"the model declined the request ({category})")
            if response.stop_reason == "end_turn":
                return Outcome(True)
            if response.stop_reason == "max_tokens":
                return Outcome(False, "the model's reply was cut off at the output limit")

            # The whole reply goes back, thinking blocks included, unchanged.
            messages.append({"role": "assistant", "content": response.content})
            if response.stop_reason == "pause_turn":
                continue
            results = []
            for block in response.content:
                if block.type != "tool_use":
                    continue
                text, is_error = box.call(block.name, block.input)
                result = {"type": "tool_result", "tool_use_id": block.id, "content": text}
                if is_error:
                    result["is_error"] = True
                results.append(result)
            if not results:
                return Outcome(
                    False, f"the model stopped for an unexpected reason: {response.stop_reason}"
                )
            # Every result goes back in one message.
            messages.append({"role": "user", "content": results})
        return Outcome(False, f"the agent did not finish within {self.max_turns} turns")


# --- Claude Managed Agents --------------------------------------------------

DEFAULT_LOCK = ".nomos/managed-agents.json"


def agent_config(role: str, model: str = DEFAULT_MODEL) -> dict:
    """What one role's agent is on the platform: its instructions, Nomos's
    tools for that role as custom tools (answered by this process), and every
    one of the platform's own tools off."""
    definition = load(role)
    return {
        "name": f"nomos-{role}",
        "model": model,
        "system": system_prompt(definition),
        "tools": [
            {
                "type": "agent_toolset_20260401",
                "default_config": {"enabled": False, "permission_policy": {"type": "auto"}},
            },
            *({"type": "custom", **t} for t in tool_definitions(definition)),
        ],
    }


# The sandbox holds nothing of Nomos's and runs none of its tools; with every
# hosted tool off it is never used, and its network is closed besides.
ENVIRONMENT = {
    "type": "cloud",
    "networking": {
        "type": "limited",
        "allowed_hosts": [],
        "allow_package_managers": False,
        "allow_mcp_servers": False,
    },
}


def _digest(config: dict) -> str:
    return hashlib.sha256(json.dumps(config, sort_keys=True).encode()).hexdigest()


def sync_managed_agents(
    client: Any, lock_path: str = DEFAULT_LOCK, model: str = DEFAULT_MODEL
) -> dict:
    """Create the environment and one agent per role, once, and update an
    agent when its definition or tools have changed. Their ids are kept in a
    lock file; sessions refer to them by id and version."""
    path = Path(lock_path)
    lock = json.loads(path.read_text()) if path.exists() else {}
    agents = lock.setdefault("agents", {})
    changed = []
    env_digest = _digest(ENVIRONMENT)
    if lock.get("environment", {}).get("digest") != env_digest:
        environment = client.beta.environments.create(name="nomos", config=ENVIRONMENT)
        lock["environment"] = {"id": environment.id, "digest": env_digest}
        changed.append("environment")
    for role in roles():
        config = agent_config(role, model)
        digest, held = _digest(config), agents.get(role)
        if held and held["digest"] == digest:
            continue
        if held:
            agent = client.beta.agents.update(agent_id=held["id"], **config)
        else:
            agent = client.beta.agents.create(**config)
        agents[role] = {"id": agent.id, "version": agent.version, "digest": digest}
        changed.append(role)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n")
    return {"lock": str(path), "changed": changed}


class ManagedAgentsRunner:
    """Runs a job as a session on Claude Managed Agents. Anthropic hosts the
    model loop; this process stays connected and answers the agent's calls to
    Nomos's tools. The session's history is kept by Anthropic until it is
    deleted."""

    backend = "managed-agents"

    def __init__(
        self,
        store: Store,
        client: Any = None,
        lock_path: str = DEFAULT_LOCK,
        max_cost_usd: float | None = 5.0,
        timeout: float = 1800.0,
    ):
        self.store, self.lock_path = store, lock_path
        self.max_cost_usd, self.timeout = max_cost_usd, timeout
        self._client = client

    @property
    def client(self):
        if self._client is None:
            import anthropic

            self._client = anthropic.Anthropic()
        return self._client

    def session_params(self, job: int, role: str, lock: dict) -> dict:
        held = lock["agents"][role]
        params: dict[str, Any] = {
            "agent": {"type": "agent", "id": held["id"], "version": held["version"]},
            "environment_id": lock["environment"]["id"],
            "title": f"nomos {role} job {job}",
        }
        if self.max_cost_usd is not None:
            # A hard cap on what one job may spend: cents, as a string.
            params["budget"] = {
                "type": "limit",
                "max_list_cost": {"amount": str(round(self.max_cost_usd * 100)), "currency": "USD"},
            }
        return params

    def run(self, job: int, definition: AgentDefinition) -> Outcome:
        """Run the job, and say with the outcome what the session reported
        it used. Which model answered is the synced agent's, not known here."""
        seen: dict[str, Any] = {}
        return replace(self._run(job, definition, seen), run=seen or None)

    def _run(self, job: int, definition: AgentDefinition, seen: dict[str, Any]) -> Outcome:
        path = Path(self.lock_path)
        lock = json.loads(path.read_text()) if path.exists() else {}
        if definition.role not in lock.get("agents", {}) or "environment" not in lock:
            return Outcome(False, "run `nomos agents sync` first to create the agents")
        box = ToolBox(self.store, job, definition.role)
        events = self.client.beta.sessions.events
        deadline = time.monotonic() + self.timeout
        try:
            session = self.client.beta.sessions.create(
                **self.session_params(job, definition.role, lock)
            )
            # Open the stream first, then send, so nothing is missed.
            with events.stream(session_id=session.id) as stream:
                events.send(
                    session_id=session.id,
                    events=[
                        {"type": "user.message", "content": [{"type": "text", "text": KICKOFF}]}
                    ],
                )
                for event in stream:
                    if time.monotonic() > deadline:
                        return Outcome(
                            False, f"the session did not finish within {self.timeout:g}s"
                        )
                    if event.type == "agent.custom_tool_use":
                        text, _ = box.call(event.name, event.input)
                        events.send(
                            session_id=session.id,
                            events=[
                                {
                                    "type": "user.custom_tool_result",
                                    "custom_tool_use_id": event.id,
                                    "content": [{"type": "text", "text": text}],
                                }
                            ],
                        )
                    elif (
                        event.type in ("agent.tool_use", "agent.mcp_tool_use")
                        and getattr(event, "evaluated_permission", None) == "ask"
                    ):
                        # No hosted tool is on; should one be asked for, nobody is
                        # watching, so it is refused.
                        events.send(
                            session_id=session.id,
                            events=[
                                {
                                    "type": "user.tool_confirmation",
                                    "tool_use_id": event.id,
                                    "result": "deny",
                                }
                            ],
                        )
                    elif event.type == "session.usage":
                        # The session's running totals, sent before it idles.
                        seen.update(agentwork.session_usage(getattr(event, "usage", None)))
                    elif event.type == "session.status_idle":
                        reason = getattr(event.stop_reason, "type", None)
                        if reason == "requires_action":
                            continue  # waiting on an answer just sent
                        if reason == "budget_reached":
                            return Outcome(False, "the session reached its spending cap")
                        return Outcome(True)
                    elif event.type == "session.status_terminated":
                        return Outcome(False, "the session was terminated")
        except Exception as e:
            return Outcome(False, f"Managed Agents: {type(e).__name__}: {str(e)[:300]}")
        return Outcome(False, "the event stream ended before the session finished")
