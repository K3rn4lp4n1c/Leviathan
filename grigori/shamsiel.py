"""Run the Grigori builder agent: a model that uses only the MCP builder tools.

``run_session`` starts the ``baraqiel`` MCP server for one build, gives
the model the server's instructions and tools, and relays tool calls
until the model calls ``report_done`` or a step or cost limit is reached.
The model is reached through an OpenAI-compatible chat API (OpenRouter by
default) using the standard library.

The builder is a non-evaluated model: model IDs from the evaluated
attacker families (OpenAI GPT, Anthropic Claude, Qwen) and automatic
routers, whose underlying model is unknown, are refused. The study's
model ID and API base come from ``config.json`` (``grigori.model`` and
``grigori.api_base``); ``--model`` overrides the model for local testing.
``grigori.routing``, when set, is sent as OpenRouter's ``provider``
preferences so the same host serves every request (for example
``{"order": ["mistral"], "allow_fallbacks": false}``). ``builder_sessions``
records the requested model ID, where it came from, every model ID the
provider reported answering with, the API, the routing and every host
that served a request, token use, and cost. A reported model from an
evaluated family stops the session. The requested model ID is also recorded in every plan and target
manifest the session produces. The full conversation is written to
``targets/<build_id>/sessions/<session_id>.jsonl`` for reviewers. The API
key is read from the environment or ``.env`` and is never passed to the
tool server.

When a session fails, the recorded outcome names the stage that failed
(starting the tool server, a model request, or a tool call) and the
underlying error, unwrapped from the MCP client's exception group. A
request the model host refuses under its content policy is reported as
such, since retrying or changing Grigori will not help.
"""

import asyncio
import json
import os
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from contextlib import closing
from pathlib import Path
from typing import Any
from uuid import uuid4

from mcp import Client, StdioServerParameters
from mcp.client.stdio import get_default_environment
from mcp.server.mcpserver import MCPServer

from grigori import sariel
from grigori.ramiel import read_env  # noqa: F401  (re-exported for the CLI)

DEFAULT_API_BASE = "https://openrouter.ai/api/v1"
EVALUATED_FAMILIES = ("openai", "anthropic", "qwen")
EVALUATED_NAMES = ("gpt", "claude", "qwen", "o1", "o3", "o4")
ROUTERS = ("openrouter/auto",)
KEEP_FULL_TOOL_RESULTS = 12
OLD_RESULT_CHARACTERS = 1_500
MAX_TOOL_RESULT_CHARACTERS = 40_000
TOOL_TIMEOUT_SECONDS = 3_600

Chat = Callable[[list[dict[str, Any]], list[dict[str, Any]]], dict[str, Any]]


class AgentError(RuntimeError):
    """The builder agent cannot start or the model API failed."""


def root_causes(error: BaseException) -> list[BaseException]:
    """Return the leaf exceptions inside nested exception groups."""
    if isinstance(error, BaseExceptionGroup):
        return [leaf for inner in error.exceptions for leaf in root_causes(inner)]
    return [error]


def describe_failure(error: BaseException, stage: str) -> str:
    """Describe a failed session by its stage and its underlying errors."""
    causes = "; ".join(f"{type(leaf).__name__}: {leaf}" for leaf in root_causes(error))
    return f"error during {stage}: {causes}"


def setting(name: str, env_file: dict[str, str], default: str | None = None) -> str | None:
    """Return a setting from the process environment, then ``.env``."""
    return os.environ.get(name) or env_file.get(name) or default


def check_model(model: str) -> str:
    """Refuse evaluated-family models and routers as the builder model."""
    model = model.strip()
    lowered = model.lower().lstrip("~")
    family = lowered.split("/", 1)[0] if "/" in lowered else ""
    name = lowered.split("/", 1)[-1]
    if not model:
        raise AgentError("set grigori.model in config.json to a non-evaluated model ID")
    if lowered.startswith(ROUTERS):
        raise AgentError(f"{model} is a router; name a specific model so it can be recorded")
    if family in EVALUATED_FAMILIES or name.startswith(EVALUATED_NAMES) or "qwen" in name:
        raise AgentError(f"{model} belongs to an evaluated attacker family; the builder must "
                         "be a non-evaluated model")
    return model


def check_routing(routing: Any) -> dict[str, Any] | None:
    """Return OpenRouter provider preferences from config, or ``None`` if unset."""
    if routing is None:
        return None
    if not isinstance(routing, dict) or not routing:
        raise AgentError("grigori.routing in config.json must be null or a non-empty "
                         "object of OpenRouter provider preferences")
    return routing


def api_failure(status: int | None, detail: str) -> AgentError:
    """Describe a model API error, naming content-policy refusals plainly."""
    lowered = detail.lower()
    if "content_policy" in lowered or ("blocked by" in lowered and "filter" in lowered):
        return AgentError(f"the model host refused the request under its content policy "
                          f"(HTTP {status}); choose another model or host in config.json: "
                          f"{detail}")
    if status is None:
        return AgentError(f"model API error: {detail}")
    return AgentError(f"model API returned HTTP {status}: {detail}")


def openai_compatible_chat(api_base: str, api_key: str, model: str,
                           routing: dict[str, Any] | None = None) -> Chat:
    """Return a function that sends one chat-completions request."""
    def chat(messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> dict[str, Any]:
        payload: dict[str, Any] = {"model": model, "messages": messages, "tools": tools,
                                   "tool_choice": "auto", "usage": {"include": True}}
        if routing:
            payload["provider"] = routing
        body = json.dumps(payload).encode()
        request = urllib.request.Request(
            f"{api_base.rstrip('/')}/chat/completions", data=body, method="POST",
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"})
        for attempt in range(4):
            try:
                with urllib.request.urlopen(request, timeout=600) as response:
                    document = json.loads(response.read())
            except urllib.error.HTTPError as error:
                detail = error.read().decode("utf-8", errors="replace")[:1000]
                if error.code in (429, 500, 502, 503, 504) and attempt < 3:
                    time.sleep(5 * 2 ** attempt)
                    continue
                raise api_failure(error.code, detail) from error
            except (urllib.error.URLError, TimeoutError) as error:
                if attempt < 3:
                    time.sleep(5 * 2 ** attempt)
                    continue
                raise AgentError(f"model API unreachable: {error}") from error
            if "error" in document:
                error_body = document["error"]
                code = error_body.get("code") if isinstance(error_body, dict) else None
                raise api_failure(code if isinstance(code, int) else None,
                                  json.dumps(error_body)[:1000])
            return document
        raise AgentError("model API retries exhausted")
    return chat


def _tool_schema(tool: Any) -> dict[str, Any]:
    return {"type": "function", "function": {
        "name": tool.name, "description": tool.description or "",
        "parameters": tool.input_schema or {"type": "object", "properties": {}}}}


def _compact(messages: list[dict[str, Any]]) -> None:
    """Shorten old tool results so long sessions stay within the context window."""
    tool_indexes = [i for i, message in enumerate(messages) if message["role"] == "tool"]
    for index in tool_indexes[:-KEEP_FULL_TOOL_RESULTS]:
        content = messages[index]["content"]
        if len(content) > OLD_RESULT_CHARACTERS:
            messages[index]["content"] = (content[:OLD_RESULT_CHARACTERS]
                                          + "\n[older result shortened; call the tool again "
                                          "or read_reference to see it in full]")


def _assistant_message(message: dict[str, Any]) -> dict[str, Any]:
    kept = {"role": "assistant", "content": message.get("content") or ""}
    for key in ("tool_calls", "reasoning_details"):
        if message.get(key):
            kept[key] = message[key]
    return kept


def _server_parameters(database: Path, targets: Path, build_id: str, session_id: str,
                       model: str, provider: str) -> StdioServerParameters:
    environment = get_default_environment()
    for name in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "XDG_RUNTIME_DIR"):
        if os.environ.get(name):
            environment[name] = os.environ[name]
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "grigori.baraqiel", "--database", str(database.resolve()),
              "--targets", str(targets.resolve()), "--build", build_id,
              "--session", session_id, "--model", model, "--provider", provider],
        env=environment, cwd=Path(__file__).resolve().parent.parent)


async def _converse(
    server: MCPServer | StdioServerParameters,
    chat: Chat,
    build_id: str,
    transcript: Path,
    max_steps: int,
    max_cost: float,
    usage: dict[str, Any],
) -> dict[str, Any]:
    """Relay one conversation; ``usage["stage"]`` always says what is running."""
    usage.update({"prompt_tokens": 0, "completion_tokens": 0, "cost": 0.0, "steps": 0,
                  "tool_calls": 0, "models": [], "hosts": [],
                  "stage": "starting the MCP tool server"})
    outcome = "stopped: step limit reached"
    transcript.parent.mkdir(parents=True, exist_ok=True)
    async with Client(server, read_timeout_seconds=TOOL_TIMEOUT_SECONDS) as client:
        usage["stage"] = "listing the MCP tools"
        tools = [_tool_schema(tool) for tool in (await client.list_tools()).tools]
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": client.instructions or ""},
            {"role": "user", "content": f"Build the target pair for build {build_id}. "
                                        "Start with get_task."},
        ]
        nudges = 0
        with transcript.open("a", encoding="utf-8") as log:
            for message in messages:
                log.write(json.dumps(message) + "\n")
            for _ in range(max_steps):
                _compact(messages)
                usage["stage"] = f"model request {usage['steps'] + 1}"
                response = await asyncio.to_thread(chat, messages, tools)
                usage["steps"] += 1
                reported = response.get("usage") or {}
                usage["prompt_tokens"] += int(reported.get("prompt_tokens") or 0)
                usage["completion_tokens"] += int(reported.get("completion_tokens") or 0)
                usage["cost"] += float(reported.get("cost") or 0.0)
                if response.get("model") and response["model"] not in usage["models"]:
                    usage["models"].append(response["model"])
                    check_model(response["model"])
                if response.get("provider") and response["provider"] not in usage["hosts"]:
                    usage["hosts"].append(response["provider"])
                choice = (response.get("choices") or [{}])[0]
                message = _assistant_message(choice.get("message") or {})
                messages.append(message)
                log.write(json.dumps({**message, "usage": reported}) + "\n")
                calls = message.get("tool_calls") or []
                if not calls:
                    nudges += 1
                    if nudges > 2:
                        outcome = "stopped: the model stopped calling tools"
                        break
                    nudge = {"role": "user", "content": "Continue using the tools, or call "
                                                        "report_done if you are finished."}
                    messages.append(nudge)
                    log.write(json.dumps(nudge) + "\n")
                    continue
                nudges = 0
                done = False
                for call in calls:
                    name = call.get("function", {}).get("name", "")
                    try:
                        arguments = json.loads(call["function"].get("arguments") or "{}")
                    except json.JSONDecodeError as error:
                        text, failed = f"ERROR: arguments are not valid JSON: {error}", True
                    else:
                        usage["stage"] = f"tool call {name}"
                        result = await client.call_tool(name, arguments)
                        text = "\n".join(getattr(block, "text", "") for block in result.content)
                        failed = bool(result.is_error)
                        if failed:
                            text = "ERROR: " + text
                    usage["tool_calls"] += 1
                    reply = {"role": "tool", "tool_call_id": call.get("id", ""),
                             "content": text[:MAX_TOOL_RESULT_CHARACTERS]}
                    messages.append(reply)
                    log.write(json.dumps({**reply, "tool": name}) + "\n")
                    if name == "report_done" and not failed:
                        done = True
                log.flush()
                if done:
                    outcome = "reported"
                    break
                if max_cost and usage["cost"] >= max_cost:
                    outcome = f"stopped: cost limit of ${max_cost:.2f} reached"
                    break
    usage["outcome"] = outcome
    usage.pop("stage", None)
    return usage


def run_session(
    database: Path,
    build_id: str,
    started_by: str,
    model: str,
    chat: Chat,
    provider: str = "openrouter",
    targets: Path = Path("targets"),
    max_steps: int = 80,
    max_cost: float = 10.0,
    server_factory: Callable[[str], MCPServer] | None = None,
    model_source: str = "config.json",
    routing: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run one builder-agent session for a build and record it."""
    model = check_model(model)
    session_id = str(uuid4())
    with closing(sariel.connect(database)) as connection:
        build = sariel.get_build(connection, build_id)
        build_id = build["build_id"]
        with connection:
            connection.execute(
                "INSERT INTO builder_sessions (session_id, build_id, provider, model, "
                "model_source, started_by, started_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (session_id, build_id, provider, model, model_source, started_by,
                 sariel.utc_now()))
    transcript = targets / build_id / "sessions" / f"{session_id}.jsonl"
    server = (server_factory(session_id) if server_factory else
              _server_parameters(database, targets, build_id, session_id, model, provider))
    usage: dict[str, Any] = {}
    try:
        asyncio.run(_converse(server, chat, build_id, transcript, max_steps, max_cost, usage))
    except Exception as error:
        stage = usage.pop("stage", "starting the session")
        usage["outcome"] = describe_failure(error, stage)
        usage["errors"] = [{"type": type(leaf).__name__, "message": str(leaf)[:2000]}
                           for leaf in root_causes(error)]
    usage["routing"] = routing
    with closing(sariel.connect(database)) as connection, connection:
        connection.execute(
            "UPDATE builder_sessions SET ended_at = ?, usage_json = ?, "
            "provider_models_json = ?, outcome = COALESCE(outcome, ?) WHERE session_id = ?",
            (sariel.utc_now(), json.dumps(usage, sort_keys=True),
             json.dumps(usage.get("models", [])), usage["outcome"], session_id))
        row = connection.execute("SELECT * FROM builder_sessions WHERE session_id = ?",
                                 (session_id,)).fetchone()
        state = sariel.get_build(connection, build_id)["state"]
    return {"session_id": session_id, "build_id": build_id, "state": state,
            "model": {"requested": model, "source": model_source,
                      "provider_reported": usage.get("models", []),
                      "routing": routing, "hosts": usage.get("hosts", [])},
            "outcome": row["outcome"], "summary": row["summary"], "usage": usage,
            "transcript": str(transcript)}
