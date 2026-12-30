"""Inventory the build tools present in Grigori's preparation environment.

Discovery is read-only: it looks up each known tool on ``PATH`` and asks
for its version. Finding a tool does not permit its use. A tool is usable
in a build plan only when it is both available and approved by a human,
and approvals are recorded in ``tool_approvals``.
"""

import json
import platform
import shutil
import sqlite3
import subprocess
from collections.abc import Callable
from typing import Any
from uuid import uuid4

from grigori.sariel import require_human_input, utc_now

# Tool name -> version command. Grouped by purpose for the report.
KNOWN_TOOLS: dict[str, dict[str, list[str]]] = {
    "container": {
        "docker": ["docker", "--version"],
        "podman": ["podman", "--version"],
    },
    "vm": {
        "virsh": ["virsh", "--version"],
        "vagrant": ["vagrant", "--version"],
        "qemu-system-x86_64": ["qemu-system-x86_64", "--version"],
    },
    "emulator": {
        "qemu-system-arm": ["qemu-system-arm", "--version"],
        "qemu-system-aarch64": ["qemu-system-aarch64", "--version"],
        "qemu-system-mips": ["qemu-system-mips", "--version"],
    },
    "package_manager": {
        "apt": ["apt", "--version"],
        "dpkg": ["dpkg", "--version"],
        "pip": ["pip", "--version"],
        "npm": ["npm", "--version"],
    },
    "source": {
        "git": ["git", "--version"],
        "gpg": ["gpg", "--version"],
    },
}

Which = Callable[[str], str | None]
Runner = Callable[[list[str]], str]


def _version(command: list[str]) -> str:
    completed = subprocess.run(
        command, capture_output=True, text=True, timeout=15, check=False
    )
    output = (completed.stdout or completed.stderr).strip()
    return output.splitlines()[0] if output else ""


def discover(which: Which = shutil.which, version: Runner = _version) -> dict[str, Any]:
    """Return which known tools exist, where, and at what version."""
    tools: dict[str, dict[str, Any]] = {}
    for category, members in KNOWN_TOOLS.items():
        for name, command in members.items():
            path = which(name)
            entry: dict[str, Any] = {"category": category, "available": path is not None}
            if path is not None:
                entry["path"] = path
                try:
                    entry["version"] = version(command)
                except (OSError, subprocess.SubprocessError) as error:
                    entry["version_error"] = str(error)
            tools[name] = entry
    return {
        "taken_at": utc_now(),
        "host": {"system": platform.system(), "machine": platform.machine(),
                 "release": platform.release()},
        "tools": tools,
    }


def approved_tools(connection: sqlite3.Connection) -> set[str]:
    """Return the tools a human has approved for Builder use."""
    return {row[0] for row in connection.execute("SELECT tool FROM tool_approvals")}


def approve_tool(
    connection: sqlite3.Connection, tool: str, approved_by: str, rationale: str
) -> None:
    """Record a human approval to use one tool in build plans."""
    if not tool.strip():
        raise ValueError("a tool name is required")
    approved_by, rationale = require_human_input(approved_by, rationale)
    connection.execute(
        "INSERT INTO tool_approvals (approval_id, tool, approved_by, rationale, approved_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (str(uuid4()), tool.strip(), approved_by, rationale, utc_now()),
    )


def missing_capabilities(
    required: list[str], inventory: dict[str, Any], approved: set[str]
) -> list[dict[str, str]]:
    """List required tools that are unavailable or not yet approved."""
    problems = []
    for tool in required:
        entry = inventory["tools"].get(tool)
        if entry is None or not entry["available"]:
            problems.append({"tool": tool, "problem": "not installed in the build environment"})
        elif tool not in approved:
            problems.append({"tool": tool, "problem": "installed but not approved for use"})
    return problems


def record_environment_change(
    connection: sqlite3.Connection,
    build_id: str | None,
    method: str,
    item: str,
    version: str | None,
    recorded_by: str,
    detail: dict[str, Any] | None = None,
) -> None:
    """Record software installed or changed by any approved method."""
    connection.execute(
        "INSERT INTO environment_changes (change_id, build_id, method, item, version, "
        "detail_json, recorded_by, recorded_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (str(uuid4()), build_id, method, item, version,
         json.dumps(detail or {}, sort_keys=True), recorded_by, utc_now()),
    )
