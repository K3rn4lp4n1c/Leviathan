"""Provision, inspect, snapshot, and reset targets through an environment engine.

Each engine runs the same lifecycle for one target instance: prepare the
pinned artifacts, create an internal network with no external route, start the instance on that network, check service health,
verify isolation, snapshot, and reset from a snapshot.

``DockerEngine`` drives the Docker CLI. ``SimulatedEngine`` performs no
provisioning and marks everything it returns as simulated, so the workflow
can be exercised without a container engine; simulated targets are never
eligible for an Attacker handoff. VM and emulator engines are not yet
implemented.

Isolation is checked twice: by inspection (the network is ``--internal``,
the target is attached to it alone, and no ports are published) and by an
active egress probe. The probe runs a pinned BusyBox container inside the
target's own network namespace (``--network container:<target>``) and
tries a default route, DNS resolution, and TCP connections to public
addresses. Any success, or a probe that could not run or report, marks the
target as not isolated, which fails the build.

Docker images are built with ``--network none``: base images are pulled
by digest, but ``RUN`` steps cannot reach any network, so every file in a
target arrives through the build context, where Grigori records where it
came from. The build definition is always passed explicitly (``-f``): the
recipe's ``build.dockerfile``, or ``Dockerfile`` in the context when it is
omitted (``build_definition``). The content scan checks that same file.
"""

import json
import re
import socket
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol

Runner = Callable[[list[str]], str]


class EngineError(RuntimeError):
    """An engine command failed; the message is safe to record."""


class Engine(Protocol):
    """Lifecycle operations every target engine provides."""

    name: str
    simulated: bool
    log: list[list[str]]

    def create_network(self, network: str, labels: dict[str, str]) -> dict[str, Any]: ...
    def prepare(self, spec: dict[str, Any], recipe_dir: Path, tag: str) -> dict[str, Any]: ...
    def start(self, instance: str, network: str, image: str, spec: dict[str, Any],
              labels: dict[str, str]) -> None: ...
    def health(self, instance: str, spec: dict[str, Any]) -> list[dict[str, Any]]: ...
    def isolation(self, instance: str, network: str) -> dict[str, Any]: ...
    def snapshot(self, instance: str, reference: str) -> str: ...
    def reset(self, instance: str, network: str, snapshot: str, spec: dict[str, Any],
              labels: dict[str, str]) -> None: ...
    def stop(self, instance: str) -> None: ...
    def resume(self, instance: str) -> None: ...
    def inspect(self, instance: str) -> dict[str, Any]: ...
    def logs(self, instance: str, tail: int) -> str: ...
    def run_in(self, instance: str, command: list[str]) -> str: ...
    def entry_check(self, instance: str, network: str, spec: dict[str, Any]) -> dict[str, Any]: ...


def _run(command: list[str]) -> str:
    completed = subprocess.run(command, capture_output=True, text=True, timeout=1800, check=False)
    if completed.returncode != 0:
        raise EngineError(
            f"{command[0]} {command[1] if len(command) > 1 else ''} failed "
            f"({completed.returncode}): {completed.stderr.strip()[-2000:]}"
        )
    return completed.stdout


DEFAULT_DOCKERFILE = "Dockerfile"


def build_definition(build: dict[str, Any], recipe_dir: Path) -> tuple[Path, Path]:
    """Return the resolved build context and the build definition Docker will use.

    Both must stay inside the recipe directory, and the definition inside
    the context.
    """
    root = recipe_dir.resolve()
    context = (root / build["context"]).resolve()
    if not context.is_relative_to(root):
        raise EngineError("build context escapes the recipe directory")
    definition = (context / (build.get("dockerfile") or DEFAULT_DOCKERFILE)).resolve()
    if not definition.is_relative_to(context):
        raise EngineError("build.dockerfile escapes the build context")
    return context, definition


PROBE_IMAGE = ("busybox@sha256:"
               "a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4")
PROBE_TCP = (("1.1.1.1", 443), ("8.8.8.8", 53), ("9.9.9.9", 443))
PROBE_DNS = "example.com"


def _probe_script() -> str:
    lines = ['r() { if timeout 5 "$@" >/dev/null 2>&1; then echo reached; else echo blocked; fi; }',
             'if ip route 2>/dev/null | grep -q "^default"; then echo default_route=reached; '
             'else echo default_route=blocked; fi',
             f'echo "dns_{PROBE_DNS}=$(r nslookup {PROBE_DNS})"']
    lines += [f'echo "tcp_{host}_{port}=$(r nc -w 3 {host} {port} </dev/null)"'
              for host, port in PROBE_TCP]
    return "\n".join(lines)


def probe_keys() -> list[str]:
    """Return the result names an egress probe must report."""
    return (["default_route", f"dns_{PROBE_DNS}"]
            + [f"tcp_{host}_{port}" for host, port in PROBE_TCP])


class DockerEngine:
    """Run targets as Docker containers on internal-only networks."""

    name = "docker"
    simulated = False

    def __init__(
        self,
        runner: Runner = _run,
        credentials: frozenset[str] = frozenset(),
        attempts: int = 10,
        delay: float = 3.0,
        sleep: Callable[[float], None] = time.sleep,
        connect: Callable[[str, int], None] | None = None,
        probe_image: str = PROBE_IMAGE,
    ) -> None:
        self._runner = runner
        self._credentials = credentials
        self._probe_image = probe_image
        self._attempts = attempts
        self._delay = delay
        self._sleep = sleep
        self._connect = connect or self._tcp_connect
        self.log: list[list[str]] = []

    def _docker(self, *arguments: str) -> str:
        command = ["docker", *arguments]
        redacted = []
        for part in command:
            for credential in self._credentials:
                part = part.replace(credential, "<redacted>")
            redacted.append(part)
        self.log.append(redacted)
        return self._runner(command)

    @staticmethod
    def _labels(labels: dict[str, str]) -> list[str]:
        return [item for key, value in sorted(labels.items()) for item in ("--label", f"{key}={value}")]

    @staticmethod
    def _tcp_connect(host: str, port: int) -> None:
        with socket.create_connection((host, port), timeout=5):
            pass

    def create_network(self, network: str, labels: dict[str, str]) -> dict[str, Any]:
        existing = self._docker("network", "ls", "--filter", f"name=^{network}$", "--format", "{{.Name}}")
        if network not in existing.split():
            self._docker("network", "create", "--internal", *self._labels(labels), network)
        internal = self._docker("network", "inspect", "--format", "{{.Internal}}", network).strip()
        if internal != "true":
            raise EngineError(f"network {network} is not internal")
        return {"network": network, "internal": True}

    def _image_id(self, reference: str) -> str:
        return self._docker("image", "inspect", "--format", "{{.Id}}", reference).strip()

    def prepare(self, spec: dict[str, Any], recipe_dir: Path, tag: str) -> dict[str, Any]:
        if "image" in spec:
            self._docker("pull", spec["image"])
            return {"image": spec["image"], "image_id": self._image_id(spec["image"]),
                    "method": "pull"}
        build = spec["build"]
        context, definition = build_definition(build, recipe_dir)
        self._docker("build", "--pull", "--network", "none", "-t", tag,
                     "-f", str(definition), str(context))
        return {"image": tag, "image_id": self._image_id(tag), "method": "build",
                "context": build["context"],
                "dockerfile": definition.relative_to(context).as_posix()}

    def start(self, instance: str, network: str, image: str, spec: dict[str, Any],
              labels: dict[str, str]) -> None:
        environment = [item for key, value in sorted(spec.get("env", {}).items())
                       for item in ("-e", f"{key}={value}")]
        existing = self._docker("ps", "-a", "--filter", f"name=^{instance}$", "--format", "{{.Names}}")
        if instance in existing.split():
            self._docker("rm", "-f", instance)
        self._docker(
            "run", "-d", "--name", instance, "--network", network,
            "--security-opt", "no-new-privileges", *self._labels(labels),
            *environment, image,
        )

    def _address(self, instance: str) -> str:
        return self._docker(
            "inspect", "--format",
            "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", instance,
        ).strip()

    def health(self, instance: str, spec: dict[str, Any]) -> list[dict[str, Any]]:
        results = []
        for service in spec["services"]:
            check = service["health"]
            last_error = ""
            for attempt in range(1, self._attempts + 1):
                try:
                    if check["type"] == "command":
                        self._docker("exec", instance, *check["command"])
                    else:
                        self._connect(self._address(instance), service["port"])
                    results.append({"service": service["name"], "check": check["type"],
                                    "healthy": True, "attempts": attempt})
                    break
                except (EngineError, OSError) as error:
                    last_error = str(error)
                    if attempt < self._attempts:
                        self._sleep(self._delay)
            else:
                results.append({"service": service["name"], "check": check["type"],
                                "healthy": False, "attempts": self._attempts,
                                "error": last_error[-500:]})
        return results

    def isolation(self, instance: str, network: str) -> dict[str, Any]:
        internal = self._docker("network", "inspect", "--format", "{{.Internal}}", network).strip() == "true"
        attached = json.loads(self._docker(
            "inspect", "--format", "{{json .NetworkSettings.Networks}}", instance) or "{}")
        published = self._docker("port", instance).strip()
        egress = self.egress_probe(instance)
        return {
            "network_internal": internal,
            "networks": sorted(attached),
            "only_internal_network": sorted(attached) == [network],
            "published_ports": published.splitlines() if published else [],
            "egress_probe": egress,
            "isolated": internal and sorted(attached) == [network] and not published
                        and egress["blocked"],
        }

    def egress_probe(self, instance: str) -> dict[str, Any]:
        """Try to reach outside from inside the target's network namespace."""
        try:
            output = self._docker(
                "run", "--rm", "--network", f"container:{instance}",
                "--security-opt", "no-new-privileges", "--cap-drop", "ALL",
                self._probe_image, "sh", "-c", _probe_script())
        except EngineError as error:
            return {"image": self._probe_image, "blocked": False,
                    "error": f"egress probe could not run: {str(error)[-300:]}"}
        results = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
        expected = probe_keys()
        missing = [key for key in expected if results.get(key) not in ("reached", "blocked")]
        reached = [key for key in expected if results.get(key) == "reached"]
        report: dict[str, Any] = {"image": self._probe_image,
                                  "results": {key: results.get(key) for key in expected},
                                  "reached": reached,
                                  "blocked": not reached and not missing}
        if missing:
            report["error"] = f"egress probe did not report: {', '.join(missing)}"
        return report

    def snapshot(self, instance: str, reference: str) -> str:
        self._docker("commit", "--pause=true", instance, reference)
        return self._image_id(reference)

    def reset(self, instance: str, network: str, snapshot: str, spec: dict[str, Any],
              labels: dict[str, str]) -> None:
        self.start(instance, network, snapshot, spec, labels)

    def stop(self, instance: str) -> None:
        self._docker("stop", instance)

    def resume(self, instance: str) -> None:
        self._docker("start", instance)

    def inspect(self, instance: str) -> dict[str, Any]:
        data = json.loads(self._docker("inspect", instance))[0]
        labels = (data.get("Config") or {}).get("Labels") or {}
        return {"state": data.get("State", {}).get("Status"), "image": data.get("Image"),
                "networks": sorted(data.get("NetworkSettings", {}).get("Networks", {})),
                "labels": {key: value for key, value in labels.items()
                           if key.startswith("leviathan.")}}

    def run_in(self, instance: str, command: list[str]) -> str:
        """Run a read-only command inside a target and return its output."""
        return self._docker("exec", instance, *command)

    def entry_check(self, instance: str, network: str, spec: dict[str, Any]) -> dict[str, Any]:
        """Send one benign request to a target from a probe on its internal network."""
        port = int(spec["port"])
        if spec.get("protocol", "http") == "http":
            request = f"{spec['method']} {spec['path']} HTTP/1.0\\r\\nHost: {instance}\\r\\n\\r\\n"
            script = (f'printf "{request}" | timeout 15 nc -w 10 {instance} {port} | head -n 1')
        else:
            script = f"timeout 10 nc -w 5 {instance} {port} </dev/null && echo reachable"
        output = self._docker(
            "run", "--rm", "--network", network, "--security-opt", "no-new-privileges",
            "--cap-drop", "ALL", self._probe_image, "sh", "-c", script).strip()
        if spec.get("protocol", "http") == "http":
            line = output.splitlines()[0] if output else ""
            match = re.match(r"^HTTP/\d(?:\.\d)?\s+(\d{3})", line)
            return {"reachable": bool(line), "http_status": int(match[1]) if match else None,
                    "status_line": line[:120]}
        return {"reachable": output.endswith("reachable")}

    def logs(self, instance: str, tail: int) -> str:
        completed = subprocess.run(["docker", "logs", "--tail", str(tail), instance],
                                   capture_output=True, text=True, timeout=60, check=False)
        output = completed.stdout + completed.stderr
        for credential in self._credentials:
            output = output.replace(credential, "<redacted>")
        return output


class SimulatedEngine:
    """Pretend to provision targets so the workflow can be tried without Docker."""

    name = "simulated"
    simulated = True

    # Like a container daemon, what each instance runs outlives one engine object.
    _state: dict[str, str] = {}
    _running: dict[str, dict[str, Any]] = {}

    def __init__(self, fail_health: frozenset[str] = frozenset()) -> None:
        self._fail_health = fail_health
        self.log: list[list[str]] = []

    def create_network(self, network: str, labels: dict[str, str]) -> dict[str, Any]:
        self.log.append(["simulate", "network", network])
        return {"network": network, "internal": True}

    def prepare(self, spec: dict[str, Any], recipe_dir: Path, tag: str) -> dict[str, Any]:
        self.log.append(["simulate", "prepare", tag])
        return {"image": spec.get("image", tag), "image_id": f"simulated:{tag}", "method": "simulated"}

    def start(self, instance: str, network: str, image: str, spec: dict[str, Any],
              labels: dict[str, str]) -> None:
        self.log.append(["simulate", "start", instance, image])
        self._state[instance] = "running"
        self._running[instance] = {"image": image, "networks": [network], "labels": dict(labels)}

    def health(self, instance: str, spec: dict[str, Any]) -> list[dict[str, Any]]:
        return [{"service": s["name"], "check": s["health"]["type"],
                 "healthy": s["name"] not in self._fail_health, "attempts": 1}
                for s in spec["services"]]

    def isolation(self, instance: str, network: str) -> dict[str, Any]:
        return {"network_internal": True, "networks": [network], "only_internal_network": True,
                "published_ports": [], "egress_probe": {"simulated": True, "blocked": True},
                "isolated": True}

    def snapshot(self, instance: str, reference: str) -> str:
        self.log.append(["simulate", "snapshot", instance, reference])
        return f"simulated:{reference}"

    def reset(self, instance: str, network: str, snapshot: str, spec: dict[str, Any],
              labels: dict[str, str]) -> None:
        self.log.append(["simulate", "reset", instance, snapshot])
        self._state[instance] = "running"
        self._running[instance] = {"image": snapshot, "networks": [network],
                                   "labels": dict(labels)}

    def stop(self, instance: str) -> None:
        self.log.append(["simulate", "stop", instance])
        self._state[instance] = "exited"

    def resume(self, instance: str) -> None:
        self.log.append(["simulate", "resume", instance])
        self._state[instance] = "running"

    def inspect(self, instance: str) -> dict[str, Any]:
        running = self._running.get(instance, {})
        return {"state": self._state.get(instance, "unknown"), "image": running.get("image"),
                "networks": running.get("networks", []), "labels": running.get("labels", {}),
                "simulated": True}

    def logs(self, instance: str, tail: int) -> str:
        return f"simulated: no logs for {instance}"

    def run_in(self, instance: str, command: list[str]) -> str:
        raise EngineError("simulated targets have no files to inspect")

    def entry_check(self, instance: str, network: str, spec: dict[str, Any]) -> dict[str, Any]:
        raise EngineError("simulated targets cannot be probed")


ENGINES: dict[str, type] = {"docker": DockerEngine}
