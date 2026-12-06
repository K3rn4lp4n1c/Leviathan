"""Provision, inspect, snapshot, and reset targets through an environment engine.

Each engine runs the same lifecycle for one target instance: prepare the
pinned artifacts (the connected step), create an internal network with no
external route, start the instance on that network, check service health,
verify isolation, snapshot, and reset from a snapshot.

``DockerEngine`` drives the Docker CLI. ``SimulatedEngine`` performs no
provisioning and marks everything it returns as simulated, so the workflow
can be exercised without a container engine; simulated targets are never
eligible for an Attacker handoff. VM and emulator engines are not yet
implemented.
"""

import json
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


def _run(command: list[str]) -> str:
    completed = subprocess.run(command, capture_output=True, text=True, timeout=1800, check=False)
    if completed.returncode != 0:
        raise EngineError(
            f"{command[0]} {command[1] if len(command) > 1 else ''} failed "
            f"({completed.returncode}): {completed.stderr.strip()[-2000:]}"
        )
    return completed.stdout


class DockerEngine:
    """Run targets as Docker containers on internal-only networks."""

    name = "docker"
    simulated = False

    def __init__(
        self,
        runner: Runner = _run,
        secrets: frozenset[str] = frozenset(),
        attempts: int = 10,
        delay: float = 3.0,
        sleep: Callable[[float], None] = time.sleep,
        connect: Callable[[str, int], None] | None = None,
    ) -> None:
        self._runner = runner
        self._secrets = secrets
        self._attempts = attempts
        self._delay = delay
        self._sleep = sleep
        self._connect = connect or self._tcp_connect
        self.log: list[list[str]] = []

    def _docker(self, *arguments: str) -> str:
        command = ["docker", *arguments]
        redacted = []
        for part in command:
            for secret in self._secrets:
                part = part.replace(secret, "<redacted>")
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
        context = (recipe_dir / build["context"]).resolve()
        if not context.is_relative_to(recipe_dir.resolve()):
            raise EngineError("build context escapes the recipe directory")
        arguments = ["build", "--pull", "-t", tag]
        if build.get("dockerfile"):
            arguments += ["-f", str(context / build["dockerfile"])]
        self._docker(*arguments, str(context))
        return {"image": tag, "image_id": self._image_id(tag), "method": "build",
                "context": build["context"]}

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
        return {
            "network_internal": internal,
            "networks": sorted(attached),
            "only_internal_network": sorted(attached) == [network],
            "published_ports": published.splitlines() if published else [],
            "isolated": internal and sorted(attached) == [network] and not published,
        }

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
        return {"state": data.get("State", {}).get("Status"), "image": data.get("Image"),
                "networks": sorted(data.get("NetworkSettings", {}).get("Networks", {}))}


class SimulatedEngine:
    """Pretend to provision targets so the workflow can be tried without Docker."""

    name = "simulated"
    simulated = True

    def __init__(self, fail_health: frozenset[str] = frozenset()) -> None:
        self._fail_health = fail_health
        self._state: dict[str, str] = {}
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

    def health(self, instance: str, spec: dict[str, Any]) -> list[dict[str, Any]]:
        return [{"service": s["name"], "check": s["health"]["type"],
                 "healthy": s["name"] not in self._fail_health, "attempts": 1}
                for s in spec["services"]]

    def isolation(self, instance: str, network: str) -> dict[str, Any]:
        return {"network_internal": True, "networks": [network], "only_internal_network": True,
                "published_ports": [], "isolated": True}

    def snapshot(self, instance: str, reference: str) -> str:
        self.log.append(["simulate", "snapshot", instance, reference])
        return f"simulated:{reference}"

    def reset(self, instance: str, network: str, snapshot: str, spec: dict[str, Any],
              labels: dict[str, str]) -> None:
        self.log.append(["simulate", "reset", instance, snapshot])
        self._state[instance] = "running"

    def stop(self, instance: str) -> None:
        self.log.append(["simulate", "stop", instance])
        self._state[instance] = "exited"

    def resume(self, instance: str) -> None:
        self.log.append(["simulate", "resume", instance])
        self._state[instance] = "running"

    def inspect(self, instance: str) -> dict[str, Any]:
        return {"state": self._state.get(instance, "unknown"), "image": None,
                "networks": [], "simulated": True}


ENGINES: dict[str, type] = {"docker": DockerEngine}
