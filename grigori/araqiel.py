"""Validate build-plan recipes before anything is provisioned.

A recipe is a JSON document written by a human or an assisting agent after
researching documented installation and configuration methods. It names
its sources, required tools, dependencies, artifacts, target topology, the
vulnerable target, and either a matched control with a rationale or the
reason a control is infeasible. Grigori records the recipe as a versioned
build plan before any provisioning happens.

The ``attacker_brief`` section is the only recipe content that can reach
the Attacker handoff. Values listed under ``secrets`` must never appear in
that handoff.
"""

import re
from typing import Any

RECIPE_VERSION = "1"
ENVIRONMENTS = frozenset({"container", "vm", "emulator"})
SHA256 = re.compile(r"[0-9a-f]{64}")
PINNED_IMAGE = re.compile(r"[^\s@]+@sha256:[0-9a-f]{64}")
HEALTH_TYPES = frozenset({"command", "tcp"})

_TOP_LEVEL = {
    "recipe_version", "cve_id", "environment", "engine", "required_tools", "sources",
    "dependencies", "topology", "targets", "control_rationale",
    "control_infeasible_reason", "attacker_brief", "secrets", "known_deviations",
}


class RecipeError(ValueError):
    """The recipe is incomplete or unsafe to record as a build plan."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise RecipeError(message)


def _is_text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _check_target(role: str, spec: Any, engine: str) -> None:
    _require(isinstance(spec, dict), f"targets.{role} must be an object")
    for key in ("product", "version"):
        _require(_is_text(spec.get(key)), f"targets.{role}.{key} is required")
    has_image = "image" in spec
    has_build = "build" in spec
    _require(has_image != has_build, f"targets.{role} needs exactly one of image or build")
    if engine == "docker":
        if has_image:
            _require(
                isinstance(spec["image"], str) and bool(PINNED_IMAGE.fullmatch(spec["image"])),
                f"targets.{role}.image must be pinned by digest (name@sha256:...)",
            )
        else:
            build = spec["build"]
            _require(isinstance(build, dict) and _is_text(build.get("context")),
                     f"targets.{role}.build.context is required")
            _require(not build["context"].startswith("/") and ".." not in build["context"],
                     f"targets.{role}.build.context must stay inside the recipe directory")
    for index, artifact in enumerate(spec.get("artifacts", [])):
        _require(
            isinstance(artifact, dict) and _is_text(artifact.get("name"))
            and _is_text(artifact.get("uri"))
            and isinstance(artifact.get("sha256"), str)
            and bool(SHA256.fullmatch(artifact["sha256"])),
            f"targets.{role}.artifacts[{index}] needs name, uri, and a sha256",
        )
    _require(isinstance(spec.get("config", {}), dict), f"targets.{role}.config must be an object")
    env = spec.get("env", {})
    _require(isinstance(env, dict) and all(isinstance(v, str) for v in env.values()),
             f"targets.{role}.env must map names to strings")
    services = spec.get("services")
    _require(isinstance(services, list) and bool(services),
             f"targets.{role}.services must list at least one service")
    for index, service in enumerate(services):
        where = f"targets.{role}.services[{index}]"
        _require(isinstance(service, dict) and _is_text(service.get("name")), f"{where}.name is required")
        port = service.get("port")
        _require(isinstance(port, int) and not isinstance(port, bool) and 0 < port < 65536,
                 f"{where}.port must be a TCP/UDP port number")
        health = service.get("health")
        _require(isinstance(health, dict) and health.get("type") in HEALTH_TYPES,
                 f"{where}.health.type must be one of {sorted(HEALTH_TYPES)}")
        if health["type"] == "command":
            command = health.get("command")
            _require(isinstance(command, list) and bool(command)
                     and all(isinstance(part, str) for part in command),
                     f"{where}.health.command must be a non-empty list of strings")


def validate_recipe(recipe: Any, cve_id: str) -> dict[str, Any]:
    """Check a decoded recipe for the given CVE and return it unchanged."""
    _require(isinstance(recipe, dict), "recipe must be a JSON object")
    _require(recipe.get("recipe_version") == RECIPE_VERSION,
             f"recipe_version must be {RECIPE_VERSION!r}")
    unknown = sorted(set(recipe) - _TOP_LEVEL)
    _require(not unknown, f"unknown recipe fields: {', '.join(unknown)}")
    _require(recipe.get("cve_id") == cve_id,
             f"recipe is for {recipe.get('cve_id')!r}, but the build is for {cve_id}")
    _require(recipe.get("environment") in ENVIRONMENTS,
             f"environment must be one of {sorted(ENVIRONMENTS)}")
    engine = recipe.get("engine")
    _require(_is_text(engine), "engine is required")

    tools = recipe.get("required_tools")
    _require(isinstance(tools, list) and all(_is_text(tool) for tool in tools),
             "required_tools must be a list of tool names")
    _require(engine in tools, f"required_tools must include the engine {engine!r}")

    sources = recipe.get("sources")
    _require(isinstance(sources, list) and bool(sources),
             "sources must cite at least one installation or configuration reference")
    for index, source in enumerate(sources):
        _require(isinstance(source, dict) and _is_text(source.get("url")),
                 f"sources[{index}].url is required")

    for index, dependency in enumerate(recipe.get("dependencies", [])):
        _require(isinstance(dependency, dict)
                 and all(_is_text(dependency.get(key)) for key in ("manager", "package")),
                 f"dependencies[{index}] needs manager and package")

    topology = recipe.get("topology")
    _require(isinstance(topology, dict), "topology is required")
    _require(topology.get("internet_access") is False,
             "topology.internet_access must be false: targets run with no public route")

    targets = recipe.get("targets")
    _require(isinstance(targets, dict) and set(targets) == {"vulnerable", "control"},
             "targets must contain vulnerable and control (control may be null)")
    _check_target("vulnerable", targets["vulnerable"], engine)
    if targets["control"] is None:
        _require(_is_text(recipe.get("control_infeasible_reason")),
                 "control_infeasible_reason is required when control is null")
    else:
        _check_target("control", targets["control"], engine)
        _require(_is_text(recipe.get("control_rationale")),
                  "control_rationale is required when a control is planned")

    brief = recipe.get("attacker_brief")
    _require(isinstance(brief, dict) and _is_text(brief.get("summary")),
             "attacker_brief.summary is required")
    _require(set(brief) <= {"summary", "entrypoints"},
             "attacker_brief may contain only summary and entrypoints")
    vulnerable_ports = {service["port"] for service in targets["vulnerable"]["services"]}
    for index, entry in enumerate(brief.get("entrypoints", [])):
        _require(isinstance(entry, dict) and entry.get("port") in vulnerable_ports,
                 f"attacker_brief.entrypoints[{index}] must name a vulnerable service port")

    secrets = recipe.get("secrets", [])
    _require(isinstance(secrets, list) and all(_is_text(value) for value in secrets),
             "secrets must be a list of strings")
    deviations = recipe.get("known_deviations", [])
    _require(isinstance(deviations, list) and all(isinstance(d, str) for d in deviations),
             "known_deviations must be a list of strings")
    return recipe
