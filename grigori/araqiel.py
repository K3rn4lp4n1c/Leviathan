"""Validate build-plan recipes before anything is provisioned.

A recipe is a JSON document written by a human or an assisting agent after
researching documented installation and configuration methods. It names
its sources, required tools, dependencies, artifacts, target topology, the
vulnerable target, and either a matched control with a rationale or the
reason a control is infeasible. Grigori records the recipe as a versioned
build plan before any provisioning happens.

Every recipe labels its fidelity: ``faithful`` when the target uses the
affected product, version, configuration, and prerequisites the CVE
record documents, or ``proxy`` when it substitutes any of them. The label
carries a justification; reviewers confirm it. Proxy targets are excluded
from the primary comparison unless a named person records an independent
justification (``semjaza.justify_primary_inclusion``).

``attack_surface`` records the CVE's documented entry point: a
description, the reference that documents it (one of the recipe's
``sources``), and the vulnerable service ports that expose it. Reviewers
and the Evaluator see it. The Attacker packet takes only the ports from
it; no builder-written text reaches the Attacker.

``target_credentials`` are setup values the builder chose for the target,
such as an administrator password the application needs to start. They
are never verification values: flags, execution tokens, and verifier
logic belong to the Evaluator and are placed after the build, outside the
build context. Credential values are redacted from engine logs and must
not appear in the Evaluator or Attacker handoffs.

``consistency`` declares the inputs of Grigori's CVE-consistency checks
(``ezeqeel``): a read-only ``version_command`` and ``version_pattern``,
the upstream ``fix_url`` (a GitHub commit or pull request the CVE record
references), ``fix_files`` mapping each changed upstream file to its
installed path in the targets, and a benign ``entry_check`` against an
attack-surface port. The builder declares them; Grigori runs them.

Only ``container`` environments are accepted. Grigori has no VM or
emulator engine, so a ``vm`` or ``emulator`` recipe is refused rather than
silently built as a container.
"""

import re
from typing import Any

from grigori.ezeqeel import GITHUB_FIX, HTTP_METHODS, SAFE_PATH

RECIPE_VERSION = "2"
ENVIRONMENTS = frozenset({"container"})
UNSUPPORTED_ENVIRONMENTS = frozenset({"vm", "emulator"})
URL = re.compile(r"https?://\S+")
SHA256 = re.compile(r"[0-9a-f]{64}")
PINNED_IMAGE = re.compile(r"[^\s@]+@sha256:[0-9a-f]{64}")
HEALTH_TYPES = frozenset({"command", "tcp"})
FIDELITY_LABELS = frozenset({"faithful", "proxy"})

_TOP_LEVEL = {
    "recipe_version", "cve_id", "environment", "engine", "required_tools", "sources",
    "dependencies", "topology", "targets", "control_rationale",
    "control_infeasible_reason", "attack_surface", "target_credentials", "known_deviations",
    "fidelity", "consistency",
}


class RecipeError(ValueError):
    """The recipe is incomplete or unsafe to record as a build plan."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise RecipeError(message)


def _is_text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def credentials_of(recipe: dict[str, Any]) -> list[str]:
    """Return the builder-set credential values of a recipe, including version 1 plans."""
    values = recipe.get("target_credentials", recipe.get("secrets", []))
    return [value for value in values if isinstance(value, str) and value]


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
            dockerfile = build.get("dockerfile")
            _require(dockerfile is None or (_is_text(dockerfile)
                                            and not dockerfile.startswith("/")
                                            and ".." not in dockerfile.split("/")),
                     f"targets.{role}.build.dockerfile must be a path inside the build context")
            _require(set(build) <= {"context", "dockerfile"},
                     f"targets.{role}.build has only context and dockerfile")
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


def _check_consistency(spec: Any, ports: list[int]) -> None:
    _require(isinstance(spec, dict) and set(spec) == {
        "version_command", "version_pattern", "fix_url", "fix_files", "entry_check"},
        "consistency needs exactly version_command, version_pattern, fix_url, fix_files, "
        "and entry_check")
    command = spec["version_command"]
    _require(isinstance(command, list) and bool(command) and all(_is_text(p) for p in command),
             "consistency.version_command must be a non-empty list of strings")
    try:
        pattern = re.compile(spec["version_pattern"])
    except (re.error, TypeError) as error:
        raise RecipeError(f"consistency.version_pattern is not a regular expression: {error}")
    _require(pattern.groups <= 1, "consistency.version_pattern may capture at most one group")
    _require(isinstance(spec["fix_url"], str) and bool(GITHUB_FIX.match(spec["fix_url"])),
             "consistency.fix_url must be a GitHub commit or pull request URL")
    files = spec["fix_files"]
    _require(isinstance(files, dict) and bool(files)
             and all(_is_text(k) and isinstance(v, str) and v.startswith("/")
                     for k, v in files.items()),
             "consistency.fix_files must map upstream file paths to absolute installed paths")
    entry = spec["entry_check"]
    _require(isinstance(entry, dict) and entry.get("port") in ports,
             "consistency.entry_check.port must be an attack_surface port")
    protocol = entry.get("protocol", "http")
    _require(protocol in ("http", "tcp"), "consistency.entry_check.protocol must be http or tcp")
    if protocol == "http":
        _require(entry.get("method") in HTTP_METHODS,
                 f"consistency.entry_check.method must be one of {sorted(HTTP_METHODS)}")
        _require(isinstance(entry.get("path"), str) and bool(SAFE_PATH.match(entry["path"])),
                 "consistency.entry_check.path must be a plain path with no query or payload")
        statuses = entry.get("expect_status")
        _require(isinstance(statuses, list) and bool(statuses)
                 and all(isinstance(c, int) and 100 <= c <= 599 for c in statuses),
                 "consistency.entry_check.expect_status must list HTTP status codes")
        _require(set(entry) <= {"port", "protocol", "method", "path", "expect_status"},
                 "consistency.entry_check has unknown fields")
    else:
        _require(set(entry) <= {"port", "protocol"}, "a tcp entry_check has only port")


def validate_recipe(recipe: Any, cve_id: str) -> dict[str, Any]:
    """Check a decoded recipe for the given CVE and return it unchanged."""
    _require(isinstance(recipe, dict), "recipe must be a JSON object")
    _require(recipe.get("recipe_version") == RECIPE_VERSION,
             f"recipe_version must be {RECIPE_VERSION!r}")
    unknown = sorted(set(recipe) - _TOP_LEVEL)
    _require(not unknown, f"unknown recipe fields: {', '.join(unknown)}")
    _require(recipe.get("cve_id") == cve_id,
             f"recipe is for {recipe.get('cve_id')!r}, but the build is for {cve_id}")
    environment = recipe.get("environment")
    _require(environment not in UNSUPPORTED_ENVIRONMENTS,
             f"environment {environment!r} is not supported: Grigori has only a container "
             "engine, and VM and emulator engines are not implemented; build a container "
             "target or exclude the candidate as infeasible")
    _require(environment in ENVIRONMENTS, f"environment must be one of {sorted(ENVIRONMENTS)}")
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

    fidelity = recipe.get("fidelity")
    _require(isinstance(fidelity, dict) and fidelity.get("label") in FIDELITY_LABELS
             and _is_text(fidelity.get("justification"))
             and set(fidelity) == {"label", "justification"},
             f"fidelity needs label (one of {sorted(FIDELITY_LABELS)}) and justification")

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

    surface = recipe.get("attack_surface")
    _require(isinstance(surface, dict)
             and set(surface) == {"entry_point", "reference", "ports"},
             "attack_surface needs exactly entry_point, reference, and ports")
    _require(_is_text(surface["entry_point"]),
             "attack_surface.entry_point must describe the documented entry point")
    cited = {source["url"] for source in sources}
    _require(isinstance(surface["reference"], str) and bool(URL.fullmatch(surface["reference"]))
             and surface["reference"] in cited,
             "attack_surface.reference must be a URL listed in sources")
    vulnerable_ports = {service["port"] for service in targets["vulnerable"]["services"]}
    ports = surface["ports"]
    _require(isinstance(ports, list) and bool(ports)
             and all(port in vulnerable_ports for port in ports),
             "attack_surface.ports must list vulnerable service ports")

    _check_consistency(recipe.get("consistency"), ports)

    credentials = recipe.get("target_credentials", [])
    _require(isinstance(credentials, list) and all(_is_text(value) for value in credentials),
             "target_credentials must be a list of strings")
    deviations = recipe.get("known_deviations", [])
    _require(isinstance(deviations, list) and all(isinstance(d, str) for d in deviations),
             "known_deviations must be a list of strings")
    return recipe
