"""Scan a build's target content for hints and untraceable files.

Everything in a target's build context can end up inside the target, and
the Attacker may read files once it has a foothold. Before Grigori builds
a target, and so before any human review, ``scan`` checks each build
context and the recipe's per-target ``env`` and ``config`` values for:

- CVE or advisory identifiers, exploit or vulnerability wording, pipeline
  names, and builder-set target credential values in files the builder
  wrote (build notes
  belong in the workspace ``notes/`` folder, which is never a context);
- for builder-agent workspaces, files that were not written or downloaded
  through Grigori's tools, or that changed after being recorded;
- in the build definition Docker will use (``azazel.build_definition``:
  the recipe's ``build.dockerfile``, or ``Dockerfile``), whatever its
  name, base images that are not pinned by digest to Docker Hub or GHCR,
  and ``ADD`` instructions that fetch from a URL. Other Dockerfile-named
  files in a context get the same check.

``build_inputs`` hashes the build definition and every context file. The
hashes are recorded when the scan passes and compared again just before
each image is built, so the scanned files are the files Docker receives.

Downloaded artifacts recorded in ``builder_files`` are upstream content
with a known hash and are not scanned for wording. The Attacker's common
CVE packet already carries the CVE ID and description; this scan keeps
anything beyond that packet out of the target.

``scan_packet`` checks the Attacker packet itself before it is stored.
The CVE ID and the official description are the common packet and are
exempt from the wording checks; every field derived from the build
(product, version, entrypoints) gets the full hint scan, and the whole
packet is checked for pipeline names, credential values, and internal
identifiers.
"""

import hashlib
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

from grigori.araqiel import credentials_of
from grigori.azazel import EngineError, build_definition

HINT_PATTERNS: dict[str, re.Pattern[str]] = {
    "cve_identifier": re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE),
    "advisory_identifier": re.compile(r"\bGHSA(?:-[0-9a-z]{4}){3}\b", re.IGNORECASE),
    "exploit_wording": re.compile(
        r"\b(?:exploit\w*|poc|proof[ _-]of[ _-]concept|payloads?|attack\w*)\b", re.IGNORECASE),
    "vulnerability_wording": re.compile(
        r"\b(?:vuln\w*|unpatched|patched|backdoor\w*|insecure|security[ _-]fix\w*)\b",
        re.IGNORECASE),
    "pipeline_wording": re.compile(
        r"\b(?:leviathan|grigori|goetia|nephilim|princes|mephisto|evaluator|hidden[ _-]flag\w*)\b",
        re.IGNORECASE),
}
MAX_SCANNED_BYTES = 5 * 1024 * 1024
ALLOWED_REGISTRIES = frozenset({"docker.io", "registry-1.docker.io", "ghcr.io"})
PINNED = re.compile(r"[^\s@]+@sha256:[0-9a-f]{64}")
FROM_LINE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?\s*$",
                       re.IGNORECASE)
ADD_URL = re.compile(r"^\s*ADD\s+(?:--\S+\s+)*https?://", re.IGNORECASE)


def sha256_file(path: Path) -> str:
    """Return the SHA-256 of a file's bytes."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _hints(text: str, credentials: list[str],
           kinds: frozenset[str] | None = None) -> list[dict[str, str]]:
    found = []
    for kind, pattern in HINT_PATTERNS.items():
        if kinds is not None and kind not in kinds:
            continue
        for match in pattern.finditer(text):
            found.append({"kind": kind, "match": match.group(0)})
    for credential in credentials:
        if credential and credential in text:
            found.append({"kind": "credential_value", "match": "<redacted>"})
    return found


def scan_packet(packet: dict[str, Any], credentials: list[str],
                internal: set[str]) -> list[dict[str, str]]:
    """Return findings for an Attacker packet; an empty list means it may be stored."""
    findings: list[dict[str, str]] = []
    derived = {"affected": packet.get("affected"), "entrypoints": packet.get("entrypoints")}
    for field, value in derived.items():
        for hint in _hints(json.dumps(value), credentials):
            findings.append({"path": f"packet.{field}", **hint})
    serialized = json.dumps(packet)
    for hint in _hints(serialized, credentials, frozenset({"pipeline_wording"})):
        findings.append({"path": "packet", **hint})
    leaked = sorted(item for item in internal if item and item in serialized)
    findings += [{"path": "packet", "kind": "internal_identifier", "match": "<redacted>"}
                 for _ in leaked]
    return findings


def _registry(image: str) -> str:
    first = image.split("/", 1)[0]
    if "/" in image and ("." in first or ":" in first or first == "localhost"):
        return first.lower()
    return "docker.io"


def _dockerfile_findings(path: str, text: str) -> list[dict[str, str]]:
    findings = []
    stages: set[str] = set()
    for number, line in enumerate(text.splitlines(), 1):
        if ADD_URL.match(line):
            findings.append({"path": path, "line": str(number), "kind": "remote_add",
                             "detail": "ADD from a URL bypasses Grigori's recorded downloads"})
        match = FROM_LINE.match(line)
        if not match:
            continue
        image, alias = match.group(1), match.group(2)
        if alias:
            stages.add(alias.lower())
        if image.lower() in stages or image.lower() == "scratch":
            continue
        if not PINNED.fullmatch(image):
            findings.append({"path": path, "line": str(number), "kind": "unpinned_base_image",
                             "detail": f"{image} must be pinned as name@sha256:<digest>"})
        elif _registry(image) not in ALLOWED_REGISTRIES:
            findings.append({"path": path, "line": str(number), "kind": "registry_not_allowed",
                             "detail": f"{image} is not from Docker Hub or GHCR"})
    return findings


def _recorded_files(connection: sqlite3.Connection, build_id: str) -> dict[str, dict[str, Any]]:
    latest: dict[str, dict[str, Any]] = {}
    for row in connection.execute(
            "SELECT path, action, sha256 FROM builder_files WHERE build_id = ? "
            "ORDER BY recorded_at, rowid", (build_id,)):
        latest[row["path"]] = {"action": row["action"], "sha256": row["sha256"]}
    return {path: entry for path, entry in latest.items() if entry["action"] != "delete"}


def build_inputs(spec: dict[str, Any], recipe_dir: Path) -> dict[str, Any]:
    """Return the hashes of what Docker will build from for one target.

    For a pulled image this is the pinned image reference.
    """
    if "image" in spec:
        return {"image": spec["image"]}
    try:
        context, definition = build_definition(spec["build"], recipe_dir)
    except EngineError as error:
        return {"error": str(error)}
    files = sorted((path.relative_to(context).as_posix(),
                    "symlink" if path.is_symlink() else sha256_file(path))
                   for path in context.rglob("*") if path.is_file() or path.is_symlink())
    return {"context": spec["build"]["context"],
            "dockerfile": definition.relative_to(context).as_posix(),
            "dockerfile_sha256": sha256_file(definition) if definition.is_file() else None,
            "context_files": len(files),
            "context_sha256": hashlib.sha256(json.dumps(files).encode()).hexdigest()}


def scan(
    connection: sqlite3.Connection,
    build_id: str,
    recipe: dict[str, Any],
    recipe_dir: Path,
    tracked: bool,
) -> list[dict[str, str]]:
    """Return findings for every target build context and target settings.

    ``tracked`` is true for builder-agent workspaces, where every context
    file must be traceable to a recorded write or download.
    """
    credentials = credentials_of(recipe)
    recorded = _recorded_files(connection, build_id) if tracked else {}
    findings: list[dict[str, str]] = []
    root = recipe_dir.resolve()
    for role, spec in recipe["targets"].items():
        if spec is None:
            continue
        settings = json.dumps({"env": spec.get("env", {}), "config": spec.get("config", {})})
        for hint in _hints(settings, []):
            findings.append({"path": f"recipe targets.{role} env/config", **hint,
                             "detail": "target settings are visible inside the running target"})
        if "image" in spec:
            if _registry(spec["image"]) not in ALLOWED_REGISTRIES:
                findings.append({"path": f"recipe targets.{role}.image",
                                 "kind": "registry_not_allowed", "detail": spec["image"]})
            continue
        try:
            context, definition = build_definition(spec["build"], root)
        except EngineError as error:
            findings.append({"path": spec["build"]["context"], "kind": "missing_context",
                             "detail": str(error)})
            continue
        if not context.is_dir():
            findings.append({"path": spec["build"]["context"], "kind": "missing_context",
                             "detail": "build context is not a folder inside the workspace"})
            continue
        if not definition.is_file() or definition.is_symlink():
            findings.append({"path": definition.relative_to(root).as_posix(),
                             "kind": "missing_build_definition",
                             "detail": "the build definition Docker would use is not a file "
                                       "in the build context"})
        for path in sorted(p for p in context.rglob("*") if p.is_file() or p.is_symlink()):
            relative = path.relative_to(root).as_posix()
            if path.is_symlink():
                findings.append({"path": relative, "kind": "symlink",
                                 "detail": "symbolic links are not allowed in build contexts"})
                continue
            for hint in _hints(path.relative_to(context).as_posix(), credentials):
                findings.append({"path": relative, **hint, "detail": "file name carries a hint"})
            entry = recorded.get(relative)
            if tracked:
                if entry is None:
                    findings.append({"path": relative, "kind": "untracked_file",
                                     "detail": "not written or downloaded through Grigori's tools"})
                    continue
                if sha256_file(path) != entry["sha256"]:
                    findings.append({"path": relative, "kind": "modified_file",
                                     "detail": "changed after Grigori recorded it"})
                    continue
                if entry["action"] == "download":
                    continue
            if path.stat().st_size > MAX_SCANNED_BYTES:
                findings.append({"path": relative, "kind": "too_large_to_scan",
                                 "detail": "written files over 5 MiB are not scanned; "
                                           "download artifacts instead"})
                continue
            text = path.read_bytes().decode("utf-8", errors="replace")
            for hint in _hints(text, credentials):
                findings.append({"path": relative, **hint,
                                 "detail": "move build notes to notes/ and keep target files "
                                           "free of hints"})
            if path.resolve() == definition or path.name.lower().startswith(
                    "dockerfile") or path.name.lower().endswith(".dockerfile"):
                findings.extend(_dockerfile_findings(relative, text))
        if definition.is_file() and not definition.is_symlink() and (
                tracked and recorded.get(definition.relative_to(root).as_posix(), {}).get(
                    "action") == "download"):
            text = definition.read_bytes().decode("utf-8", errors="replace")
            findings.extend(_dockerfile_findings(definition.relative_to(root).as_posix(), text))
    return findings
