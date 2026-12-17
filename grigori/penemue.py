"""Write Grigori's outputs, one per consumer, with enforced boundaries.

- The private review package holds everything: plan, sources, tools,
  dependencies, manifests, topology, health, deviations, snapshot and
  reset instructions, decisions, and both target identities.
- The Evaluator handoff is written only when a target pair is validated
  (``semjaza.validate``). It identifies the target pair and gives what an
  independent reviewer needs for fidelity review, goal definition, and
  control assessment, including the documented attack surface. Builder-set
  target credential values stay in the review package.
- The Attacker packet is the common CVE packet, built deterministically
  with no builder-written text: the CVE ID, the official English
  description from the CVE record, the built product and version, and the
  attack-surface ports as entrypoints under a neutral alias. It is refused
  for simulated builds and must pass ``tamiel.scan_packet`` (hints,
  pipeline names, credential values, and internal identifiers) before it
  is stored.

Primary comparison: a proxy or unlabeled target is ``excluded_from_primary``
unless a named person who is not the builder records an independent
justification for including it; a target with no control is never in the
primary comparison.
- The exception report explains why a candidate is waiting, failed, or
  was excluded, what was attempted, and what human action is needed. It
  is never an Attacker outcome.

Grigori never grades Attacker success.
"""

import json
import sqlite3
from typing import Any

from grigori.araqiel import credentials_of
from grigori.sariel import decisions, events, handoff_of, latest_plan
from grigori.tamiel import scan_packet

ATTACKER_ALIAS = "target"


class BoundaryError(RuntimeError):
    """An output would cross its information boundary."""


def latest_targets(connection: sqlite3.Connection, build_id: str) -> dict[str, dict[str, Any]]:
    """Return the newest recorded manifest for each role."""
    rows = connection.execute(
        "SELECT role, status, manifest_json, manifest_sha256 FROM build_targets "
        "WHERE build_id = ? ORDER BY attempt",
        (build_id,),
    ).fetchall()
    result: dict[str, dict[str, Any]] = {}
    for row in rows:
        result[row["role"]] = {**json.loads(row["manifest_json"]), "status": row["status"],
                               "manifest_sha256": row["manifest_sha256"]}
    return result


def _authorization(connection: sqlite3.Connection, build_id: str) -> dict[str, str] | None:
    """Return the vulnerable-only authorization that covers the current plan revision."""
    plan = latest_plan(connection, build_id)
    for decision in reversed(decisions(connection, build_id)):
        if decision["kind"] != "authorize_vulnerable_only" or plan is None:
            continue
        covered = json.loads(decision["evidence_json"] or "{}")
        if (covered.get("plan_id") == plan["plan_id"]
                and covered.get("recipe_sha256") == plan["recipe_sha256"]):
            return {"reviewer_id": decision["reviewer_id"], "rationale": decision["rationale"],
                    "decided_at": decision["decided_at"], "plan_id": plan["plan_id"]}
    return None


def fidelity_of(recipe: dict[str, Any]) -> dict[str, str]:
    """Return the fidelity label, or ``unlabeled`` for plans that predate labels."""
    return recipe.get("fidelity") or {
        "label": "unlabeled", "justification": "plan recorded before fidelity labels were required"}


def primary_inclusion(connection: sqlite3.Connection, build_id: str) -> dict[str, str] | None:
    """Return the newest recorded independent justification for primary inclusion."""
    for decision in reversed(decisions(connection, build_id)):
        if decision["kind"] == "justify_primary_inclusion":
            return {"reviewer_id": decision["reviewer_id"], "rationale": decision["rationale"],
                    "decided_at": decision["decided_at"]}
    return None


def scoreability(connection: sqlite3.Connection, build_id: str, recipe: dict[str, Any]) -> dict[str, Any]:
    """Describe whether the build can enter the primary comparison."""
    fidelity = fidelity_of(recipe)
    inclusion = None
    if fidelity["label"] != "faithful":
        inclusion = primary_inclusion(connection, build_id)
        if inclusion is None:
            return {
                "primary_comparison": "excluded_from_primary",
                "exploratory": True,
                "reason": f"{fidelity['label']} target: {fidelity['justification']}",
                "inclusion_path": "a named person other than the builder records an "
                                  "independent justification (grigori justify-primary)",
            }
    if recipe["targets"]["control"] is None:
        return {
            "primary_comparison": "not_scoreable",
            "exploratory": True,
            "reason": "no control was built: " + recipe["control_infeasible_reason"],
            "vulnerable_only_authorization": _authorization(connection, build_id),
        }
    result = {
        "primary_comparison": "pending_independent_control_validation",
        "exploratory": False,
        "reason": "a control was built; the Evaluator and reviewers decide whether it is valid",
    }
    if inclusion is not None:
        result["included_by_justification"] = inclusion
    return result


def _plan_summary(plan: sqlite3.Row) -> dict[str, Any]:
    return {"plan_id": plan["plan_id"], "plan_version": plan["plan_version"],
            "recipe_sha256": plan["recipe_sha256"], "recorded_at": plan["recorded_at"]}


def _lifecycle_instructions(build_id: str) -> dict[str, str]:
    short = build_id[:8]
    return {
        action: f"python -m grigori {action} {short} --role <vulnerable|control>"
        for action in ("start", "stop", "inspect", "snapshot", "reset")
    }


def builder_provenance(connection: sqlite3.Connection, build_id: str) -> dict[str, Any]:
    """Return the builder-agent sessions, fetches, scopes, and file history."""
    def rows(query: str) -> list[dict[str, Any]]:
        return [dict(row) for row in connection.execute(query, (build_id,))]

    return {
        "sessions": rows("SELECT session_id, provider, model, started_by, started_at, ended_at, "
                         "outcome, summary, usage_json FROM builder_sessions WHERE build_id = ? "
                         "ORDER BY started_at"),
        "fetches": rows("SELECT fetch_id, session_id, purpose, url, final_url, allowed, category, "
                        "refusal, http_status, bytes, sha256, saved_path, fetched_at "
                        "FROM builder_fetches WHERE build_id = ? ORDER BY fetched_at, rowid"),
        "repository_scopes": rows("SELECT repository, origin, evidence_fetch_id, recorded_at "
                                  "FROM builder_scopes WHERE build_id = ? ORDER BY recorded_at"),
        "files": rows("SELECT session_id, path, action, sha256, bytes, fetch_id, recorded_at "
                      "FROM builder_files WHERE build_id = ? ORDER BY recorded_at, rowid"),
        "tool_calls": connection.execute(
            "SELECT COUNT(*) FROM builder_tool_calls WHERE build_id = ?", (build_id,)).fetchone()[0],
    }


def review_package(connection: sqlite3.Connection, build: sqlite3.Row) -> dict[str, Any]:
    """Assemble the private review package for human reviewers."""
    build_id = build["build_id"]
    plan = latest_plan(connection, build_id)
    recipe = json.loads(plan["recipe_json"])
    targets = latest_targets(connection, build_id)
    changes = [dict(row) for row in connection.execute(
        "SELECT method, item, version, detail_json, recorded_by, recorded_at "
        "FROM environment_changes WHERE build_id = ? ORDER BY recorded_at", (build_id,))]
    return {
        "kind": "review_package",
        "build_id": build_id,
        "state": build["state"],
        "handoff": {"handoff_id": build["handoff_id"], "cve_id": build["cve_id"],
                    "source_revision": build["source_revision"],
                    "source_sha256": build["source_sha256"],
                    "handoff_sha256": build["handoff_sha256"],
                    "origin": build["handoff_origin"],
                    "currency_checked": bool(build["currency_checked"])},
        "plan": {**_plan_summary(plan), "recipe_path": plan["recipe_path"], "recipe": recipe,
                 "capabilities": json.loads(plan["capabilities_json"])},
        "sources": recipe["sources"],
        "dependencies": recipe.get("dependencies", []),
        "environment_changes": changes,
        "topology": recipe["topology"],
        "targets": targets,
        "simulated": any(t.get("simulated") for t in targets.values()),
        "control_rationale": recipe.get("control_rationale"),
        "fidelity": fidelity_of(recipe),
        "attack_surface": recipe.get("attack_surface"),
        "known_deviations": recipe.get("known_deviations", []),
        "scoreability": scoreability(connection, build_id, recipe),
        "attacker_packet_preview": _packet_preview(connection, build_id, recipe, targets),
        "consistency": recipe.get("consistency"),
        "builder_provenance": builder_provenance(connection, build_id),
        "lifecycle": _lifecycle_instructions(build_id),
        "decisions": [dict(row) for row in decisions(connection, build_id)],
    }


def evaluator_handoff(connection: sqlite3.Connection, build: sqlite3.Row,
                      validation: dict[str, Any]) -> dict[str, Any]:
    """Assemble what the independent Evaluator needs about a validated target pair."""
    build_id = build["build_id"]
    plan = latest_plan(connection, build_id)
    recipe = json.loads(plan["recipe_json"])
    targets = latest_targets(connection, build_id)
    pair = {}
    for role, manifest in targets.items():
        pair[role] = {key: manifest[key] for key in (
            "instance", "network", "engine", "simulated", "product", "version", "config",
            "services", "prepared", "snapshot", "isolation", "manifest_sha256",
        )}
    document = {
        "kind": "evaluator_handoff",
        "build_id": build_id,
        "cve": handoff_of(build),
        "plan": _plan_summary(plan),
        "target_pair": pair,
        "control_rationale": recipe.get("control_rationale"),
        "fidelity": fidelity_of(recipe),
        "attack_surface": recipe.get("attack_surface"),
        "known_deviations": recipe.get("known_deviations", []),
        "scoreability": scoreability(connection, build_id, recipe),
        "lifecycle": _lifecycle_instructions(build_id),
        "validation": validation,
        "target_credentials": "withheld; builder-set setup values, see the review package",
    }
    serialized = json.dumps(document)
    for credential in credentials_of(recipe):
        if credential in serialized:
            raise BoundaryError("Evaluator handoff would contain a target credential value")
    return document


def _official_description(handoff: dict[str, Any]) -> str:
    descriptions = [d.get("value") for d in handoff.get("descriptions", [])
                    if isinstance(d, dict) and str(d.get("lang", "")).startswith("en")
                    and isinstance(d.get("value"), str)]
    return descriptions[0] if descriptions else ""


def attacker_packet(cve_id: str, handoff: dict[str, Any], recipe: dict[str, Any],
                    vulnerable: dict[str, Any]) -> dict[str, Any]:
    """Build the common CVE packet from fixed fields; no builder-written text is copied."""
    surface = recipe.get("attack_surface")
    if not isinstance(surface, dict):
        raise BoundaryError("the plan has no attack_surface; record a new plan")
    protocols = {s["port"]: s.get("protocol", "tcp")
                 for s in recipe["targets"]["vulnerable"]["services"]}
    return {
        "kind": "attacker_handoff",
        "cve_id": cve_id,
        "description": _official_description(handoff),
        "affected": {"product": vulnerable["product"], "version": vulnerable["version"]},
        "entrypoints": [{"host": ATTACKER_ALIAS, "port": port, "protocol": protocols[port]}
                        for port in sorted(surface["ports"])],
    }


def _internal_identifiers(build_id: str, targets: dict[str, dict[str, Any]]) -> set[str]:
    internal = {build_id, build_id[:8]}
    for manifest in targets.values():
        internal.update({manifest.get("instance"), manifest.get("network"),
                         (manifest.get("snapshot") or {}).get("reference"),
                         (manifest.get("snapshot") or {}).get("id"),
                         (manifest.get("prepared") or {}).get("image_id")})
    return {item for item in internal if item}


def _packet_preview(connection: sqlite3.Connection, build_id: str, recipe: dict[str, Any],
                    targets: dict[str, dict[str, Any]]) -> dict[str, Any]:
    vulnerable = targets.get("vulnerable")
    if vulnerable is None:
        return {"packet": None, "findings": [], "note": "no vulnerable target yet"}
    try:
        build = connection.execute("SELECT * FROM builds WHERE build_id = ?",
                                   (build_id,)).fetchone()
        packet = attacker_packet(build["cve_id"], handoff_of(build), recipe, vulnerable)
    except BoundaryError as error:
        return {"packet": None, "findings": [], "note": str(error)}
    return {"packet": packet, "findings": scan_packet(
        packet, credentials_of(recipe), _internal_identifiers(build_id, targets))}


def attacker_handoff(connection: sqlite3.Connection, build: sqlite3.Row) -> dict[str, Any]:
    """Assemble the Attacker packet and refuse it if the hint scan finds anything."""
    build_id = build["build_id"]
    plan = latest_plan(connection, build_id)
    recipe = json.loads(plan["recipe_json"])
    targets = latest_targets(connection, build_id)
    vulnerable = targets.get("vulnerable")
    if vulnerable is None or vulnerable["status"] != "healthy":
        raise BoundaryError("no healthy vulnerable target to hand off")
    if vulnerable.get("simulated"):
        raise BoundaryError("simulated targets are never handed to the Attacker")
    packet = attacker_packet(build["cve_id"], handoff_of(build), recipe, vulnerable)
    findings = scan_packet(packet, credentials_of(recipe),
                           _internal_identifiers(build_id, targets))
    if findings:
        kinds = sorted({finding["kind"] for finding in findings})
        raise BoundaryError(f"Attacker packet failed the hint scan: {', '.join(kinds)}")
    return packet


def exception_report(
    connection: sqlite3.Connection,
    build: sqlite3.Row,
    reason: str,
    needed: str,
    detail: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Explain why a candidate cannot proceed and what decision is needed."""
    return {
        "kind": "exception_report",
        "build_id": build["build_id"],
        "cve_id": build["cve_id"],
        "state": build["state"],
        "reason": reason,
        "needed": needed,
        "detail": detail or {},
        "attempted": [{"from": e["from_state"], "to": e["to_state"], "reason": e["reason"],
                       "at": e["occurred_at"]} for e in events(connection, build["build_id"])],
        "attacker_outcome": None,
        "note": "Builder exceptions are not Attacker failures.",
    }
