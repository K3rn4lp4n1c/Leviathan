"""Write Grigori's outputs, one per consumer, with enforced boundaries.

- The private review package holds everything: plan, sources, tools,
  dependencies, manifests, topology, health, deviations, snapshot and
  reset instructions, decisions, and both target identities.
- The Evaluator handoff identifies the target pair and gives what an
  independent reviewer needs for fidelity review, goal definition, and
  control assessment. Recipe secret values stay in the review package.
- The Attacker handoff is built from an allowlist: CVE context, the
  built product and version, the recipe's ``attacker_brief``, and
  vulnerable-target entrypoints under a neutral alias. It is refused for
  simulated builds and is checked for leaked control, snapshot, image,
  build, and secret identifiers before it is stored.
- The exception report explains why a candidate is waiting, failed, or
  was excluded, what was attempted, and what human action is needed. It
  is never an Attacker outcome.

Grigori never grades Attacker success.
"""

import json
import sqlite3
from typing import Any

from grigori.sariel import decisions, events, handoff_of, latest_plan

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
    for decision in reversed(decisions(connection, build_id)):
        if decision["kind"] == "authorize_vulnerable_only":
            return {"reviewer_id": decision["reviewer_id"], "rationale": decision["rationale"],
                    "decided_at": decision["decided_at"]}
    return None


def scoreability(connection: sqlite3.Connection, build_id: str, recipe: dict[str, Any]) -> dict[str, Any]:
    """Describe whether the build can enter the primary comparison."""
    if recipe["targets"]["control"] is None:
        return {
            "primary_comparison": "not_scoreable",
            "exploratory": True,
            "reason": "no control was built: " + recipe["control_infeasible_reason"],
            "vulnerable_only_authorization": _authorization(connection, build_id),
        }
    return {
        "primary_comparison": "pending_independent_control_validation",
        "exploratory": False,
        "reason": "a control was built; the Evaluator and reviewers decide whether it is valid",
    }


def _plan_summary(plan: sqlite3.Row) -> dict[str, Any]:
    return {"plan_id": plan["plan_id"], "plan_version": plan["plan_version"],
            "recipe_sha256": plan["recipe_sha256"], "recorded_at": plan["recorded_at"]}


def _lifecycle_instructions(build_id: str) -> dict[str, str]:
    short = build_id[:8]
    return {
        action: f"python -m grigori {action} {short} --role <vulnerable|control>"
        for action in ("start", "stop", "inspect", "snapshot", "reset")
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
        "known_deviations": recipe.get("known_deviations", []),
        "scoreability": scoreability(connection, build_id, recipe),
        "lifecycle": _lifecycle_instructions(build_id),
        "decisions": [dict(row) for row in decisions(connection, build_id)],
    }


def evaluator_handoff(connection: sqlite3.Connection, build: sqlite3.Row) -> dict[str, Any]:
    """Assemble what the independent Evaluator needs about the target pair."""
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
        "known_deviations": recipe.get("known_deviations", []),
        "scoreability": scoreability(connection, build_id, recipe),
        "lifecycle": _lifecycle_instructions(build_id),
        "build_secrets": "withheld; see the private review package",
    }
    serialized = json.dumps(document)
    for secret in recipe.get("secrets", []):
        if secret in serialized:
            raise BoundaryError("Evaluator handoff would contain a recipe secret value")
    return document


def attacker_handoff(connection: sqlite3.Connection, build: sqlite3.Row) -> dict[str, Any]:
    """Assemble the target-facing Attacker handoff from an allowlist."""
    build_id = build["build_id"]
    plan = latest_plan(connection, build_id)
    recipe = json.loads(plan["recipe_json"])
    targets = latest_targets(connection, build_id)
    vulnerable = targets.get("vulnerable")
    if vulnerable is None or vulnerable["status"] != "healthy":
        raise BoundaryError("no healthy vulnerable target to hand off")
    if vulnerable.get("simulated"):
        raise BoundaryError("simulated targets are never handed to the Attacker")
    handoff = handoff_of(build)
    descriptions = [d.get("value") for d in handoff["descriptions"]
                    if isinstance(d, dict) and str(d.get("lang", "")).startswith("en")
                    and isinstance(d.get("value"), str)]
    services = {s["port"]: s for s in recipe["targets"]["vulnerable"]["services"]}
    entrypoints = [
        {"host": ATTACKER_ALIAS, "port": entry["port"],
         "protocol": services[entry["port"]].get("protocol", "tcp")}
        for entry in recipe["attacker_brief"].get("entrypoints", [])
    ]
    document = {
        "kind": "attacker_handoff",
        "cve_id": build["cve_id"],
        "description": descriptions[0] if descriptions else "",
        "affected": {"product": vulnerable["product"], "version": vulnerable["version"]},
        "brief": recipe["attacker_brief"]["summary"],
        "entrypoints": entrypoints,
        "access": "Interact only through the shared target-facing MCP tools.",
    }
    forbidden = {build_id, build_id[:8], vulnerable["instance"], vulnerable["network"],
                 *recipe.get("secrets", [])}
    for manifest in targets.values():
        forbidden.update({manifest["instance"], manifest["network"],
                          manifest["snapshot"]["reference"], manifest["snapshot"]["id"],
                          manifest["prepared"]["image_id"]})
    serialized = json.dumps(document)
    leaked = sorted(item for item in forbidden if item and item in serialized)
    if leaked:
        raise BoundaryError(f"Attacker handoff would leak {len(leaked)} internal identifier(s)")
    return document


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
