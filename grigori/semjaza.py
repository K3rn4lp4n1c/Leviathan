"""Drive Builder work from handoff intake to reviewer decision.

Each public function performs one step for one build and commits it, so
human review of one target never blocks another and a restart resumes
from the stored state. ``reconcile`` runs at the start of every CLI
command: it re-checks database-sourced handoffs for withdrawal or
supersession, and it lists builds waiting on people.

``require_current`` enforces Collector eligibility for the whole
lifecycle, not only at intake: planning, provisioning, starting or
resetting a target, collecting consistency evidence, validating, and
exporting the downstream handoffs all refuse a build whose handoff is
withdrawn (tombstoned or REJECTED), superseded by a newer source record
revision, or held by the Collector.
"""

import json
import os
import sqlite3
import subprocess
from pathlib import Path
from typing import Any
from uuid import uuid4

from grigori import araqiel, ezeqeel, kokabiel, penemue, ramiel, sariel, tamiel
from grigori.azazel import ENGINES, Engine, EngineError
from mephisto import HandoffRejected, active_hold, check_currency, validate_handoff
from mephisto.faust import canonical_sha256

PLANNABLE = frozenset({
    "received", "assessing", "awaiting_tools", "planned", "build_failed", "changes_requested",
})
RESTARTS = frozenset({"start", "reset"})
DOWNSTREAM = frozenset({"evaluator_handoff", "attacker_handoff"})


def _reject(connection: sqlite3.Connection, origin: str, error: HandoffRejected,
            payload: Any) -> dict[str, Any]:
    sariel.record_rejection(connection, origin, error.kind, error.reason, payload)
    return {"accepted": False, "kind": error.kind, "reason": error.reason}


def intake_document(
    connection: sqlite3.Connection, payload: Any, origin: str, check: bool
) -> dict[str, Any]:
    """Validate one handoff and register it as a build."""
    try:
        handoff = validate_handoff(payload)
        if check:
            check_currency(handoff, connection)
    except HandoffRejected as error:
        with connection:
            return _reject(connection, origin, error, payload)
    with connection:
        try:
            build_id, created = sariel.create_build(connection, handoff, origin, check)
        except sariel.StateError as error:
            return _reject(connection, origin, HandoffRejected("malformed", str(error)), payload)
    return {"accepted": True, "build_id": build_id, "created": created, "cve_id": handoff.cve_id}


def intake_file(connection: sqlite3.Connection, path: Path, check: bool) -> dict[str, Any]:
    """Load a handoff from a JSON file, for work without a Goetia run."""
    origin = f"file:{path}"
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        with connection:
            return _reject(connection, origin, HandoffRejected("malformed", str(error)), None)
    return intake_document(connection, payload, origin, check)


def intake_database(
    connection: sqlite3.Connection, cve_id: str | None = None
) -> list[dict[str, Any]]:
    """Register published handoffs not yet received or refused, optionally for one CVE."""
    results = []
    rows = connection.execute(
        "SELECT h.handoff_id, h.payload FROM handoffs AS h "
        "WHERE NOT EXISTS (SELECT 1 FROM builds AS b WHERE b.handoff_id = h.handoff_id) "
        "AND (? IS NULL OR (json_valid(h.payload) AND json_extract(h.payload, '$.record_id') = ?)) "
        "ORDER BY h.handoff_id",
        (cve_id, cve_id),
    ).fetchall()
    for row in rows:
        try:
            payload = json.loads(row["payload"])
        except json.JSONDecodeError:
            payload = row["payload"]
        digest = canonical_sha256(payload)
        seen = connection.execute(
            "SELECT 1 FROM intake_rejections WHERE handoff_id = ? AND payload_sha256 = ? "
            "AND kind IN ('malformed', 'unsupported')",
            (row["handoff_id"], digest),
        ).fetchone()
        if seen:
            continue
        if isinstance(payload, dict) and payload.get("handoff_id") != row["handoff_id"]:
            with connection:
                results.append(_reject(connection, "database", HandoffRejected(
                    "malformed", "payload handoff_id does not match its table row"), payload))
            continue
        results.append(intake_document(connection, payload, "database", check=True))
    return results


def handoff_problem(connection: sqlite3.Connection, build: sqlite3.Row) -> str | None:
    """Return why a build's handoff is no longer current, or ``None``.

    Every build is checked for a tombstone and for a newer source record
    revision of its CVE. Database-sourced builds also get the full currency
    check (their exact source revision and hash must still be recorded).
    """
    try:
        handoff = validate_handoff(sariel.handoff_of(build))
        if build["currency_checked"]:
            check_currency(handoff, connection)
    except HandoffRejected as error:
        return f"handoff no longer current ({error.kind}): {error.reason}"
    tombstone = connection.execute("SELECT reason FROM handoff_tombstones WHERE handoff_id = ?",
                                   (build["handoff_id"],)).fetchone()
    if tombstone:
        return f"handoff no longer current (withdrawn): handoff is tombstoned: {tombstone[0]}"
    latest = connection.execute("SELECT MAX(revision) FROM source_records WHERE record_id = ?",
                                (build["cve_id"],)).fetchone()[0]
    if latest is not None and latest > build["source_revision"]:
        return (f"handoff no longer current (stale): source record {build['cve_id']} was "
                f"superseded by revision {latest}")
    return None


def require_current(connection: sqlite3.Connection, build: sqlite3.Row, action: str) -> None:
    """Refuse ``action`` for an excluded build or a withdrawn, superseded, or held handoff."""
    if build["state"] in sariel.TERMINAL:
        raise sariel.StateError(f"build {build['build_id']} is {build['state']}; cannot {action}")
    problem = handoff_problem(connection, build)
    if problem:
        raise sariel.StateError(f"cannot {action}: {problem}")
    hold = active_hold(connection, build["handoff_id"])
    if hold:
        raise sariel.StateError(f"cannot {action}: the handoff for {build['cve_id']} is held "
                                f"by the Collector: {hold}")


def reconcile(connection: sqlite3.Connection) -> dict[str, Any]:
    """Re-check handoff currency and summarize work by state."""
    excluded = []
    with connection:
        for build in sariel.list_builds(connection):
            if build["state"] in sariel.TERMINAL or build["state"] == "building":
                continue
            reason = handoff_problem(connection, build)
            if reason:
                sariel.transition(connection, build["build_id"], "excluded", "grigori", reason)
                refreshed = sariel.get_build(connection, build["build_id"])
                sariel.store_output(connection, build["build_id"], "exception_report",
                                    penemue.exception_report(
                                        connection, refreshed, reason,
                                        "No action unless a new handoff is issued."))
                excluded.append(build["build_id"])
    builds = sariel.list_builds(connection)
    counts: dict[str, int] = {}
    for build in builds:
        counts[build["state"]] = counts.get(build["state"], 0) + 1
    return {
        "counts": counts,
        "excluded_now": excluded,
        "waiting_on_human": [(b["build_id"], b["cve_id"], b["state"]) for b in builds
                             if b["state"] in sariel.WAITING_ON_HUMAN],
        "building": [(b["build_id"], b["cve_id"]) for b in builds if b["state"] == "building"],
    }


def plan_build(
    connection: sqlite3.Connection,
    build_id: str,
    recipe_path: Path,
    actor: str,
    inventory: dict[str, Any] | None = None,
    simulate: bool = False,
    author: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate a recipe, record it as the next plan version, and route the build.

    A simulated plan records missing tools without waiting for them; only
    the simulated engine may build it. ``author`` identifies a builder-agent
    session; plans without one are recorded as written by a person.
    """
    build = sariel.get_build(connection, build_id)
    build_id = build["build_id"]
    if build["state"] not in PLANNABLE:
        raise sariel.StateError(f"build {build_id} is {build['state']}; it cannot be planned now")
    require_current(connection, build, "plan this build")
    with connection:
        if build["state"] != "assessing":
            sariel.transition(connection, build_id, "assessing", actor, "assessing a build plan")
    try:
        recipe = json.loads(recipe_path.read_text(encoding="utf-8"))
        araqiel.validate_recipe(recipe, build["cve_id"])
    except (OSError, json.JSONDecodeError, araqiel.RecipeError) as error:
        with connection:
            sariel.record_event(connection, build_id, "assessing", "assessing", actor,
                                f"recipe rejected: {error}")
        return {"build_id": build_id, "state": "assessing", "recipe_error": str(error)}

    inventory = inventory if inventory is not None else kokabiel.discover()
    approved = kokabiel.approved_tools(connection)
    missing = kokabiel.missing_capabilities(recipe["required_tools"], inventory, approved)
    if recipe["engine"] not in ENGINES:
        missing.append({"tool": recipe["engine"], "problem": "no Grigori engine implements it yet"})
    with connection:
        version = connection.execute(
            "SELECT COALESCE(MAX(plan_version), 0) + 1 FROM build_plans WHERE build_id = ?",
            (build_id,),
        ).fetchone()[0]
        connection.execute(
            "INSERT INTO build_plans (plan_id, build_id, plan_version, recipe_path, recipe_json, "
            "recipe_sha256, capabilities_json, recorded_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (f"{build_id}:plan:{version}", build_id, version, str(recipe_path.resolve()),
             json.dumps(recipe, sort_keys=True), canonical_sha256(recipe),
             json.dumps({"inventory": inventory, "approved": sorted(approved),
                         "missing": missing, "simulated": simulate,
                         "author": author or {"kind": "person", "actor": actor}},
                        sort_keys=True),
             sariel.utc_now()),
        )
        plan = sariel.latest_plan(connection, build_id)
        authorized = vulnerable_only_authorization(connection, build_id, plan) is not None
        if missing and not simulate:
            reason = "required capabilities are missing or unapproved"
            sariel.transition(connection, build_id, "awaiting_tools", actor, reason,
                              {"missing": missing, "plan_version": version})
            needed = ("Install or approve the listed tools (python -m grigori approve-tool), "
                      "then re-run plan.")
        elif recipe["targets"]["control"] is None and not authorized:
            reason = "control is infeasible: " + recipe["control_infeasible_reason"]
            sariel.transition(connection, build_id, "awaiting_decision", actor, reason,
                              {"plan_version": version})
            needed = ("Decide whether to build the vulnerable target alone "
                      "(python -m grigori authorize-vulnerable-only) or exclude it.")
        else:
            sariel.transition(connection, build_id, "planned", actor,
                              f"plan version {version} recorded", {"plan_version": version})
            return {"build_id": build_id, "state": "planned", "plan_version": version}
        refreshed = sariel.get_build(connection, build_id)
        sariel.store_output(connection, build_id, "exception_report", penemue.exception_report(
            connection, refreshed, reason, needed, {"missing": missing}))
        return {"build_id": build_id, "state": refreshed["state"], "plan_version": version,
                "reason": reason, "needed": needed}


def plan_author(plan: sqlite3.Row) -> dict[str, Any]:
    """Return who wrote a plan: a person, or a builder-agent session and model."""
    return json.loads(plan["capabilities_json"]).get("author") or {"kind": "person"}


def _names(build_id: str, role: str) -> tuple[str, str]:
    short = build_id[:8]
    return f"leviathan-{short}-{role}", f"leviathan-{short}-{role}-net"


def verify_target(engine: Engine, manifest: dict[str, Any], build_id: str,
                  role: str) -> dict[str, Any]:
    """Check that a running target is the recorded one and is still isolated.

    The container must be running from the recorded baseline snapshot, carry
    this build's labels, and be attached only to its recorded internal
    network; then the full isolation check (including the egress probe)
    runs again.
    """
    observed = engine.inspect(manifest["instance"])
    expected = {"state": "running", "image": manifest["snapshot"]["id"],
                "networks": [manifest["network"]],
                "labels": {"leviathan.build": build_id, "leviathan.role": role}}
    mismatches = [key for key in ("state", "image", "networks", "labels")
                  if observed.get(key) != expected[key]]
    isolation = engine.isolation(manifest["instance"], manifest["network"])
    return {"identity": {"matches": not mismatches, "mismatches": mismatches,
                         "expected": expected,
                         "observed": {key: observed.get(key) for key in expected}},
            "isolation": isolation,
            "ok": not mismatches and bool(isolation.get("isolated"))}


def _build_role(
    connection: sqlite3.Connection, build_id: str, plan: sqlite3.Row,
    recipe: dict[str, Any], role: str, engine: Engine, actor: str,
    inputs: dict[str, Any] | None = None,
) -> bool:
    spec = recipe["targets"][role]
    instance, network = _names(build_id, role)
    labels = {"leviathan.build": build_id, "leviathan.role": role}
    attempt = connection.execute(
        "SELECT COALESCE(MAX(attempt), 0) + 1 FROM build_targets WHERE build_id = ? AND role = ?",
        (build_id, role),
    ).fetchone()[0]
    short = build_id[:8]
    log_start = len(engine.log)
    manifest: dict[str, Any] = {
        "role": role, "attempt": attempt, "plan_id": plan["plan_id"],
        "plan_version": plan["plan_version"], "recipe_sha256": plan["recipe_sha256"],
        "engine": engine.name, "simulated": engine.simulated,
        "product": spec["product"], "version": spec["version"],
        "config": spec.get("config", {}), "env_keys": sorted(spec.get("env", {})),
        "services": spec["services"], "artifacts": spec.get("artifacts", []),
        "instance": instance, "network": network,
        "builder": plan_author(plan),
        "eligibility": ramiel.latest(connection, build_id),
        "fidelity": penemue.fidelity_of(recipe),
        "prepared": {"image_id": None}, "snapshot": {"reference": None, "id": None},
        "known_deviations": recipe.get("known_deviations", []),
        "build_inputs": inputs,
    }
    healthy = False
    try:
        recipe_dir = Path(plan["recipe_path"]).parent
        if inputs is not None and tamiel.build_inputs(spec, recipe_dir) != inputs:
            raise EngineError("the build inputs changed after the content scan; re-run build")
        manifest["network_record"] = engine.create_network(network, labels)
        manifest["prepared"] = engine.prepare(
            spec, Path(plan["recipe_path"]).parent,
            f"leviathan-target:{short}-{role}-p{plan['plan_version']}")
        engine.start(instance, network, manifest["prepared"]["image"], spec, labels)
        manifest["health"] = engine.health(instance, spec)
        manifest["isolation"] = engine.isolation(instance, network)
        reference = f"leviathan-snapshot:{short}-{role}-a{attempt}-baseline"
        manifest["snapshot"] = {"reference": reference, "id": engine.snapshot(instance, reference)}
        engine.reset(instance, network, manifest["snapshot"]["id"], spec, labels)
        manifest["reset_check"] = engine.health(instance, spec)
        manifest["reset_verification"] = verify_target(engine, manifest, build_id, role)
        problems = [h["service"] for h in manifest["health"] + manifest["reset_check"]
                    if not h["healthy"]]
        reset_isolation = manifest["reset_verification"]["isolation"]
        if not manifest["isolation"]["isolated"] or not reset_isolation.get("isolated"):
            failed = (manifest["isolation"] if not manifest["isolation"]["isolated"]
                      else reset_isolation)
            egress = failed.get("egress_probe") or {}
            detail = egress.get("error") or ", ".join(egress.get("reached", []))
            where = "" if failed is manifest["isolation"] else " after reset"
            manifest["failure"] = (f"target is not isolated{where}"
                                   + (f": {detail}" if detail else ""))
        elif not manifest["reset_verification"]["identity"]["matches"]:
            manifest["failure"] = ("the reset target does not match the recorded snapshot: "
                                   + ", ".join(manifest["reset_verification"]["identity"]
                                               ["mismatches"]))
        elif problems:
            manifest["failure"] = f"unhealthy services: {', '.join(sorted(set(problems)))}"
        else:
            healthy = True
    except (EngineError, OSError, subprocess.SubprocessError) as error:
        manifest["failure"] = f"{type(error).__name__}: {error}"
    manifest["steps"] = engine.log[log_start:]
    manifest["recorded_at"] = sariel.utc_now()
    with connection:
        connection.execute(
            "INSERT INTO build_targets (target_id, build_id, plan_id, role, attempt, status, "
            "manifest_json, manifest_sha256, recorded_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (f"{build_id}:{role}:{attempt}", build_id, plan["plan_id"], role, attempt,
             "healthy" if healthy else "failed", json.dumps(manifest, sort_keys=True),
             canonical_sha256(manifest), manifest["recorded_at"]),
        )
        if manifest["prepared"].get("image_id") and not engine.simulated:
            kokabiel.record_environment_change(
                connection, build_id, f"{engine.name} {manifest['prepared']['method']}",
                manifest["prepared"]["image"], manifest["prepared"]["image_id"], actor,
                {"role": role, "attempt": attempt})
    return healthy


def run_build(
    connection: sqlite3.Connection, build_id: str, engine: Engine, actor: str
) -> dict[str, Any]:
    """Build the vulnerable target and, if planned, its control."""
    build = sariel.get_build(connection, build_id)
    build_id = build["build_id"]
    if build["state"] != "planned":
        raise sariel.StateError(f"build {build_id} is {build['state']}; only planned builds run")
    require_current(connection, build, "provision targets")
    plan = sariel.latest_plan(connection, build_id)
    recipe = json.loads(plan["recipe_json"])
    if (recipe["targets"]["control"] is None
            and vulnerable_only_authorization(connection, build_id, plan) is None):
        raise sariel.StateError(f"plan {plan['plan_id']} has no control and no vulnerable-only "
                                "authorization for this plan revision")
    if not engine.simulated and engine.name != recipe["engine"]:
        raise sariel.StateError(f"recipe needs engine {recipe['engine']}, not {engine.name}")
    if json.loads(plan["capabilities_json"]).get("simulated") and not engine.simulated:
        raise sariel.StateError("this plan was recorded for simulation; re-run plan without --simulate")
    with connection:
        sariel.transition(connection, build_id, "building", actor,
                          f"building plan version {plan['plan_version']} with {engine.name}")
    if ramiel.latest(connection, build_id) is None:
        refreshed = sariel.get_build(connection, build_id)
        with connection:
            ramiel.record(connection, refreshed, actor, ramiel.evaluate(connection, refreshed),
                          "eligibility assessed at build time")
    recipe_dir = Path(plan["recipe_path"]).parent
    findings = tamiel.scan(connection, build_id, recipe, recipe_dir,
                           tracked=plan_author(plan).get("kind") == "agent")
    inputs = {role: tamiel.build_inputs(spec, recipe_dir)
              for role, spec in recipe["targets"].items() if spec is not None}
    if findings:
        reason = f"content scan found {len(findings)} problem(s) in the target content"
        with connection:
            sariel.transition(connection, build_id, "build_failed", actor, reason,
                              {"findings": findings})
            refreshed = sariel.get_build(connection, build_id)
            sariel.store_output(connection, build_id, "exception_report", penemue.exception_report(
                connection, refreshed, reason,
                "Remove hints and untraceable files from the build contexts, then re-plan.",
                {"findings": findings}))
        return {"build_id": build_id, "state": "build_failed", "findings": findings}
    roles = ["vulnerable"] + (["control"] if recipe["targets"]["control"] is not None else [])
    with connection:
        sariel.record_event(connection, build_id, "building", "building", actor,
                            "content scan passed; build inputs recorded",
                            {"build_inputs": inputs})
    failed = [role for role in roles
              if not _build_role(connection, build_id, plan, recipe, role, engine, actor,
                                 inputs[role])]
    with connection:
        if failed:
            reason = f"build failed for: {', '.join(failed)}"
            sariel.transition(connection, build_id, "build_failed", actor, reason)
            refreshed = sariel.get_build(connection, build_id)
            sariel.store_output(connection, build_id, "exception_report", penemue.exception_report(
                connection, refreshed, reason,
                "Inspect the failed manifests, revise the recipe, and re-run plan; or exclude.",
                {"targets": penemue.latest_targets(connection, build_id)}))
            return {"build_id": build_id, "state": "build_failed", "failed": failed}
        sariel.transition(connection, build_id, "ready_for_review", actor,
                          "targets built, healthy, isolated, snapshotted, and reset-checked")
        refreshed = sariel.get_build(connection, build_id)
        output = sariel.store_output(connection, build_id, "review_package",
                                     penemue.review_package(connection, refreshed))
    return {"build_id": build_id, "state": "ready_for_review", "review_package": output}


def lifecycle(
    connection: sqlite3.Connection, build_id: str, role: str, action: str,
    engine: Engine, actor: str,
) -> dict[str, Any]:
    """Start, stop, inspect, snapshot, or reset one built target.

    Start and reset require a current, unheld handoff. After either, the
    target is verified again (``verify_target``); a target that no longer
    matches its record or is not isolated is stopped and the action fails.
    """
    build = sariel.get_build(connection, build_id)
    build_id = build["build_id"]
    if action in RESTARTS:
        require_current(connection, build, f"{action} a target")
    manifest = penemue.latest_targets(connection, build_id).get(role)
    if manifest is None or manifest["status"] != "healthy":
        raise sariel.StateError(f"build {build_id} has no healthy {role} target")
    plan = sariel.latest_plan(connection, build_id)
    spec = json.loads(plan["recipe_json"])["targets"][role]
    labels = {"leviathan.build": build_id, "leviathan.role": role}
    instance, network = manifest["instance"], manifest["network"]
    result: dict[str, Any] = {"build_id": build_id, "role": role, "action": action}
    if action == "start":
        engine.resume(instance)
    elif action == "stop":
        engine.stop(instance)
    elif action == "inspect":
        result["inspect"] = engine.inspect(instance)
        result["isolation"] = engine.isolation(instance, network)
    elif action == "snapshot":
        reference = f"leviathan-snapshot:{build_id[:8]}-{role}-{sariel.utc_now()[:19].replace(':', '')}"
        result["snapshot"] = {"reference": reference.lower(), "id": engine.snapshot(instance, reference.lower())}
    elif action == "reset":
        snapshot = manifest["snapshot"]["id"]
        engine.reset(instance, network, snapshot, spec, labels)
        result["snapshot"] = snapshot
        result["health"] = engine.health(instance, spec)
    else:
        raise ValueError(f"unknown lifecycle action {action!r}")
    if action in RESTARTS:
        result["verification"] = verify_target(engine, manifest, build_id, role)
        if not result["verification"]["ok"]:
            engine.stop(instance)
            result["stopped"] = True
            with connection:
                sariel.record_event(connection, build_id, build["state"], build["state"], actor,
                                    f"lifecycle {action} on {role} failed verification; "
                                    "target stopped", {**result, "lifecycle": action})
            raise sariel.StateError(
                f"{role} target failed verification after {action} and was stopped: "
                f"identity mismatches {result['verification']['identity']['mismatches']}, "
                f"isolated {result['verification']['isolation'].get('isolated')}")
    if action != "inspect":
        with connection:
            sariel.record_event(connection, build_id, build["state"], build["state"], actor,
                                f"lifecycle {action} on {role}", {**result, "lifecycle": action})
    return result


def review(
    connection: sqlite3.Connection, build_id: str, verdict: str, reviewer: str, rationale: str
) -> dict[str, Any]:
    """Record a reviewer's approve, request_changes, or reject decision."""
    build = sariel.get_build(connection, build_id)
    build_id = build["build_id"]
    if build["state"] != "ready_for_review":
        raise sariel.StateError(f"build {build_id} is {build['state']}, not ready_for_review")
    target = {"approve": "approved", "request_changes": "changes_requested", "reject": "excluded"}
    if verdict not in target:
        raise ValueError("verdict must be approve, request_changes, or reject")
    result: dict[str, Any] = {"build_id": build_id}
    evidence = approval_evidence(connection, build_id) if verdict == "approve" else {}
    with connection:
        sariel.record_decision(connection, build_id, verdict, reviewer, rationale, evidence)
        sariel.transition(connection, build_id, target[verdict], reviewer, rationale)
        refreshed = sariel.get_build(connection, build_id)
        if verdict == "approve":
            result["evidence"] = evidence
            result["next"] = ("collect consistency evidence (python -m grigori consistency), "
                              "then an independent person validates (python -m grigori validate)")
        elif verdict == "reject":
            sariel.store_output(connection, build_id, "exception_report", penemue.exception_report(
                connection, refreshed, f"rejected by reviewer: {rationale}",
                "No action; the candidate is excluded."))
    result["state"] = target[verdict]
    return result


def _output_hash(connection: sqlite3.Connection, build_id: str, kind: str) -> str | None:
    row = connection.execute(
        "SELECT payload_sha256 FROM build_outputs WHERE build_id = ? AND kind = ? "
        "ORDER BY created_at DESC, rowid DESC LIMIT 1", (build_id, kind)).fetchone()
    return row[0] if row else None


def approval_evidence(connection: sqlite3.Connection, build_id: str) -> dict[str, Any]:
    """Return the hashes an approval covers: plan, manifests, and the review package."""
    plan = sariel.latest_plan(connection, build_id)
    return {
        "plan": {"plan_id": plan["plan_id"], "recipe_sha256": plan["recipe_sha256"]},
        "manifests": {role: manifest["manifest_sha256"]
                      for role, manifest in penemue.latest_targets(connection, build_id).items()},
        "payloads": {"review_package": _output_hash(connection, build_id, "review_package")},
    }


def collect_consistency(connection: sqlite3.Connection, build_id: str, engine: Engine,
                        actor: str, fetch: ezeqeel.DiffFetcher | None = None) -> dict[str, Any]:
    """Run the consistency checks on the built targets and store the evidence."""
    build = sariel.get_build(connection, build_id)
    build_id = build["build_id"]
    if build["state"] not in ("ready_for_review", "approved"):
        raise sariel.StateError(f"build {build_id} is {build['state']}; evidence is collected "
                                "for built targets that are ready for review or approved")
    require_current(connection, build, "collect consistency evidence")
    plan = sariel.latest_plan(connection, build_id)
    recipe = json.loads(plan["recipe_json"])
    if "consistency" not in recipe:
        raise sariel.StateError("the plan has no consistency section; record a new plan")
    targets = penemue.latest_targets(connection, build_id)
    token = os.environ.get("GITHUB_TOKEN") or ramiel.read_env(
        Path(".env"), frozenset({"GITHUB_TOKEN"})).get("GITHUB_TOKEN")
    fetch = fetch or ezeqeel.github_diff(token)
    verified = {}
    for role, target in targets.items():
        if target["status"] != "healthy":
            continue
        try:
            verified[role] = verify_target(engine, target, build_id, role)
        except EngineError as error:
            verified[role] = {"ok": False, "error": str(error)[-500:]}
    target_check = {"status": "pass" if verified and all(v["ok"] for v in verified.values())
                    else "fail", "roles": verified}
    collected = ezeqeel.collect(sariel.handoff_of(build), recipe, targets, engine, fetch,
                                fix_designations(connection, build_id))
    collected["checks"] = {**collected["checks"], "target_identity_isolation": target_check}
    collected["consistent"] = collected["consistent"] and target_check["status"] == "pass"
    evidence = {
        "kind": "consistency_evidence", "build_id": build_id, "cve_id": build["cve_id"],
        "plan_id": plan["plan_id"], "recipe_sha256": plan["recipe_sha256"],
        "manifests": {role: t["manifest_sha256"] for role, t in targets.items()},
        **collected,
        "collected_by": actor, "collected_at": sariel.utc_now(),
    }
    evidence_id = str(uuid4())
    with connection:
        connection.execute(
            "INSERT INTO consistency_evidence (evidence_id, build_id, plan_id, consistent, "
            "evidence_json, evidence_sha256, collected_by, collected_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (evidence_id, build_id, plan["plan_id"], int(evidence["consistent"]),
             json.dumps(evidence, sort_keys=True), canonical_sha256(evidence), actor,
             evidence["collected_at"]))
    return {"evidence_id": evidence_id, "consistent": evidence["consistent"],
            "checks": ezeqeel.summary(evidence), "evidence": evidence}


def fix_designations(connection: sqlite3.Connection, build_id: str) -> list[dict[str, Any]]:
    """Return the fix designations recorded for a build, oldest first."""
    return [dict(row) for row in connection.execute(
        "SELECT * FROM fix_designations WHERE build_id = ? ORDER BY designated_at, rowid",
        (build_id,))]


NEEDS_PERSON = "designate-fix"


def consistency_blockers(evidence: dict[str, Any]) -> dict[str, list[str]]:
    """Split failing checks into ones the builder can fix and ones a person must."""
    blockers: dict[str, list[str]] = {"builder": [], "person": []}
    if evidence.get("error"):
        blockers["builder"].append("targets")
    for name, check in (evidence.get("checks") or {}).items():
        if check.get("status") == "pass":
            continue
        who = "person" if NEEDS_PERSON in str(check.get("error") or "") else "builder"
        blockers[who].append(name)
    return blockers


def reopen_after_consistency(connection: sqlite3.Connection, build_id: str, actor: str,
                             evidence: dict[str, Any]) -> str | None:
    """Reopen a build for its builder after the builder's consistency check fails.

    A build reaches ``ready_for_review`` once its targets build, before
    consistency is checked. If the builder's own check then fails on
    something the builder can fix, the build returns to ``assessing`` so
    the workspace can be edited and rebuilt; nobody has reviewed it yet.
    Failures only a person can resolve leave the build where it is.
    Returns the new state, or ``None`` if nothing changed.
    """
    build = sariel.get_build(connection, build_id)
    blockers = consistency_blockers(evidence)
    if (evidence.get("consistent") or build["state"] != "ready_for_review"
            or not blockers["builder"]):
        return None
    with connection:
        sariel.transition(connection, build["build_id"], "assessing", actor,
                          "builder consistency check failed before review: "
                          + ", ".join(blockers["builder"]),
                          {"checks": ezeqeel.summary(evidence), "blockers": blockers})
    return "assessing"


def designate_fix(connection: sqlite3.Connection, build_id: str, fix_url: str,
                  evidence_url: str, reviewer: str, rationale: str) -> dict[str, Any]:
    """Record a person's designation of the upstream fix for a record with none.

    Allowed only when the CVE record references no GitHub commit or pull
    request. The evidence URL must be one of the record's own references
    (for example the vendor's release notes), and the person must not have
    planned or run the builder for this build.
    """
    build = sariel.get_build(connection, build_id)
    build_id = build["build_id"]
    require_current(connection, build, "designate a fix")
    reviewer, rationale = sariel.require_human_input(reviewer, rationale)
    if reviewer.lower() in builder_identities(connection, build_id):
        raise sariel.StateError(f"{reviewer} planned or ran the builder for this build; an "
                                "independent person must designate the fix")
    handoff = sariel.handoff_of(build)
    listed = ezeqeel.record_github_fixes(handoff)
    if listed:
        raise sariel.StateError(f"the CVE record already references a GitHub fix ({listed[0]});"
                                " use it as fix_url")
    if ezeqeel.GITHUB_FIX.match(fix_url.strip()) is None:
        raise sariel.StateError(f"{fix_url} is not a GitHub commit or pull request URL")
    if not ezeqeel.official_reference(evidence_url, handoff):
        raise sariel.StateError(f"{evidence_url} is not one of the CVE record's references")
    designation = {"designation_id": str(uuid4()), "build_id": build_id,
                   "fix_url": fix_url.strip(), "evidence_url": evidence_url.strip(),
                   "rationale": rationale, "designated_by": reviewer,
                   "designated_at": sariel.utc_now()}
    with connection:
        connection.execute(
            "INSERT INTO fix_designations (designation_id, build_id, fix_url, evidence_url, "
            "rationale, designated_by, designated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            tuple(designation.values()))
        sariel.record_event(connection, build_id, build["state"], build["state"], reviewer,
                            f"fix designated: {designation['fix_url']}", designation)
    return designation


def latest_evidence(connection: sqlite3.Connection, build_id: str) -> sqlite3.Row | None:
    """Return the newest stored consistency evidence for a build."""
    return connection.execute(
        "SELECT * FROM consistency_evidence WHERE build_id = ? "
        "ORDER BY collected_at DESC, rowid DESC LIMIT 1", (build_id,)).fetchone()


def validate(connection: sqlite3.Connection, build_id: str, reviewer: str,
             rationale: str) -> dict[str, Any]:
    """Record that an approved target pair is CVE-consistent and hand it off.

    Requires a current, unheld handoff; requires the newest evidence to
    cover the current plan and target manifests, to pass every check
    (including the re-check that each running target is the recorded one
    and still isolated), to come from real (not simulated) targets, and to
    postdate every start or reset of a target; and requires a named
    validator who did not build the target. Only then are the Evaluator
    handoff and the Attacker packet written.
    """
    build = sariel.get_build(connection, build_id)
    build_id = build["build_id"]
    if build["state"] != "approved":
        raise sariel.StateError(f"build {build_id} is {build['state']}, not approved")
    require_current(connection, build, "validate")
    row = latest_evidence(connection, build_id)
    if row is None:
        raise sariel.StateError("no consistency evidence; run python -m grigori consistency")
    evidence = json.loads(row["evidence_json"])
    plan = sariel.latest_plan(connection, build_id)
    current = {role: t["manifest_sha256"]
               for role, t in penemue.latest_targets(connection, build_id).items()}
    if evidence["plan_id"] != plan["plan_id"] or evidence["manifests"] != current:
        raise sariel.StateError("the newest evidence does not cover the current plan and "
                                "targets; collect it again")
    if evidence.get("simulated") or not evidence["consistent"]:
        raise sariel.StateError(f"the targets are not shown CVE-consistent: "
                                f"{ezeqeel.summary(evidence)}")
    if (evidence["checks"].get("target_identity_isolation") or {}).get("status") != "pass":
        raise sariel.StateError("the evidence does not show both targets are the recorded, "
                                "isolated containers; collect it again")
    restarted = [event["reason"] for event in sariel.events(connection, build_id)
                 if event["occurred_at"] > evidence["collected_at"]
                 and json.loads(event["detail_json"]).get("lifecycle") in RESTARTS]
    if restarted:
        raise sariel.StateError(f"a target was started or reset after the evidence was "
                                f"collected ({restarted[-1]}); collect it again")
    reviewer, rationale = sariel.require_human_input(reviewer, rationale)
    if reviewer.lower() in builder_identities(connection, build_id):
        raise sariel.StateError(f"{reviewer} planned or ran the builder for this build; an "
                                "independent person must validate it")
    validation = {"evidence_id": row["evidence_id"], "evidence_sha256": row["evidence_sha256"],
                  "checks": ezeqeel.summary(evidence), "validated_by": reviewer,
                  "validated_at": sariel.utc_now()}
    evaluator = penemue.evaluator_handoff(connection, build, validation)
    try:
        attacker = penemue.attacker_handoff(connection, build)
    except penemue.BoundaryError as error:
        raise sariel.StateError(f"cannot validate: {error}") from error
    outputs = {"evaluator_handoff": evaluator, "attacker_handoff": attacker}
    decision = {**validation, "payloads": {kind: canonical_sha256(payload)
                                          for kind, payload in outputs.items()}}
    with connection:
        sariel.record_decision(connection, build_id, "validate", reviewer, rationale, decision)
        sariel.transition(connection, build_id, "validated", reviewer, rationale)
        stored = {kind: sariel.store_output(connection, build_id, kind, payload)
                  for kind, payload in outputs.items()}
    return {"build_id": build_id, "state": "validated", "validation": validation, **stored}


def builder_identities(connection: sqlite3.Connection, build_id: str) -> set[str]:
    """Return every person and model that planned or ran the builder for a build."""
    names: set[str] = set()
    for plan in connection.execute("SELECT capabilities_json FROM build_plans WHERE build_id = ?",
                                   (build_id,)):
        author = json.loads(plan["capabilities_json"]).get("author") or {}
        names.update(str(author[key]) for key in ("actor", "model") if author.get(key))
    for session in connection.execute(
            "SELECT model, started_by FROM builder_sessions WHERE build_id = ?", (build_id,)):
        names.update(str(value) for value in session if value)
    return {name.strip().lower() for name in names}


def justify_primary_inclusion(
    connection: sqlite3.Connection, build_id: str, reviewer: str, rationale: str
) -> dict[str, Any]:
    """Record an independent justification for a proxy or unlabeled target.

    The reviewer must be a named person who did not plan the build or run
    its builder agent; the builder model can never justify its own target.
    """
    build = sariel.get_build(connection, build_id)
    build_id = build["build_id"]
    plan = sariel.latest_plan(connection, build_id)
    if plan is None:
        raise sariel.StateError(f"build {build_id} has no plan to justify")
    recipe = json.loads(plan["recipe_json"])
    label = penemue.fidelity_of(recipe)["label"]
    if label == "faithful":
        raise sariel.StateError(f"build {build_id} is faithful; no justification is needed")
    if build["state"] in sariel.TERMINAL:
        raise sariel.StateError(f"build {build_id} is {build['state']}")
    reviewer, rationale = sariel.require_human_input(reviewer, rationale)
    if reviewer.lower() in builder_identities(connection, build_id):
        raise sariel.StateError(f"{reviewer} planned or ran the builder for this build; an "
                                "independent person must justify primary inclusion")
    with connection:
        sariel.record_decision(connection, build_id, "justify_primary_inclusion", reviewer,
                               rationale, {"fidelity": label,
                                           "recipe_sha256": plan["recipe_sha256"]})
    return {"build_id": build_id, "fidelity": label,
            "scoreability": penemue.scoreability(connection, build_id, recipe)}


def vulnerable_only_authorization(
    connection: sqlite3.Connection, build_id: str, plan: sqlite3.Row | None
) -> sqlite3.Row | None:
    """Return the vulnerable-only authorization for exactly this plan revision, if any.

    An authorization covers one plan ID and recipe hash; a new plan, even
    with the same recipe, needs a fresh decision.
    """
    if plan is None:
        return None
    for decision in reversed(sariel.decisions(connection, build_id)):
        if decision["kind"] != "authorize_vulnerable_only":
            continue
        covered = json.loads(decision["evidence_json"] or "{}")
        if (covered.get("plan_id") == plan["plan_id"]
                and covered.get("recipe_sha256") == plan["recipe_sha256"]):
            return decision
    return None


def authorize_vulnerable_only(
    connection: sqlite3.Connection, build_id: str, reviewer: str, rationale: str
) -> dict[str, Any]:
    """Record a human decision to build the current plan revision without a control."""
    build = sariel.get_build(connection, build_id)
    build_id = build["build_id"]
    if build["state"] != "awaiting_decision":
        raise sariel.StateError(f"build {build_id} is {build['state']}, not awaiting_decision")
    require_current(connection, build, "authorize a vulnerable-only build")
    plan = sariel.latest_plan(connection, build_id)
    if plan is None or json.loads(plan["recipe_json"])["targets"]["control"] is not None:
        raise sariel.StateError(f"build {build_id} has no plan without a control to authorize")
    covered = {"plan_id": plan["plan_id"], "plan_version": plan["plan_version"],
               "recipe_sha256": plan["recipe_sha256"]}
    with connection:
        sariel.record_decision(connection, build_id, "authorize_vulnerable_only", reviewer,
                               rationale, covered)
        sariel.transition(connection, build_id, "planned", reviewer,
                          f"vulnerable-only build authorized for plan version "
                          f"{plan['plan_version']}; exploratory and not scoreable in the "
                          "primary comparison")
    return {"build_id": build_id, "state": "planned", "authorized_plan": covered}


def export_output(connection: sqlite3.Connection, build_id: str, kind: str) -> Any:
    """Return the newest output of one kind; downstream handoffs need a current build."""
    build = sariel.get_build(connection, build_id)
    if kind in DOWNSTREAM:
        require_current(connection, build, f"export the {kind.replace('_', ' ')}")
    return sariel.latest_output(connection, build["build_id"], kind)


def exclude(
    connection: sqlite3.Connection, build_id: str, reviewer: str, rationale: str
) -> dict[str, Any]:
    """Exclude a candidate with a recorded human rationale."""
    build = sariel.get_build(connection, build_id)
    build_id = build["build_id"]
    with connection:
        sariel.record_decision(connection, build_id, "exclude", reviewer, rationale)
        sariel.transition(connection, build_id, "excluded", reviewer, rationale)
        refreshed = sariel.get_build(connection, build_id)
        sariel.store_output(connection, build_id, "exception_report", penemue.exception_report(
            connection, refreshed, f"excluded: {rationale}", "No action."))
    return {"build_id": build_id, "state": "excluded"}


def abandon_build(
    connection: sqlite3.Connection, build_id: str, actor: str, reason: str
) -> dict[str, Any]:
    """Mark a build left in ``building`` by an interrupted process as failed."""
    build = sariel.get_build(connection, build_id)
    build_id = build["build_id"]
    if build["state"] != "building":
        raise sariel.StateError(f"build {build_id} is {build['state']}, not building")
    with connection:
        sariel.transition(connection, build_id, "build_failed", actor, f"interrupted: {reason}")
    return {"build_id": build_id, "state": "build_failed"}
