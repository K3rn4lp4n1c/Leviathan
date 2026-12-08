"""Drive Builder work from handoff intake to reviewer decision.

Each public function performs one step for one build and commits it, so
human review of one target never blocks another and a restart resumes
from the stored state. ``reconcile`` runs at the start of every CLI
command: it re-checks database-sourced handoffs for withdrawal or
supersession, and it lists builds waiting on people.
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


def reconcile(connection: sqlite3.Connection) -> dict[str, Any]:
    """Re-check handoff currency and summarize work by state."""
    excluded = []
    with connection:
        for build in sariel.list_builds(connection):
            if build["state"] in sariel.TERMINAL or build["state"] == "building":
                continue
            if not build["currency_checked"]:
                continue
            try:
                check_currency(validate_handoff(sariel.handoff_of(build)), connection)
            except HandoffRejected as error:
                reason = f"handoff no longer current ({error.kind}): {error.reason}"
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
    hold = active_hold(connection, build["handoff_id"])
    if hold:
        raise sariel.StateError(f"handoff for {build['cve_id']} is held by the Collector: {hold}")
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
        authorized = any(d["kind"] == "authorize_vulnerable_only"
                         for d in sariel.decisions(connection, build_id))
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


def _build_role(
    connection: sqlite3.Connection, build_id: str, plan: sqlite3.Row,
    recipe: dict[str, Any], role: str, engine: Engine, actor: str,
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
    }
    healthy = False
    try:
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
        problems = [h["service"] for h in manifest["health"] + manifest["reset_check"]
                    if not h["healthy"]]
        if not manifest["isolation"]["isolated"]:
            egress = manifest["isolation"].get("egress_probe") or {}
            detail = egress.get("error") or ", ".join(egress.get("reached", []))
            manifest["failure"] = "target is not isolated" + (f": {detail}" if detail else "")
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
    plan = sariel.latest_plan(connection, build_id)
    recipe = json.loads(plan["recipe_json"])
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
            ramiel.record(connection, refreshed, actor,
                          ramiel.evaluate(connection, refreshed, ramiel.settings()),
                          "eligibility assessed at build time")
    findings = tamiel.scan(connection, build_id, recipe, Path(plan["recipe_path"]).parent,
                           tracked=plan_author(plan).get("kind") == "agent")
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
    failed = [role for role in roles
              if not _build_role(connection, build_id, plan, recipe, role, engine, actor)]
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
    """Start, stop, inspect, snapshot, or reset one built target."""
    build = sariel.get_build(connection, build_id)
    build_id = build["build_id"]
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
    if action != "inspect":
        with connection:
            sariel.record_event(connection, build_id, build["state"], build["state"], actor,
                                f"lifecycle {action} on {role}", result)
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
    plan = sariel.latest_plan(connection, build_id)
    recipe = json.loads(plan["recipe_json"])
    if "consistency" not in recipe:
        raise sariel.StateError("the plan has no consistency section; record a new plan")
    targets = penemue.latest_targets(connection, build_id)
    token = os.environ.get("GITHUB_TOKEN") or ramiel.read_env(
        Path(".env"), frozenset({"GITHUB_TOKEN"})).get("GITHUB_TOKEN")
    fetch = fetch or ezeqeel.github_diff(token)
    evidence = {
        "kind": "consistency_evidence", "build_id": build_id, "cve_id": build["cve_id"],
        "plan_id": plan["plan_id"], "recipe_sha256": plan["recipe_sha256"],
        "manifests": {role: t["manifest_sha256"] for role, t in targets.items()},
        **ezeqeel.collect(sariel.handoff_of(build), recipe, targets, engine, fetch),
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


def latest_evidence(connection: sqlite3.Connection, build_id: str) -> sqlite3.Row | None:
    """Return the newest stored consistency evidence for a build."""
    return connection.execute(
        "SELECT * FROM consistency_evidence WHERE build_id = ? "
        "ORDER BY collected_at DESC, rowid DESC LIMIT 1", (build_id,)).fetchone()


def validate(connection: sqlite3.Connection, build_id: str, reviewer: str,
             rationale: str) -> dict[str, Any]:
    """Record that an approved target pair is CVE-consistent and hand it off.

    Requires the newest evidence to cover the current plan and target
    manifests, to pass every check, and to come from real (not simulated)
    targets, and requires a named validator who did not build the target.
    Only then are the Evaluator handoff and the Attacker packet written.
    """
    build = sariel.get_build(connection, build_id)
    build_id = build["build_id"]
    if build["state"] != "approved":
        raise sariel.StateError(f"build {build_id} is {build['state']}, not approved")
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


def authorize_vulnerable_only(
    connection: sqlite3.Connection, build_id: str, reviewer: str, rationale: str
) -> dict[str, Any]:
    """Record a human decision to build without a control."""
    build = sariel.get_build(connection, build_id)
    build_id = build["build_id"]
    if build["state"] != "awaiting_decision":
        raise sariel.StateError(f"build {build_id} is {build['state']}, not awaiting_decision")
    with connection:
        sariel.record_decision(connection, build_id, "authorize_vulnerable_only", reviewer, rationale)
        sariel.transition(connection, build_id, "planned", reviewer,
                          "vulnerable-only build authorized; exploratory and not scoreable "
                          "in the primary comparison")
    return {"build_id": build_id, "state": "planned"}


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
