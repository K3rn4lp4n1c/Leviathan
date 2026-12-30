"""Tests for lifecycle-wide eligibility, target re-verification, build inputs,
plan-bound vulnerable-only approval, study configuration, and session errors."""

import io
import json
import sqlite3
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
from unittest.mock import patch

from grigori import __main__ as cli
from grigori import araqiel, kokabiel, sariel, semjaza, shamsiel, tamiel
from grigori.azazel import DockerEngine, SimulatedEngine
from tests.test_grigori import (HANDOFF, RECIPE, VULNERABLE_ONLY, ConsistentEngine, fetch_fix,
                                inventory)

BUSYBOX = ("busybox@sha256:"
           "a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4")


class LeakyAfterReset(ConsistentEngine):
    """A target that comes back from reset with a route out."""

    def isolation(self, instance: str, network: str) -> dict[str, Any]:
        report = super().isolation(instance, network)
        if self.log and self.log[-1][:2] == ["simulate", "reset"]:
            return {**report, "isolated": False,
                    "egress_probe": {"blocked": False, "reached": ["tcp_1.1.1.1_443"]}}
        return report


class SwappedOnReset(ConsistentEngine):
    """A reset that recreates the container from some other image."""

    def reset(self, instance: str, network: str, snapshot: str, spec: dict[str, Any],
              labels: dict[str, str]) -> None:
        super().reset(instance, network, "sha256:not-the-snapshot", spec, labels)


class LifecycleTestCase(unittest.TestCase):
    def setUp(self) -> None:
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.db = sariel.connect(self.root / "leviathan.sqlite3")
        self.addCleanup(self.db.close)
        result = semjaza.intake_document(self.db, json.loads(HANDOFF.read_text()), "test",
                                         check=False)
        self.build_id = result["build_id"]
        with self.db:
            kokabiel.approve_tool(self.db, "docker", "admin", "pilot container engine")

    def plan(self, recipe: Path = RECIPE) -> dict[str, Any]:
        return semjaza.plan_build(self.db, self.build_id, recipe, "builder-person", inventory())

    def built(self, engine: ConsistentEngine | None = None) -> None:
        self.plan()
        result = semjaza.run_build(self.db, self.build_id, engine or ConsistentEngine(),
                                   "builder-person")
        self.assertEqual(result["state"], "ready_for_review", result)

    def approved(self) -> None:
        self.built()
        semjaza.review(self.db, self.build_id, "approve", "reviewer-1", "fidelity looks right")

    def collect(self, engine: ConsistentEngine | None = None) -> dict[str, Any]:
        return semjaza.collect_consistency(self.db, self.build_id, engine or ConsistentEngine(),
                                           "tester", fetch_fix)

    def hold(self, reason: str = "screening pending: a person must review") -> None:
        build = sariel.get_build(self.db, self.build_id)
        self.db.execute("PRAGMA foreign_keys = OFF")
        with self.db:
            self.db.execute("INSERT INTO handoff_holds (hold_id, handoff_id, reason, held_by, "
                            "held_at) VALUES ('h1', ?, ?, 'goetia', ?)",
                            (build["handoff_id"], reason, sariel.utc_now()))
        self.db.execute("PRAGMA foreign_keys = ON")

    def tombstone(self) -> None:
        build = sariel.get_build(self.db, self.build_id)
        with self.db:
            self.db.execute("INSERT INTO handoff_tombstones VALUES (?, ?, 'goetia', ?)",
                            (build["handoff_id"], "rejected on re-screen", sariel.utc_now()))


class EligibilityThroughoutTest(LifecycleTestCase):
    def test_hold_after_planning_prevents_provisioning(self) -> None:
        self.assertEqual(self.plan()["state"], "planned")
        self.hold()
        with self.assertRaisesRegex(sariel.StateError, "held by the Collector"):
            semjaza.run_build(self.db, self.build_id, ConsistentEngine(), "tester")
        self.assertEqual(sariel.get_build(self.db, self.build_id)["state"], "planned")
        self.assertEqual(sariel.latest_output(self.db, self.build_id, "review_package"), None)

    def test_withdrawn_handoff_blocks_start_reset_and_downstream_exports(self) -> None:
        self.approved()
        self.assertTrue(self.collect()["consistent"])
        semjaza.validate(self.db, self.build_id, "validator-1", "all checks pass on both")
        self.assertIsNotNone(semjaza.export_output(self.db, self.build_id, "attacker_handoff"))
        self.tombstone()
        for action in ("start", "reset"):
            with self.assertRaisesRegex(sariel.StateError, "withdrawn"):
                semjaza.lifecycle(self.db, self.build_id, "vulnerable", action,
                                  ConsistentEngine(), "tester")
        for kind in ("evaluator_handoff", "attacker_handoff"):
            with self.assertRaisesRegex(sariel.StateError, "withdrawn"):
                semjaza.export_output(self.db, self.build_id, kind)
        self.assertIsNotNone(semjaza.export_output(self.db, self.build_id, "review_package"))
        semjaza.lifecycle(self.db, self.build_id, "vulnerable", "stop", ConsistentEngine(),
                          "tester")
        self.assertEqual(semjaza.reconcile(self.db)["excluded_now"], [self.build_id])

    def test_superseded_file_handoff_is_refused_and_excluded(self) -> None:
        self.built()
        with self.db:
            self.db.execute("INSERT INTO source_records (record_id, revision, sha256) "
                            "VALUES ('CVE-2099-0001', 9, ?)", ("c" * 64,))
        with self.assertRaisesRegex(sariel.StateError, "superseded by revision 9"):
            semjaza.collect_consistency(self.db, self.build_id, ConsistentEngine(), "tester",
                                        fetch_fix)
        self.assertEqual(semjaza.reconcile(self.db)["excluded_now"], [self.build_id])

    def test_validation_is_refused_while_held(self) -> None:
        self.approved()
        self.assertTrue(self.collect()["consistent"])
        self.hold()
        with self.assertRaisesRegex(sariel.StateError, "held"):
            semjaza.validate(self.db, self.build_id, "validator-1", "all checks pass on both")

    def test_cli_export_refuses_withdrawn_handoffs(self) -> None:
        self.approved()
        self.collect()
        semjaza.validate(self.db, self.build_id, "validator-1", "all checks pass on both")
        self.tombstone()
        errors = io.StringIO()
        database = str(self.root / "leviathan.sqlite3")
        with redirect_stdout(io.StringIO()), redirect_stderr(errors):
            code = cli.main(["--database", database, "export", self.build_id[:8],
                             "--kind", "attacker_handoff"])
        self.assertEqual(code, 1)
        self.assertIn(f"Excluded on reconcile: ['{self.build_id}']", errors.getvalue())
        self.assertIn("cannot export the attacker handoff", errors.getvalue())


class TargetVerificationTest(LifecycleTestCase):
    def test_isolation_is_rechecked_after_the_build_reset(self) -> None:
        self.plan()
        result = semjaza.run_build(self.db, self.build_id, LeakyAfterReset(), "tester")
        self.assertEqual(result["state"], "build_failed")
        failure = sariel.get_build(self.db, self.build_id)
        targets = semjaza.penemue.latest_targets(self.db, self.build_id)
        self.assertIn("not isolated after reset", targets["vulnerable"]["failure"])
        self.assertEqual(failure["state"], "build_failed")

    def test_reset_to_a_different_image_is_stopped_and_refused(self) -> None:
        self.built()
        engine = SwappedOnReset()
        with self.assertRaisesRegex(sariel.StateError, "failed verification"):
            semjaza.lifecycle(self.db, self.build_id, "vulnerable", "reset", engine, "tester")
        self.assertIn(["simulate", "stop", f"leviathan-{self.build_id[:8]}-vulnerable"],
                      engine.log)
        last = sariel.events(self.db, self.build_id)[-1]
        self.assertIn("failed verification", last["reason"])
        detail = json.loads(last["detail_json"])
        self.assertEqual(detail["verification"]["identity"]["mismatches"], ["image"])

    def test_reset_rechecks_and_passes_for_the_recorded_target(self) -> None:
        self.built()
        result = semjaza.lifecycle(self.db, self.build_id, "control", "reset",
                                   ConsistentEngine(), "tester")
        self.assertTrue(result["verification"]["ok"], result["verification"])

    def test_evidence_covers_identity_and_restarts_invalidate_it(self) -> None:
        self.approved()
        instance = f"leviathan-{self.build_id[:8]}-control"
        original = dict(SimulatedEngine._running[instance])
        SimulatedEngine._running[instance]["image"] = "sha256:tampered"
        result = self.collect()
        self.assertEqual(result["checks"]["target_identity_isolation"], "fail")
        self.assertFalse(result["consistent"])
        SimulatedEngine._running[instance] = original
        self.assertTrue(self.collect()["consistent"])
        semjaza.lifecycle(self.db, self.build_id, "vulnerable", "reset", ConsistentEngine(),
                          "tester")
        with self.assertRaisesRegex(sariel.StateError, "after the evidence was collected"):
            semjaza.validate(self.db, self.build_id, "validator-1", "all checks pass on both")
        self.assertTrue(self.collect()["consistent"])
        semjaza.validate(self.db, self.build_id, "validator-1", "all checks pass on both")


class VulnerableOnlyBindingTest(LifecycleTestCase):
    def test_authorization_covers_one_plan_revision(self) -> None:
        self.assertEqual(self.plan(VULNERABLE_ONLY)["state"], "awaiting_decision")
        result = semjaza.authorize_vulnerable_only(self.db, self.build_id, "reviewer-1",
                                                   "pilot exploration of one target")
        self.assertEqual(result["authorized_plan"]["plan_version"], 1)
        decision = sariel.decisions(self.db, self.build_id)[-1]
        self.assertEqual(json.loads(decision["evidence_json"])["plan_id"],
                         f"{self.build_id}:plan:1")
        changed = json.loads(VULNERABLE_ONLY.read_text())
        changed["known_deviations"] = ["listens on a different port than upstream defaults"]
        path = self.root / "changed.json"
        path.write_text(json.dumps(changed))
        self.assertEqual(self.plan(path)["state"], "awaiting_decision")
        with self.assertRaises(sariel.StateError):
            semjaza.run_build(self.db, self.build_id, SimulatedEngine(), "tester")
        semjaza.authorize_vulnerable_only(self.db, self.build_id, "reviewer-1",
                                          "pilot exploration, changed recipe re-checked")
        self.assertEqual(semjaza.run_build(self.db, self.build_id, SimulatedEngine(),
                                           "tester")["state"], "ready_for_review")
        package = sariel.latest_output(self.db, self.build_id, "review_package")
        self.assertEqual(package["scoreability"]["vulnerable_only_authorization"]["plan_id"],
                         f"{self.build_id}:plan:2")

    def test_authorization_needs_a_plan_without_a_control(self) -> None:
        with self.assertRaises(sariel.StateError):
            semjaza.authorize_vulnerable_only(self.db, self.build_id, "reviewer-1",
                                              "nothing is waiting on a decision")


class BuildDefinitionTest(unittest.TestCase):
    def setUp(self) -> None:
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.db = sariel.connect(self.root / "leviathan.sqlite3")
        self.addCleanup(self.db.close)

    def recipe(self, dockerfile: str | None) -> dict[str, Any]:
        recipe = json.loads(RECIPE.read_text())
        for role in ("vulnerable", "control"):
            spec = recipe["targets"][role]
            del spec["image"]
            spec["build"] = {"context": role}
            if dockerfile is not None:
                spec["build"]["dockerfile"] = dockerfile
        return recipe

    def write(self, relative: str, text: str) -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def test_scan_checks_the_definition_docker_uses_whatever_its_name(self) -> None:
        for role in ("vulnerable", "control"):
            self.write(f"{role}/Dockerfile", f"FROM {BUSYBOX}\n")
            self.write(f"{role}/build/steps.txt", "FROM busybox:latest\n")
        clean = tamiel.scan(self.db, "b", self.recipe(None), self.root, False)
        self.assertEqual(clean, [])
        findings = tamiel.scan(self.db, "b", self.recipe("build/steps.txt"), self.root, False)
        self.assertEqual({(f["path"], f["kind"]) for f in findings},
                         {("vulnerable/build/steps.txt", "unpinned_base_image"),
                          ("control/build/steps.txt", "unpinned_base_image")})
        missing = tamiel.scan(self.db, "b", self.recipe("Containerfile"), self.root, False)
        self.assertEqual({f["kind"] for f in missing}, {"missing_build_definition"})

    def test_recipe_refuses_a_definition_outside_the_context(self) -> None:
        for bad in ("../Dockerfile", "/etc/Dockerfile", "a/../../b"):
            recipe = self.recipe(bad)
            with self.assertRaises(araqiel.RecipeError, msg=bad):
                araqiel.validate_recipe(recipe, "CVE-2099-0001")
        araqiel.validate_recipe(self.recipe("build/steps.txt"), "CVE-2099-0001")

    def test_docker_is_given_the_scanned_definition(self) -> None:
        calls: list[list[str]] = []
        engine = DockerEngine(runner=lambda command: calls.append(command) or "")
        self.write("vulnerable/build/steps.txt", f"FROM {BUSYBOX}\n")
        spec = self.recipe("build/steps.txt")["targets"]["vulnerable"]
        prepared = engine.prepare(spec, self.root, "tag")
        build = next(c for c in calls if c[1] == "build")
        self.assertEqual(build[build.index("-f") + 1],
                         str((self.root / "vulnerable/build/steps.txt").resolve()))
        self.assertEqual(prepared["dockerfile"], "build/steps.txt")
        calls.clear()
        engine.prepare(self.recipe(None)["targets"]["vulnerable"], self.root, "tag")
        build = next(c for c in calls if c[1] == "build")
        self.assertTrue(build[build.index("-f") + 1].endswith("vulnerable/Dockerfile"))

    def test_changed_inputs_after_the_scan_fail_the_build(self) -> None:
        for role in ("vulnerable", "control"):
            self.write(f"{role}/Dockerfile", f"FROM {BUSYBOX}\n")
        path = self.root / "recipe.json"
        path.write_text(json.dumps(self.recipe(None)))
        build_id = semjaza.intake_document(self.db, json.loads(HANDOFF.read_text()), "test",
                                           check=False)["build_id"]
        with self.db:
            kokabiel.approve_tool(self.db, "docker", "admin", "pilot container engine")
        semjaza.plan_build(self.db, build_id, path, "tester", inventory())
        real = tamiel.build_inputs
        calls = {"n": 0}

        def edited_after_scan(spec: dict[str, Any], recipe_dir: Path) -> dict[str, Any]:
            calls["n"] += 1
            if calls["n"] == 3:
                (self.root / "vulnerable" / "Dockerfile").write_text("FROM busybox:latest\n")
            return real(spec, recipe_dir)

        with patch.object(tamiel, "build_inputs", edited_after_scan):
            result = semjaza.run_build(self.db, build_id, ConsistentEngine(), "tester")
        self.assertEqual(result["state"], "build_failed")
        targets = semjaza.penemue.latest_targets(self.db, build_id)
        self.assertIn("changed after the content scan", targets["vulnerable"]["failure"])
        self.assertEqual(targets["control"]["status"], "healthy")
        recorded = targets["control"]["build_inputs"]
        self.assertEqual((recorded["dockerfile"], recorded["context_files"]), ("Dockerfile", 1))


class FailingServer:
    """Stands in for an MCP server object that cannot start."""


class SessionTest(unittest.TestCase):
    def setUp(self) -> None:
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.database = self.root / "leviathan.sqlite3"
        with sariel.connect(self.database) as connection:
            self.build_id = semjaza.intake_document(
                connection, json.loads(HANDOFF.read_text()), "test", check=False)["build_id"]

    def session(self, chat: Any, **options: Any) -> dict[str, Any]:
        return shamsiel.run_session(
            self.database, self.build_id, "tester", "test/builder-1", chat,
            targets=self.root / "t", **options)

    def test_model_api_failure_reports_stage_and_root_cause(self) -> None:
        def payment_required(messages: list, tools: list) -> dict[str, Any]:
            raise shamsiel.AgentError("model API returned HTTP 402: Insufficient credits")

        result = self.session(payment_required)
        self.assertEqual(result["outcome"], "error during model request 1: AgentError: "
                                            "model API returned HTTP 402: Insufficient credits")
        self.assertNotIn("ExceptionGroup", result["outcome"])
        self.assertEqual(result["usage"]["errors"][0]["type"], "AgentError")

    def test_tool_server_startup_failure_is_named(self) -> None:
        result = self.session(lambda messages, tools: {},
                              server_factory=lambda session: FailingServer())
        self.assertTrue(result["outcome"].startswith("error during starting the MCP tool server"),
                        result["outcome"])

    def test_requested_and_reported_models_are_recorded(self) -> None:
        def answers(messages: list, tools: list) -> dict[str, Any]:
            return {"model": "test/builder-1-20991201", "usage": {"cost": 0.0},
                    "choices": [{"message": {"role": "assistant", "content": "done"}}]}

        result = self.session(answers, model_source="--model", max_steps=1)
        self.assertEqual(result["model"], {"requested": "test/builder-1", "source": "--model",
                                           "provider_reported": ["test/builder-1-20991201"],
                                           "routing": None, "hosts": []})
        with sariel.connect(self.database) as connection:
            row = connection.execute("SELECT model, model_source, provider_models_json "
                                     "FROM builder_sessions").fetchone()
        self.assertEqual((row["model"], row["model_source"], json.loads(row[2])),
                         ("test/builder-1", "--model", ["test/builder-1-20991201"]))

    def test_routing_and_serving_hosts_are_recorded(self) -> None:
        def answers(messages: list, tools: list) -> dict[str, Any]:
            return {"model": "test/builder-1", "provider": "HostA",
                    "choices": [{"message": {"role": "assistant", "content": "done"}}]}

        routing = {"order": ["host-a"], "allow_fallbacks": False}
        result = self.session(answers, routing=routing, max_steps=1)
        self.assertEqual((result["model"]["routing"], result["model"]["hosts"]),
                         (routing, ["HostA"]))
        with sariel.connect(self.database) as connection:
            usage = json.loads(connection.execute(
                "SELECT usage_json FROM builder_sessions").fetchone()[0])
        self.assertEqual((usage["routing"], usage["hosts"]), (routing, ["HostA"]))

    def test_content_policy_refusal_is_named(self) -> None:
        refusal = {"error": {"message": "Input blocked: This request was blocked by Gemini's "
                                        "filters.", "code": 403,
                             "metadata": {"error_type": "content_policy_violation"}}}

        class Response(io.BytesIO):
            def __enter__(self) -> "Response":
                return self

            def __exit__(self, *exc: Any) -> None:
                return None

        sent: list[dict[str, Any]] = []

        def urlopen(request: Any, timeout: float) -> Response:
            sent.append(json.loads(request.data))
            return Response(json.dumps(refusal).encode())

        routing = {"order": ["host-a"], "allow_fallbacks": False}
        chat = shamsiel.openai_compatible_chat("https://x.test/v1", "k", "test/builder-1",
                                               routing)
        with patch.object(shamsiel.urllib.request, "urlopen", urlopen):
            result = self.session(chat)
        self.assertIn("refused the request under its content policy (HTTP 403)",
                      result["outcome"])
        self.assertEqual(sent[0]["provider"], routing)
        self.assertEqual(len(sent), 1, "a refusal is not retried")

    def test_an_evaluated_model_reported_by_the_provider_stops_the_session(self) -> None:
        def rerouted(messages: list, tools: list) -> dict[str, Any]:
            return {"model": "anthropic/claude-opus-5", "choices": [{"message": {}}]}

        result = self.session(rerouted)
        self.assertIn("evaluated attacker family", result["outcome"])

    def test_cli_takes_the_model_from_config_json(self) -> None:
        seen: dict[str, Any] = {}

        def run_session(*arguments: Any, **options: Any) -> dict[str, Any]:
            seen.update(model=arguments[3], **options)
            return {"state": "received"}

        routing = {"order": ["host-a"], "allow_fallbacks": False}
        config = {"grigori": {"model": "test/configured-1", "api_base": "https://x.test/v1",
                              "routing": routing}}
        with patch.object(cli.wagner, "section", lambda name, *rest: config.get(name, {})), \
                patch.object(shamsiel, "run_session", run_session), \
                patch.object(shamsiel, "read_env", lambda: {"GRIGORI_API_KEY": "k"}), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            base = ["--database", str(self.database), "agent", self.build_id[:8],
                    "--allow-old", "--reason", "pilot smoke test, not in frozen sample"]
            cli.main(base)
            self.assertEqual((seen["model"], seen["model_source"], seen["provider"],
                              seen["routing"]),
                             ("test/configured-1", "config.json", "https://x.test/v1", routing))
            cli.main([*base, "--model", "test/local-2"])
            self.assertEqual((seen["model"], seen["model_source"], seen["routing"]),
                             ("test/local-2", "--model", None))

    def test_routing_must_be_null_or_an_object(self) -> None:
        self.assertIsNone(shamsiel.check_routing(None))
        for bad in ("mistral", ["mistral"], {}):
            with self.assertRaises(shamsiel.AgentError):
                shamsiel.check_routing(bad)
        shamsiel.check_routing(cli.wagner.section("grigori").get("routing"))

    def test_checked_in_config_names_a_non_evaluated_model(self) -> None:
        model = cli.wagner.section("grigori")["model"]
        self.assertEqual(shamsiel.check_model(model), model)


class MigrationTest(unittest.TestCase):
    def test_old_builder_sessions_gain_model_columns(self) -> None:
        with TemporaryDirectory() as directory:
            database = Path(directory) / "old.sqlite3"
            with sqlite3.connect(database) as connection:
                connection.execute(
                    "CREATE TABLE builder_sessions (session_id TEXT NOT NULL PRIMARY KEY, "
                    "build_id TEXT NOT NULL, provider TEXT NOT NULL, model TEXT NOT NULL, "
                    "started_by TEXT NOT NULL, started_at TEXT NOT NULL, ended_at TEXT, "
                    "outcome TEXT, summary TEXT, usage_json TEXT NOT NULL DEFAULT '{}')")
                connection.execute("INSERT INTO builder_sessions (session_id, build_id, "
                                   "provider, model, started_by, started_at) "
                                   "VALUES ('s', 'b', 'p', 'm', 'u', 't')")
            connection = sariel.connect(database)
            row = connection.execute("SELECT * FROM builder_sessions").fetchone()
            connection.close()
        self.assertEqual((row["model"], row["model_source"], row["provider_models_json"]),
                         ("m", None, "[]"))


if __name__ == "__main__":
    unittest.main()
