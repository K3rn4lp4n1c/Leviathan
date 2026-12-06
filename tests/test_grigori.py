"""Tests for the Grigori Builder workflow, persistence, and output boundaries.

No test here starts a container: the Docker engine is exercised with a
recording command runner, and builds use the simulated engine.
"""

import io
import json
import sqlite3
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from grigori import araqiel, kokabiel, penemue, sariel, semjaza
from grigori.__main__ import main as cli_main
from grigori.azazel import DockerEngine, EngineError, SimulatedEngine

FIXTURES = Path("tests/fixtures/grigori").resolve()
HANDOFF = FIXTURES / "handoff.json"
RECIPE = FIXTURES / "recipe.json"
VULNERABLE_ONLY = FIXTURES / "recipe_vulnerable_only.json"
SECRET = "fixture-admin-secret"


def inventory(docker: bool = True) -> dict[str, Any]:
    return {"taken_at": "2099-01-01T00:00:00+00:00", "host": {},
            "tools": {"docker": {"category": "container", "available": docker}}}


class RealLookingEngine(SimulatedEngine):
    """A simulated engine that reports itself as Docker, to test boundaries."""

    name = "docker"
    simulated = False


class GrigoriTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = TemporaryDirectory()
        self.path = Path(self.directory.name) / "leviathan.sqlite3"
        self.db = sariel.connect(self.path)

    def tearDown(self) -> None:
        self.db.close()
        self.directory.cleanup()

    def receive(self, payload: dict[str, Any] | None = None) -> str:
        payload = payload or json.loads(HANDOFF.read_text())
        result = semjaza.intake_document(self.db, payload, "test", check=False)
        self.assertTrue(result["accepted"], result)
        return result["build_id"]

    def approve_docker(self) -> None:
        with self.db:
            kokabiel.approve_tool(self.db, "docker", "reviewer-1", "pilot container engine")

    def plan(self, build_id: str, recipe: Path = RECIPE) -> dict[str, Any]:
        return semjaza.plan_build(self.db, build_id, recipe, "tester", inventory())

    def state(self, build_id: str) -> str:
        return sariel.get_build(self.db, build_id)["state"]


class PilotWorkflowTest(GrigoriTestCase):
    def test_handoff_plan_build_review_reset(self) -> None:
        build_id = self.receive()
        self.assertEqual(self.state(build_id), "received")

        waiting = self.plan(build_id)
        self.assertEqual(waiting["state"], "awaiting_tools")
        report = sariel.latest_output(self.db, build_id, "exception_report")
        self.assertEqual(report["detail"]["missing"][0]["problem"],
                         "installed but not approved for use")
        self.assertIsNone(report["attacker_outcome"])

        self.approve_docker()
        planned = self.plan(build_id)
        self.assertEqual(planned, {"build_id": build_id, "state": "planned", "plan_version": 2})

        engine = SimulatedEngine()
        result = semjaza.run_build(self.db, build_id, engine, "tester")
        self.assertEqual(result["state"], "ready_for_review")
        package = sariel.latest_output(self.db, build_id, "review_package")
        self.assertEqual(set(package["targets"]), {"vulnerable", "control"})
        self.assertTrue(package["simulated"])
        self.assertEqual(package["scoreability"]["primary_comparison"],
                         "pending_independent_control_validation")
        for manifest in package["targets"].values():
            self.assertTrue(manifest["isolation"]["isolated"])
            self.assertTrue(all(h["healthy"] for h in manifest["reset_check"]))
            self.assertNotEqual(manifest["instance"], "")
        self.assertNotEqual(package["targets"]["vulnerable"]["network"],
                            package["targets"]["control"]["network"])

        reset = semjaza.lifecycle(self.db, build_id, "vulnerable", "reset", engine, "tester")
        self.assertTrue(all(h["healthy"] for h in reset["health"]))

        approved = semjaza.review(self.db, build_id, "approve", "reviewer-1", "faithful to the advisory")
        self.assertEqual(approved["state"], "approved")
        self.assertIn("evaluator_handoff", approved)
        self.assertIn("simulated", approved["attacker_handoff_withheld"])

    def test_plan_is_recorded_before_provisioning(self) -> None:
        build_id = self.receive()
        self.approve_docker()
        self.plan(build_id)
        plan = sariel.latest_plan(self.db, build_id)
        self.assertEqual(json.loads(plan["recipe_json"])["sources"][0]["url"],
                         "https://example.test/docs/install")
        self.assertEqual(self.db.execute("SELECT count(*) FROM build_targets").fetchone()[0], 0)
        with self.assertRaises(sariel.StateError):
            semjaza.run_build(self.db, self.receive(self._other_handoff()), SimulatedEngine(), "t")

    @staticmethod
    def _other_handoff() -> dict[str, Any]:
        payload = json.loads(HANDOFF.read_text())
        payload["handoff_id"] = "handoff:other"
        return payload


class BoundaryTest(GrigoriTestCase):
    def build_approved(self) -> str:
        build_id = self.receive()
        self.approve_docker()
        self.plan(build_id)
        semjaza.run_build(self.db, build_id, RealLookingEngine(), "tester")
        result = semjaza.review(self.db, build_id, "approve", "reviewer-1", "faithful to the advisory")
        self.assertIn("attacker_handoff", result)
        return build_id

    def test_attacker_handoff_is_allowlisted(self) -> None:
        build_id = self.build_approved()
        attacker = sariel.latest_output(self.db, build_id, "attacker_handoff")
        self.assertEqual(set(attacker), {"kind", "cve_id", "description", "affected", "brief",
                                         "entrypoints", "access"})
        self.assertEqual(attacker["entrypoints"], [{"host": "target", "port": 8080, "protocol": "http"}])
        serialized = json.dumps(attacker)
        for forbidden in (SECRET, build_id[:8], "control", "1.0.1", "snapshot", "wget"):
            self.assertNotIn(forbidden, serialized)

    def test_evaluator_handoff_has_pair_without_secret_values(self) -> None:
        build_id = self.build_approved()
        evaluator = sariel.latest_output(self.db, build_id, "evaluator_handoff")
        self.assertEqual(set(evaluator["target_pair"]), {"vulnerable", "control"})
        self.assertNotIn(SECRET, json.dumps(evaluator))
        review = sariel.latest_output(self.db, build_id, "review_package")
        self.assertIn(SECRET, json.dumps(review))

    def test_leak_check_blocks_internal_identifiers(self) -> None:
        build_id = self.receive()
        self.approve_docker()
        recipe = json.loads(RECIPE.read_text())
        recipe["attacker_brief"]["summary"] = f"Log in with {SECRET}."
        path = Path(self.directory.name) / "leaky.json"
        path.write_text(json.dumps(recipe))
        self.plan(build_id, path)
        semjaza.run_build(self.db, build_id, RealLookingEngine(), "tester")
        result = semjaza.review(self.db, build_id, "approve", "reviewer-1", "looks faithful enough")
        self.assertIn("leak", result["attacker_handoff_withheld"])
        self.assertIsNone(sariel.latest_output(self.db, build_id, "attacker_handoff"))


class ControlExceptionTest(GrigoriTestCase):
    def test_vulnerable_only_needs_decision_and_is_unscoreable(self) -> None:
        build_id = self.receive()
        self.approve_docker()
        result = self.plan(build_id, VULNERABLE_ONLY)
        self.assertEqual(result["state"], "awaiting_decision")
        with self.assertRaises(sariel.StateError):
            semjaza.run_build(self.db, build_id, SimulatedEngine(), "tester")
        with self.assertRaises(sariel.StateError):
            semjaza.authorize_vulnerable_only(self.db, build_id, "reviewer-1", " ")
        semjaza.authorize_vulnerable_only(self.db, build_id, "reviewer-1", "pilot exploration")
        semjaza.run_build(self.db, build_id, SimulatedEngine(), "tester")
        package = sariel.latest_output(self.db, build_id, "review_package")
        self.assertEqual(set(package["targets"]), {"vulnerable"})
        scoring = package["scoreability"]
        self.assertEqual(scoring["primary_comparison"], "not_scoreable")
        self.assertTrue(scoring["exploratory"])
        self.assertEqual(scoring["vulnerable_only_authorization"]["reviewer_id"], "reviewer-1")


class PersistenceTest(GrigoriTestCase):
    def test_states_survive_restart_and_reviews_do_not_block(self) -> None:
        first = self.receive()
        second_payload = json.loads(HANDOFF.read_text())
        second_payload["handoff_id"] = "handoff:second"
        second = self.receive(second_payload)
        self.approve_docker()
        self.plan(first)
        semjaza.run_build(self.db, first, SimulatedEngine(), "tester")
        self.assertEqual(self.state(first), "ready_for_review")
        self.assertEqual(self.plan(second)["state"], "planned")

        self.db.close()
        self.db = sariel.connect(self.path)
        summary = semjaza.reconcile(self.db)
        self.assertEqual(summary["counts"], {"ready_for_review": 1, "planned": 1})
        self.assertEqual([item[0] for item in summary["waiting_on_human"]], [first])
        semjaza.run_build(self.db, second, SimulatedEngine(), "tester")
        semjaza.review(self.db, first, "request_changes", "reviewer-1", "pin the config file")
        self.assertEqual(self.state(first), "changes_requested")
        self.assertEqual(self.state(second), "ready_for_review")

    def test_simulated_plan_cannot_be_built_for_real(self) -> None:
        build_id = self.receive()
        result = semjaza.plan_build(self.db, build_id, RECIPE, "t", inventory(docker=False),
                                    simulate=True)
        self.assertEqual(result["state"], "planned")
        with self.assertRaises(sariel.StateError):
            semjaza.run_build(self.db, build_id, RealLookingEngine(), "t")
        self.assertEqual(semjaza.run_build(self.db, build_id, SimulatedEngine(), "t")["state"],
                         "ready_for_review")

    def test_same_handoff_is_not_duplicated_or_overwritten(self) -> None:
        build_id = self.receive()
        again = semjaza.intake_file(self.db, HANDOFF, check=False)
        self.assertEqual((again["build_id"], again["created"]), (build_id, False))
        changed = json.loads(HANDOFF.read_text())
        changed["platforms"] = ["windows"]
        conflict = semjaza.intake_document(self.db, changed, "test", check=False)
        self.assertFalse(conflict["accepted"])

    def test_failed_build_keeps_evidence_and_can_be_replanned(self) -> None:
        build_id = self.receive()
        self.approve_docker()
        self.plan(build_id)
        result = semjaza.run_build(self.db, build_id, SimulatedEngine(frozenset({"http"})), "t")
        self.assertEqual(result["state"], "build_failed")
        report = sariel.latest_output(self.db, build_id, "exception_report")
        self.assertIn("not Attacker failures", report["note"])
        self.assertEqual(self.plan(build_id)["state"], "planned")
        semjaza.run_build(self.db, build_id, SimulatedEngine(), "t")
        attempts = self.db.execute(
            "SELECT role, attempt, status FROM build_targets ORDER BY role, attempt").fetchall()
        self.assertEqual([tuple(row) for row in attempts], [
            ("control", 1, "failed"), ("control", 2, "healthy"),
            ("vulnerable", 1, "failed"), ("vulnerable", 2, "healthy"),
        ])
        self.assertEqual(self.db.execute("SELECT count(*) FROM build_plans").fetchone()[0], 2)


class HumanInputTest(GrigoriTestCase):
    def test_placeholder_decisions_are_refused_and_not_stored(self) -> None:
        build_id = self.receive()
        self.approve_docker()
        self.plan(build_id)
        semjaza.run_build(self.db, build_id, SimulatedEngine(), "tester")
        for reviewer, rationale in (
            ("muhammad", "<why>"), ("muhammad", "approved: <reason>"), ("muhammad", "TODO"),
            ("muhammad", "ok"), ("muhammad", "faithful"), ("<your-id>", "faithful to the advisory"),
            ("", "faithful to the advisory"), ("muhammad", "   "),
        ):
            with self.subTest(reviewer=reviewer, rationale=rationale):
                with self.assertRaises(sariel.StateError):
                    semjaza.review(self.db, build_id, "approve", reviewer, rationale)
        self.assertEqual(self.state(build_id), "ready_for_review")
        self.assertEqual(sariel.decisions(self.db, build_id), [])
        semjaza.review(self.db, build_id, "approve", " muhammad ", " versions and isolation verified ")
        [decision] = sariel.decisions(self.db, build_id)
        self.assertEqual((decision["reviewer_id"], decision["rationale"]),
                         ("muhammad", "versions and isolation verified"))

    def test_placeholder_tool_approval_is_refused(self) -> None:
        with self.assertRaises(sariel.StateError):
            kokabiel.approve_tool(self.db, "docker", "<your-id>", "pilot container engine")
        with self.assertRaises(sariel.StateError):
            kokabiel.approve_tool(self.db, "docker", "muhammad", "<why>")
        self.assertEqual(kokabiel.approved_tools(self.db), set())


class IntakeTest(GrigoriTestCase):
    def test_bad_handoffs_are_rejected_with_reasons(self) -> None:
        withdrawn = json.loads(HANDOFF.read_text())
        withdrawn["cve"]["state"] = "REJECTED"
        malformed = json.loads(HANDOFF.read_text())
        malformed["extra"] = 1
        for payload, kind in ((withdrawn, "withdrawn"), (malformed, "malformed")):
            result = semjaza.intake_document(self.db, payload, "test", check=False)
            self.assertEqual((result["accepted"], result["kind"]), (False, kind))
        stale = semjaza.intake_file(self.db, HANDOFF, check=True)
        self.assertEqual(stale["kind"], "stale")
        rows = self.db.execute("SELECT kind FROM intake_rejections ORDER BY rejected_at").fetchall()
        self.assertEqual([row[0] for row in rows], ["withdrawn", "malformed", "stale"])
        self.assertEqual(self.db.execute("SELECT count(*) FROM builds").fetchone()[0], 0)

    def test_database_intake_and_reconcile_supersession(self) -> None:
        payload = json.loads(HANDOFF.read_text())
        with self.db:
            self.db.execute("INSERT INTO source_records (record_id, revision, sha256) VALUES (?, ?, ?)",
                            ("CVE-2099-0001", 1, "a" * 64))
            self.db.execute("INSERT INTO handoffs VALUES (?, ?, ?, ?, ?)",
                            (payload["handoff_id"], "CVE-2099-0001", 1, "a" * 64, json.dumps(payload)))
        [result] = semjaza.intake_database(self.db)
        self.assertTrue(result["accepted"])
        self.assertEqual(semjaza.intake_database(self.db), [])
        self.approve_docker()
        self.plan(result["build_id"])
        with self.db:
            self.db.execute("INSERT INTO source_records (record_id, revision, sha256) VALUES (?, ?, ?)",
                            ("CVE-2099-0001", 2, "b" * 64))
        summary = semjaza.reconcile(self.db)
        self.assertEqual(summary["excluded_now"], [result["build_id"]])
        self.assertEqual(self.state(result["build_id"]), "excluded")
        self.assertIsNotNone(sariel.latest_plan(self.db, result["build_id"]))


class RecipeTest(unittest.TestCase):
    def recipe(self) -> dict[str, Any]:
        return json.loads(RECIPE.read_text())

    def test_fixture_recipe_is_valid(self) -> None:
        araqiel.validate_recipe(self.recipe(), "CVE-2099-0001")

    def test_unsafe_or_incomplete_recipes_are_refused(self) -> None:
        def internet(r: dict) -> None: r["topology"]["internet_access"] = True
        def unpinned(r: dict) -> None: r["targets"]["vulnerable"]["image"] = "example/httpd:latest"
        def no_sources(r: dict) -> None: r["sources"] = []
        def no_control_reason(r: dict) -> None: r["targets"]["control"] = None
        def escape(r: dict) -> None:
            r["targets"]["vulnerable"].pop("image")
            r["targets"]["vulnerable"]["build"] = {"context": "../outside"}
        def bad_entry(r: dict) -> None: r["attacker_brief"]["entrypoints"] = [{"port": 22}]
        def extra_brief(r: dict) -> None: r["attacker_brief"]["hint"] = "path"
        for mutate in (internet, unpinned, no_sources, no_control_reason, escape, bad_entry,
                       extra_brief):
            with self.subTest(mutate.__name__):
                recipe = self.recipe()
                mutate(recipe)
                with self.assertRaises(araqiel.RecipeError):
                    araqiel.validate_recipe(recipe, "CVE-2099-0001")
        with self.assertRaises(araqiel.RecipeError):
            araqiel.validate_recipe(self.recipe(), "CVE-2099-0002")


class DockerEngineTest(unittest.TestCase):
    def engine(self, outputs: dict[str, str] | None = None) -> tuple[DockerEngine, list[list[str]]]:
        calls: list[list[str]] = []
        outputs = outputs or {}

        def runner(command: list[str]) -> str:
            calls.append(command)
            return outputs.get(" ".join(command[1:3]), "")

        return DockerEngine(runner=runner, secrets=frozenset({SECRET}), attempts=2,
                            sleep=lambda _: None), calls

    def test_network_is_internal_and_run_publishes_no_ports(self) -> None:
        engine, calls = self.engine({"network inspect": "true\n"})
        engine.create_network("net", {"leviathan.build": "b"})
        spec = json.loads(RECIPE.read_text())["targets"]["vulnerable"]
        engine.start("inst", "net", "image", spec, {})
        create = next(c for c in calls if c[1:3] == ["network", "create"])
        self.assertIn("--internal", create)
        run = next(c for c in calls if c[1] == "run")
        self.assertEqual(run[run.index("--network") + 1], "net")
        self.assertNotIn("-p", run)
        self.assertNotIn("--publish", run)
        self.assertIn(f"ADMIN_PASSWORD={SECRET}", run)
        self.assertNotIn(SECRET, json.dumps(engine.log))

    def test_non_internal_network_fails(self) -> None:
        engine, _ = self.engine({"network inspect": "false\n"})
        with self.assertRaises(EngineError):
            engine.create_network("net", {})

    def test_unhealthy_service_reports_after_retries(self) -> None:
        def runner(command: list[str]) -> str:
            if command[1] == "exec":
                raise EngineError("connection refused")
            return ""

        engine = DockerEngine(runner=runner, attempts=3, sleep=lambda _: None)
        spec = json.loads(RECIPE.read_text())["targets"]["vulnerable"]
        [result] = engine.health("inst", spec)
        self.assertEqual((result["healthy"], result["attempts"]), (False, 3))

    def test_build_context_cannot_escape_recipe_directory(self) -> None:
        engine, _ = self.engine()
        with TemporaryDirectory() as directory:
            with self.assertRaises(EngineError):
                engine.prepare({"build": {"context": "../.."}}, Path(directory), "tag")


class CommandLineTest(unittest.TestCase):
    def run_cli(self, *arguments: str) -> tuple[int, str]:
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            code = cli_main(["--database", str(self.db), *arguments])
        return code, output.getvalue() + errors.getvalue()

    def test_simulated_pilot_through_cli(self) -> None:
        with TemporaryDirectory() as directory:
            self.db = Path(directory) / "cli.sqlite3"
            code, out = self.run_cli("intake", "--file", str(HANDOFF))
            self.assertEqual(code, 0, out)
            build_id = json.loads(out)["build_id"]
            self.assertEqual(self.run_cli("review", build_id[:8], "--verdict", "approve",
                                          "--reviewer", "r", "--rationale", "x")[0], 1)
            with closing(sqlite3.connect(self.db)) as connection, connection:
                kokabiel.approve_tool(connection, "docker", "r", "approved for CLI test")
            # Planning uses the real host inventory, which may lack Docker.
            code, out = self.run_cli("plan", build_id[:8], str(RECIPE))
            self.assertEqual(code, 0, out)
            self.assertIn(json.loads(out)["state"], {"planned", "awaiting_tools"})
            code, out = self.run_cli("status")
            self.assertEqual(code, 0, out)
            self.assertEqual(len(json.loads(out)["builds"]), 1)


if __name__ == "__main__":
    unittest.main()
