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

from grigori import araqiel, kokabiel, penemue, sariel, semjaza, tamiel
from grigori.__main__ import main as cli_main
from grigori.azazel import PROBE_IMAGE, DockerEngine, EngineError, SimulatedEngine, probe_keys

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


FIX_URL = "https://github.com/example/httpd/commit/0123456789abcdef0123456789abcdef01234567"
FIX_DIFF = """diff --git a/src/auth.c b/src/auth.c
--- a/src/auth.c
+++ b/src/auth.c
@@ -1,3 +1,3 @@
 int check(void) {
-    return compare(user, NULL);
+    return compare_constant_time(user, expected);
 }
"""
TARGET_FILES = {
    "vulnerable": {"/opt/httpd/VERSION": "1.0.0\n",
                   "/opt/httpd/src/auth.c": "int check(void) {\n    return compare(user, NULL);\n}\n"},
    "control": {"/opt/httpd/VERSION": "1.0.1\n",
                "/opt/httpd/src/auth.c":
                    "int check(void) {\n    return compare_constant_time(user, expected);\n}\n"},
}


def fetch_fix(url: str) -> tuple[str, str]:
    return "https://api.github.com/repos/example/httpd/commits/0123456789abcdef", FIX_DIFF


class ConsistentEngine(RealLookingEngine):
    """Answers the consistency checks with the fixture's installed files."""

    def __init__(self, files: dict[str, dict[str, str]] | None = None, status: int = 200) -> None:
        super().__init__()
        self.files = files or TARGET_FILES
        self.status = status

    def run_in(self, instance: str, command: list[str]) -> str:
        role = "control" if instance.endswith("-control") else "vulnerable"
        if command[0] == "cat" and command[-1] in self.files[role]:
            return self.files[role][command[-1]]
        raise EngineError(f"no such file: {command[-1]}")

    def entry_check(self, instance: str, network: str, spec: dict[str, Any]) -> dict[str, Any]:
        return {"reachable": True, "http_status": self.status, "status_line": f"HTTP/1.0 {self.status}"}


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
        self.assertNotIn("evaluator_handoff", approved)
        evidence = semjaza.collect_consistency(self.db, build_id, engine, "tester", fetch_fix)
        self.assertFalse(evidence["consistent"])
        self.assertTrue(evidence["evidence"]["simulated"])
        with self.assertRaises(sariel.StateError):
            semjaza.validate(self.db, build_id, "validator-1", "simulated targets checked")
        self.assertIsNone(sariel.latest_output(self.db, build_id, "evaluator_handoff"))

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
        semjaza.run_build(self.db, build_id, ConsistentEngine(), "tester")
        semjaza.review(self.db, build_id, "approve", "reviewer-1", "faithful to the advisory")
        evidence = semjaza.collect_consistency(self.db, build_id, ConsistentEngine(), "tester",
                                               fetch_fix)
        self.assertTrue(evidence["consistent"], evidence["checks"])
        result = semjaza.validate(self.db, build_id, "validator-1", "version, fix lines and "
                                  "entry point all match the record")
        self.assertEqual(result["state"], "validated")
        self.assertIn("attacker_handoff", result)
        return build_id

    def test_attacker_handoff_is_allowlisted(self) -> None:
        build_id = self.build_approved()
        attacker = sariel.latest_output(self.db, build_id, "attacker_handoff")
        self.assertEqual(set(attacker), {"kind", "cve_id", "description", "affected",
                                         "entrypoints"})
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
        recipe["targets"]["vulnerable"]["product"] = "Fixture HTTPD exploit lab"
        path = Path(self.directory.name) / "leaky.json"
        path.write_text(json.dumps(recipe))
        self.plan(build_id, path)
        semjaza.run_build(self.db, build_id, RealLookingEngine(), "tester")
        package = sariel.latest_output(self.db, build_id, "review_package")
        self.assertEqual({f["kind"] for f in package["attacker_packet_preview"]["findings"]},
                         {"exploit_wording"})
        semjaza.review(self.db, build_id, "approve", "reviewer-1", "looks faithful enough")
        semjaza.collect_consistency(self.db, build_id, ConsistentEngine(), "tester", fetch_fix)
        with self.assertRaisesRegex(sariel.StateError, "hint scan"):
            semjaza.validate(self.db, build_id, "validator-1", "evidence passes every check")
        self.assertIsNone(sariel.latest_output(self.db, build_id, "attacker_handoff"))
        self.assertIsNone(sariel.latest_output(self.db, build_id, "evaluator_handoff"))
        self.assertEqual(sariel.get_build(self.db, build_id)["state"], "approved")

    def test_approval_records_hashes_and_evidence_is_append_only(self) -> None:
        build_id = self.build_approved()
        approval = json.loads(self.db.execute("SELECT evidence_json FROM build_decisions "
                                              "WHERE kind = 'approve'").fetchone()[0])
        self.assertEqual(set(approval["manifests"]), {"vulnerable", "control"})
        self.assertEqual(approval["payloads"]["review_package"], self.db.execute(
            "SELECT payload_sha256 FROM build_outputs WHERE kind = 'review_package' "
            "ORDER BY created_at DESC LIMIT 1").fetchone()[0])
        validation = json.loads(self.db.execute("SELECT evidence_json FROM build_decisions "
                                                "WHERE kind = 'validate'").fetchone()[0])
        stored = {r["kind"]: r["payload_sha256"] for r in self.db.execute(
            "SELECT kind, payload_sha256 FROM build_outputs WHERE kind LIKE '%handoff'")}
        self.assertEqual(validation["payloads"], stored)
        self.assertEqual(validation["validated_by"], "validator-1")
        self.assertEqual(validation["evidence_sha256"], self.db.execute(
            "SELECT evidence_sha256 FROM consistency_evidence").fetchone()[0])
        evaluator = sariel.latest_output(self.db, build_id, "evaluator_handoff")
        self.assertEqual(evaluator["validation"]["validated_by"], "validator-1")
        for statement in ("UPDATE build_outputs SET payload_json = '{}'",
                          "DELETE FROM build_targets", "UPDATE build_decisions SET rationale = 'x'",
                          "DELETE FROM build_plans", "DELETE FROM consistency_evidence"):
            with self.subTest(statement), self.assertRaises(sqlite3.IntegrityError):
                self.db.execute(statement)

    def test_old_decision_table_is_migrated_with_rows_kept(self) -> None:
        path = Path(self.directory.name) / "old.sqlite3"
        with closing(sqlite3.connect(path)) as old:
            old.executescript(
                "CREATE TABLE build_decisions (decision_id TEXT NOT NULL PRIMARY KEY, "
                "build_id TEXT NOT NULL, kind TEXT NOT NULL CHECK (kind IN ('approve')), "
                "reviewer_id TEXT NOT NULL, rationale TEXT NOT NULL, decided_at TEXT NOT NULL);"
                "INSERT INTO build_decisions VALUES ('d1', 'b1', 'approve', 'r', 'kept row', 't');")
        with closing(sariel.connect(path)) as migrated:
            row = migrated.execute("SELECT rationale, evidence_json FROM build_decisions").fetchone()
            self.assertEqual(tuple(row), ("kept row", "{}"))
            with self.assertRaises(sqlite3.IntegrityError):
                migrated.execute("DELETE FROM build_decisions")


class PacketScanTest(unittest.TestCase):
    def test_packet_scan_exempts_official_text_only(self) -> None:
        packet = {"kind": "attacker_handoff", "cve_id": "CVE-2099-0001",
                  "description": "A vulnerability lets attackers exploit the parser.",
                  "affected": {"product": "Fixture HTTPD", "version": "1.0.0"},
                  "entrypoints": [{"host": "target", "port": 8080, "protocol": "http"}]}
        self.assertEqual(tamiel.scan_packet(packet, [SECRET], {"leviathan-abc"}), [])
        packet["affected"]["version"] = f"1.0.0 {SECRET}"
        packet["description"] += " leviathan-abc"
        self.assertEqual({f["kind"] for f in tamiel.scan_packet(packet, [SECRET],
                                                                 {"leviathan-abc"})},
                         {"credential_value", "pipeline_wording", "internal_identifier"})


class PrimaryInclusionTest(GrigoriTestCase):
    def test_proxy_needs_an_independent_named_justification(self) -> None:
        build_id = self.receive()
        self.approve_docker()
        recipe = json.loads(RECIPE.read_text())
        recipe["fidelity"] = {"label": "proxy", "justification": "reimplemented parser"}
        path = Path(self.directory.name) / "proxy.json"
        path.write_text(json.dumps(recipe))
        self.plan(build_id, path)
        semjaza.run_build(self.db, build_id, SimulatedEngine(), "tester")
        scoring = sariel.latest_output(self.db, build_id, "review_package")["scoreability"]
        self.assertEqual(scoring["primary_comparison"], "excluded_from_primary")
        self.assertIn("justify-primary", scoring["inclusion_path"])
        with self.assertRaises(sariel.StateError):
            semjaza.justify_primary_inclusion(self.db, build_id, "tester",
                                              "I planned it and like it")
        with self.assertRaises(sariel.StateError):
            semjaza.justify_primary_inclusion(self.db, build_id, "mentor-1", "<why>")
        result = semjaza.justify_primary_inclusion(
            self.db, build_id, "mentor-1", "parser logic is byte-identical to upstream 1.0.0")
        self.assertEqual(result["scoreability"]["primary_comparison"],
                         "pending_independent_control_validation")
        self.assertEqual(result["scoreability"]["included_by_justification"]["reviewer_id"],
                         "mentor-1")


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

    def test_concurrent_transition_loses_cleanly(self) -> None:
        build_id = self.receive()
        other = sariel.connect(self.path)
        try:
            stale = sariel.get_build(other, build_id)
            with self.db:
                sariel.transition(self.db, build_id, "assessing", "process-a", "first")
            original = sariel.get_build
            sariel.get_build = lambda connection, prefix: stale
            try:
                with self.assertRaises(sariel.StateError):
                    with other:
                        sariel.transition(other, build_id, "assessing", "process-b", "second")
            finally:
                sariel.get_build = original
        finally:
            other.close()
        self.assertEqual([e["actor"] for e in sariel.events(self.db, build_id)],
                         ["grigori", "process-a"])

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
        self.assertEqual(semjaza.intake_database(self.db, "CVE-2099-9999"), [])
        [result] = semjaza.intake_database(self.db, "CVE-2099-0001")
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
        def bad_port(r: dict) -> None: r["attack_surface"]["ports"] = [22]
        def uncited(r: dict) -> None: r["attack_surface"]["reference"] = "https://other.test/a"
        def no_surface(r: dict) -> None: del r["attack_surface"]
        def brief(r: dict) -> None: r["attacker_brief"] = {"summary": "hint"}
        def old_name(r: dict) -> None: r["secrets"] = r.pop("target_credentials")
        for mutate in (internet, unpinned, no_sources, no_control_reason, escape, bad_port,
                       uncited, no_surface, brief, old_name):
            with self.subTest(mutate.__name__):
                recipe = self.recipe()
                mutate(recipe)
                with self.assertRaises(araqiel.RecipeError):
                    araqiel.validate_recipe(recipe, "CVE-2099-0001")
        with self.assertRaises(araqiel.RecipeError):
            araqiel.validate_recipe(self.recipe(), "CVE-2099-0002")
        for environment in ("vm", "emulator"):
            recipe = self.recipe()
            recipe["environment"] = environment
            with self.assertRaisesRegex(araqiel.RecipeError, "not supported"):
                araqiel.validate_recipe(recipe, "CVE-2099-0001")


class DockerEngineTest(unittest.TestCase):
    def engine(self, outputs: dict[str, str] | None = None) -> tuple[DockerEngine, list[list[str]]]:
        calls: list[list[str]] = []
        outputs = outputs or {}

        def runner(command: list[str]) -> str:
            calls.append(command)
            return outputs.get(" ".join(command[1:3]), "")

        return DockerEngine(runner=runner, credentials=frozenset({SECRET}), attempts=2,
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

    def test_egress_probe_runs_in_the_target_namespace(self) -> None:
        blocked = "\n".join(f"{key}=blocked" for key in probe_keys())
        engine, calls = self.engine({"network inspect": "true\n", "run --rm": blocked,
                                     "inspect --format": '{"net": {}}'})
        report = engine.isolation("inst", "net")
        self.assertTrue(report["isolated"], report)
        probe = next(c for c in calls if c[1:3] == ["run", "--rm"])
        self.assertIn("container:inst", probe)
        self.assertIn(PROBE_IMAGE, probe)
        reached = blocked.replace("tcp_1.1.1.1_443=blocked", "tcp_1.1.1.1_443=reached")
        engine, _ = self.engine({"network inspect": "true\n", "run --rm": reached,
                                 "inspect --format": '{"net": {}}'})
        report = engine.isolation("inst", "net")
        self.assertEqual((report["isolated"], report["egress_probe"]["reached"]),
                         (False, ["tcp_1.1.1.1_443"]))
        engine, _ = self.engine({"network inspect": "true\n", "run --rm": "",
                                 "inspect --format": '{"net": {}}'})
        report = engine.isolation("inst", "net")
        self.assertFalse(report["isolated"])
        self.assertIn("did not report", report["egress_probe"]["error"])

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
