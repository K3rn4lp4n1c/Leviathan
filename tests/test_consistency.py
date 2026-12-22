"""Tests for CVE-consistency evidence and the validated state."""

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from grigori import araqiel, ezeqeel, kokabiel, sariel, semjaza
from tests.test_grigori import (FIX_DIFF, FIX_URL, HANDOFF, RECIPE, TARGET_FILES,
                                ConsistentEngine, fetch_fix, inventory)

AFFECTED = [{"product": "p", "versions": [{"version": "0", "lessThan": "4.8.1",
                                           "status": "affected"}]}]
# CVE-2021-44228's record: a custom, non-version upper bound and a changes list.
LOG4J = [{"product": "Apache Log4j2", "versions": [{
    "version": "2.0-beta9", "status": "affected", "lessThan": "log4j-core*",
    "versionType": "custom", "changes": [
        {"at": "2.3.1", "status": "unaffected"}, {"at": "2.4", "status": "affected"},
        {"at": "2.12.2", "status": "unaffected"}, {"at": "2.13.0", "status": "affected"},
        {"at": "2.15.0", "status": "unaffected"}]}]}]


class VersionTest(unittest.TestCase):
    def test_ranges_from_cve_records(self) -> None:
        cases = [
            (AFFECTED, "4.8.0", True), (AFFECTED, "4.8.1", False),
            ([{"versions": [{"version": "< 4.8.1", "status": "affected"}]}], "4.7.9", True),
            ([{"versions": [{"version": ">= 2.0, < 2.3.4", "status": "affected"}]}], "1.9", False),
            ([{"versions": [{"version": "1.2.3", "status": "affected"}]}], "1.2.3", True),
            ([{"versions": [{"version": "n/a", "status": "affected"}]}], "1.0", None),
        ]
        for affected, version, expected in cases:
            self.assertEqual(ezeqeel.affected_by_record(version, affected)["affected"], expected,
                             (affected, version))

    def test_changes_lists_decide_the_status(self) -> None:
        cases = {"2.0-beta8": False, "2.0-beta9": True, "2.3.0": True, "2.3.1": False,
                 "2.4": True, "2.12.1": True, "2.12.2": False, "2.13.0": True,
                 "2.14.1": True, "2.15.0": False, "2.17.1": False}
        for version, expected in cases.items():
            result = ezeqeel.affected_by_record(version, LOG4J)
            self.assertEqual(result["affected"], expected, version)
            self.assertEqual(result["ranges"][0]["rule"], "changes")
        bounded = [{"versions": [{**LOG4J[0]["versions"][0], "lessThan": "2.14.0"}]}]
        self.assertFalse(ezeqeel.affected_by_record("2.14.1", bounded)["affected"])

    def test_diff_signature_ignores_context_and_moved_lines(self) -> None:
        diff = FIX_DIFF + "@@ -9,2 +9,2 @@\n-    moved();\n+    moved();\n-  }\n+  };\n"
        lines = ezeqeel.signature(ezeqeel.parse_diff(diff)["src/auth.c"])
        self.assertEqual(lines, {"removed": ["return compare(user, NULL);"],
                                 "added": ["return compare_constant_time(user, expected);"]})

    def test_comment_only_lines_do_not_identify_a_fix(self) -> None:
        diff = ("diff --git a/A.java b/A.java\n--- a/A.java\n+++ b/A.java\n@@ -1,2 +1,4 @@\n"
                "-        lookup(name);\n+        // This is OK.\n+        /* reworded */\n"
                "+        restricted(name);\n+    #include <limits.h>\n")
        lines = ezeqeel.signature(ezeqeel.parse_diff(diff)["A.java"])
        self.assertEqual(lines, {"removed": ["lookup(name);"],
                                 "added": ["restricted(name);", "#include <limits.h>"]})

    def test_fix_url_forms(self) -> None:
        self.assertEqual(ezeqeel.fix_api_url(FIX_URL),
                         "https://api.github.com/repos/example/httpd/commits/" + FIX_URL[-40:])
        self.assertEqual(ezeqeel.fix_api_url("https://github.com/o/r/pull/12"),
                         "https://api.github.com/repos/o/r/pulls/12")
        with self.assertRaises(ValueError):
            ezeqeel.fix_api_url("https://example.test/fix")


class ValidationTest(unittest.TestCase):
    def setUp(self) -> None:
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.db = sariel.connect(self.root / "leviathan.sqlite3")
        self.addCleanup(self.db.close)
        intake = semjaza.intake_document(self.db, json.loads(HANDOFF.read_text()), "test",
                                         check=False)
        self.build_id = intake["build_id"]
        with self.db:
            kokabiel.approve_tool(self.db, "docker", "admin", "pilot container engine")

    def built(self, recipe: dict[str, Any] | None = None) -> None:
        path = self.root / "recipe.json"
        path.write_text(json.dumps(recipe or json.loads(RECIPE.read_text())))
        semjaza.plan_build(self.db, self.build_id, path, "builder-person", inventory())
        semjaza.run_build(self.db, self.build_id, ConsistentEngine(), "builder-person")
        semjaza.review(self.db, self.build_id, "approve", "reviewer-1", "fidelity looks right")

    def collect(self, engine: ConsistentEngine | None = None, fetch: Any = fetch_fix) -> dict:
        return semjaza.collect_consistency(self.db, self.build_id, engine or ConsistentEngine(),
                                           "tester", fetch)

    def test_each_check_can_fail(self) -> None:
        self.built()
        swapped = {"vulnerable": TARGET_FILES["control"], "control": TARGET_FILES["vulnerable"]}
        reused = "    while (more()) {\n    next();\n"
        mostly_fixed = {
            "vulnerable": {**TARGET_FILES["vulnerable"], "/opt/httpd/src/auth.c":
                           TARGET_FILES["vulnerable"]["/opt/httpd/src/auth.c"] + reused},
            "control": {**TARGET_FILES["control"], "/opt/httpd/src/auth.c":
                        TARGET_FILES["control"]["/opt/httpd/src/auth.c"] + reused}}
        reusing_diff = FIX_DIFF + "+    while (more()) {\n+    next();\n"

        def fetch_mostly(url: str) -> tuple[str, str]:
            return fetch_fix(url)[0], reusing_diff
        no_fix = {role: {**files, "/opt/httpd/src/auth.c": TARGET_FILES["vulnerable"][
            "/opt/httpd/src/auth.c"]} for role, files in TARGET_FILES.items()}
        cases = {
            "swapped targets": (ConsistentEngine(swapped), fetch_fix,
                                {"installed_version": "fail", "fix_diff": "fail"}),
            "fix missing in control": (ConsistentEngine(no_fix), fetch_fix,
                                       {"fix_diff": "fail"}),
            "entry point answers 404": (ConsistentEngine(status=404), fetch_fix,
                                        {"entry_point": "fail"}),
            "fix cannot be fetched": (ConsistentEngine(), self.unreachable,
                                      {"fix_diff": "unavailable"}),
            "fix mostly present in the vulnerable target": (
                ConsistentEngine(mostly_fixed), fetch_mostly, {"fix_diff": "fail"}),
        }
        for name, (engine, fetch, expected) in cases.items():
            with self.subTest(name):
                result = self.collect(engine, fetch)
                self.assertFalse(result["consistent"])
                for check, status in expected.items():
                    self.assertEqual(result["checks"][check], status)
                with self.assertRaises(sariel.StateError):
                    semjaza.validate(self.db, self.build_id, "validator-1", "checked the evidence")

    @staticmethod
    def unreachable(url: str) -> tuple[str, str]:
        raise OSError("GitHub API unreachable")

    def test_fix_must_be_referenced_by_the_cve_record(self) -> None:
        recipe = json.loads(RECIPE.read_text())
        recipe["consistency"]["fix_url"] = "https://github.com/someone/fork/commit/" + "b" * 40
        self.built(recipe)
        result = self.collect()
        self.assertEqual(result["checks"]["fix_diff"], "unavailable")
        self.assertIn("not referenced", result["evidence"]["checks"]["fix_diff"]["error"])

    def test_added_lines_already_in_the_file_are_tolerated_in_a_minority(self) -> None:
        self.built()
        reused = "    while (more()) {\n"
        files = {role: {**TARGET_FILES[role], "/opt/httpd/src/auth.c":
                        TARGET_FILES[role]["/opt/httpd/src/auth.c"] + reused}
                 for role in TARGET_FILES}
        diff = FIX_DIFF + "+    while (more()) {\n+    restricted(name);\n+    audit(name);\n"
        files["control"]["/opt/httpd/src/auth.c"] += "    restricted(name);\n    audit(name);\n"
        result = self.collect(ConsistentEngine(files), lambda url: (fetch_fix(url)[0], diff))
        self.assertEqual(result["checks"]["fix_diff"], "pass")
        roles = result["evidence"]["checks"]["fix_diff"]["files"]["src/auth.c"]["roles"]
        self.assertEqual(roles["vulnerable"]["added_lines_present"], 1)

    def test_builder_fixable_failures_reopen_the_build_before_review(self) -> None:
        path = self.root / "recipe.json"
        path.write_text(RECIPE.read_text())
        semjaza.plan_build(self.db, self.build_id, path, "builder-person", inventory())
        semjaza.run_build(self.db, self.build_id, ConsistentEngine(), "builder-person")
        failing = self.collect(ConsistentEngine(status=404))["evidence"]
        self.assertEqual(semjaza.consistency_blockers(failing),
                         {"builder": ["entry_point"], "person": []})
        self.assertEqual(semjaza.reopen_after_consistency(self.db, self.build_id, "agent",
                                                          failing), "assessing")
        self.assertEqual(sariel.get_build(self.db, self.build_id)["state"], "assessing")
        self.assertIsNone(semjaza.reopen_after_consistency(self.db, self.build_id, "agent",
                                                           failing))

    def test_validator_is_independent_and_evidence_must_be_current(self) -> None:
        self.built()
        with self.assertRaises(sariel.StateError):
            semjaza.validate(self.db, self.build_id, "validator-1", "no evidence was collected")
        self.assertTrue(self.collect()["consistent"])
        with self.assertRaisesRegex(sariel.StateError, "independent"):
            semjaza.validate(self.db, self.build_id, "builder-person", "I built it and it works")
        result = semjaza.validate(self.db, self.build_id, "validator-1",
                                  "all three checks pass on both targets")
        self.assertEqual(result["validation"]["validated_by"], "validator-1")
        self.assertTrue(result["validation"]["validated_at"])
        self.assertEqual(sariel.get_build(self.db, self.build_id)["state"], "validated")
        with self.assertRaises(sariel.StateError):
            semjaza.validate(self.db, self.build_id, "validator-2", "validating it a second time")

    def test_vm_recipes_are_refused(self) -> None:
        recipe = json.loads(RECIPE.read_text())
        recipe["environment"] = "vm"
        with self.assertRaisesRegex(araqiel.RecipeError, "only a container engine"):
            araqiel.validate_recipe(recipe, "CVE-2099-0001")

    def test_consistency_section_is_checked(self) -> None:
        def unsafe_path(r: dict) -> None: r["consistency"]["entry_check"]["path"] = "/a?id=1'"
        def post(r: dict) -> None: r["consistency"]["entry_check"]["method"] = "POST"
        def other_port(r: dict) -> None: r["consistency"]["entry_check"]["port"] = 9090
        def relative(r: dict) -> None: r["consistency"]["fix_files"] = {"a.c": "a.c"}
        def not_github(r: dict) -> None: r["consistency"]["fix_url"] = "https://example.test/x"
        def missing(r: dict) -> None: del r["consistency"]
        for mutate in (unsafe_path, post, other_port, relative, not_github, missing):
            with self.subTest(mutate.__name__):
                recipe = json.loads(RECIPE.read_text())
                mutate(recipe)
                with self.assertRaises(araqiel.RecipeError):
                    araqiel.validate_recipe(recipe, "CVE-2099-0001")


class FixDesignationTest(unittest.TestCase):
    """A record with no GitHub fix reference needs a person to designate the fix."""

    def setUp(self) -> None:
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.db = sariel.connect(self.root / "leviathan.sqlite3")
        self.addCleanup(self.db.close)
        handoff = json.loads(HANDOFF.read_text())
        handoff["fix_references"] = [{"url": "https://example.test/fix", "tags": ["patch"]}]
        self.build_id = semjaza.intake_document(self.db, handoff, "test",
                                                check=False)["build_id"]
        with self.db:
            kokabiel.approve_tool(self.db, "docker", "admin", "pilot container engine")
        path = self.root / "recipe.json"
        path.write_text(RECIPE.read_text())
        semjaza.plan_build(self.db, self.build_id, path, "builder-person", inventory())
        semjaza.run_build(self.db, self.build_id, ConsistentEngine(), "builder-person")

    def collect(self) -> dict[str, Any]:
        return semjaza.collect_consistency(self.db, self.build_id, ConsistentEngine(),
                                           "builder-person", fetch_fix)

    def designate(self, **changes: str) -> dict[str, Any]:
        values = {"fix_url": FIX_URL, "evidence_url": "https://example.test/fix",
                  "reviewer": "validator-1",
                  "rationale": "release notes name this commit as the fix", **changes}
        return semjaza.designate_fix(self.db, self.build_id, **values)

    def test_without_a_designation_a_person_is_needed_and_the_build_stays(self) -> None:
        evidence = self.collect()["evidence"]
        self.assertEqual(evidence["checks"]["fix_diff"]["status"], "unavailable")
        self.assertIn("designate-fix", evidence["checks"]["fix_diff"]["error"])
        self.assertEqual(semjaza.consistency_blockers(evidence),
                         {"builder": [], "person": ["fix_diff"]})
        self.assertIsNone(semjaza.reopen_after_consistency(self.db, self.build_id, "agent",
                                                           evidence))
        self.assertEqual(sariel.get_build(self.db, self.build_id)["state"], "ready_for_review")

    def test_designation_rules(self) -> None:
        refused = {
            "builder designates": {"reviewer": "builder-person"},
            "evidence not in the record": {"evidence_url": "https://elsewhere.test/blog"},
            "not a GitHub fix": {"fix_url": "https://example.test/fix"},
            "placeholder rationale": {"rationale": "<why>"},
        }
        for name, changes in refused.items():
            with self.subTest(name), self.assertRaises(sariel.StateError):
                self.designate(**changes)
        designation = self.designate()
        self.assertEqual(designation["designated_by"], "validator-1")
        evidence = self.collect()["evidence"]
        fix = evidence["checks"]["fix_diff"]
        self.assertEqual(fix["status"], "pass")
        self.assertFalse(fix["official"])
        self.assertEqual(fix["designation"]["designation_id"], designation["designation_id"])
        self.assertTrue(evidence["consistent"])
        with self.assertRaises(Exception):
            with self.db:
                self.db.execute("DELETE FROM fix_designations")

    def test_records_with_a_github_fix_cannot_be_overridden(self) -> None:
        other = TemporaryDirectory()
        self.addCleanup(other.cleanup)
        db = sariel.connect(Path(other.name) / "leviathan.sqlite3")
        self.addCleanup(db.close)
        build_id = semjaza.intake_document(db, json.loads(HANDOFF.read_text()), "test",
                                           check=False)["build_id"]
        with self.assertRaisesRegex(sariel.StateError, "already references"):
            semjaza.designate_fix(db, build_id, FIX_URL, "https://example.test/fix",
                                  "validator-1", "release notes name this commit")


if __name__ == "__main__":
    unittest.main()
