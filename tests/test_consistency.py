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

    def test_diff_signature_ignores_context_and_moved_lines(self) -> None:
        diff = FIX_DIFF + "@@ -9,2 +9,2 @@\n-    moved();\n+    moved();\n-  }\n+  };\n"
        lines = ezeqeel.signature(ezeqeel.parse_diff(diff)["src/auth.c"])
        self.assertEqual(lines, {"removed": ["return compare(user, NULL);"],
                                 "added": ["return compare_constant_time(user, expected);"]})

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


if __name__ == "__main__":
    unittest.main()
