"""End-to-end Goetia -> Mephisto -> Grigori test with real rootless Docker.

Opt-in: set ``LEVIATHAN_DOCKER_TESTS=1``. The target is a fictional CVE
served by BusyBox httpd, so no vulnerable software is built. Building
pulls the pinned BusyBox image, so the build host needs network access;
the running containers do not get any. Everything created is removed at
the end.
"""

import json
import os
import shutil
import sqlite3
import subprocess
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from goetia.amon import screen_inventory
from tests.screening_fakes import offline
from grigori import kokabiel, penemue, sariel, semjaza
from grigori.azazel import DockerEngine
from tests.test_grigori import FIX_URL, fetch_fix

BUSYBOX = "busybox@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4"
CVE = "CVE-2099-0002"
HEALTH = ["wget", "-q", "-O-", "http://127.0.0.1:8080/"]


def _docker_ready() -> bool:
    if os.environ.get("LEVIATHAN_DOCKER_TESTS") != "1" or not shutil.which("docker"):
        return False
    return subprocess.run(["docker", "info"], capture_output=True).returncode == 0


def _docker(*arguments: str) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *arguments], capture_output=True, text=True)


def _target(version: str, context: str) -> dict:
    return {
        "product": "fixture-httpd", "version": version,
        "build": {"context": context, "dockerfile": "Dockerfile"},
        "config": {"listen": 8080},
        "services": [{"name": "http", "port": 8080, "protocol": "http",
                      "health": {"type": "command", "command": HEALTH}}],
    }


@unittest.skipUnless(_docker_ready(), "set LEVIATHAN_DOCKER_TESTS=1 with a reachable Docker daemon")
class PipelineIntegrationTest(unittest.TestCase):
    def setUp(self) -> None:
        offline(self)
        self.directory = TemporaryDirectory()
        self.root = Path(self.directory.name)
        self.db_path = self.root / "leviathan.sqlite3"
        self.build_id: str | None = None
        self.images: set[str] = set()

    def tearDown(self) -> None:
        if self.build_id:
            short = self.build_id[:8]
            for role in ("vulnerable", "control"):
                _docker("rm", "-f", f"leviathan-{short}-{role}")
                _docker("network", "rm", f"leviathan-{short}-{role}-net")
            listed = _docker("image", "ls", "--format", "{{.Repository}}:{{.Tag}}").stdout.split()
            for image in listed:
                if short in image:
                    _docker("rmi", "-f", image)
        self.directory.cleanup()

    def write_target_files(self) -> Path:
        for role, body, version, line in (
                ("vulnerable", "fixture release 1.0.0", "1.0.0", "return compare(user, NULL);"),
                ("control", "fixture release 1.0.1", "1.0.1",
                 "return compare_constant_time(user, expected);")):
            (self.root / role).mkdir()
            (self.root / role / "Dockerfile").write_text(
                f"FROM {BUSYBOX}\n"
                f"RUN mkdir /www && echo '{body}' > /www/index.html\n"
                f"RUN mkdir -p /opt/httpd/src && echo '{version}' > /opt/httpd/VERSION && "
                f"printf '%s\\n' 'int check(void) {{' '    {line}' '}}' > /opt/httpd/src/auth.c\n"
                "USER 65534\n"
                'CMD ["httpd", "-f", "-p", "8080", "-h", "/www"]\n'
            )
        recipe = {
            "recipe_version": "2", "cve_id": CVE, "environment": "container",
            "engine": "docker", "required_tools": ["docker"],
            "sources": [{"url": "https://example.test/fixture", "note": "fictional"}],
            "fidelity": {"label": "proxy", "justification": "fictional BusyBox fixture"},
            "topology": {"internet_access": False, "description": "one internal network per target"},
            "targets": {"vulnerable": _target("1.0.0", "vulnerable"),
                        "control": _target("1.0.1", "control")},
            "control_rationale": "Same image and configuration with the fixed content.",
            "attack_surface": {"entry_point": "the HTTP file server",
                               "reference": "https://example.test/fixture", "ports": [8080]},
            "consistency": {"version_command": ["cat", "/opt/httpd/VERSION"],
                            "version_pattern": "(\\S+)", "fix_url": FIX_URL,
                            "fix_files": {"src/auth.c": "/opt/httpd/src/auth.c"},
                            "entry_check": {"port": 8080, "protocol": "http", "method": "GET",
                                            "path": "/", "expect_status": [200]}},
            "target_credentials": [],
            "known_deviations": ["Fictional fixture target."],
        }
        path = self.root / "recipe.json"
        path.write_text(json.dumps(recipe))
        return path

    def publish_handoff(self) -> None:
        with closing(sqlite3.connect(self.db_path)) as connection:
            connection.executescript(Path("scripts/schema.sql").read_text())
        record = {
            "type": "cve", "inventory_status": "in_window", "record_id": CVE,
            "cve_list_sha256": "c" * 64,
            "cve_list": {
                "cveMetadata": {"cveId": CVE, "state": "PUBLISHED"},
                "containers": {"cna": {
                    "affected": [{"vendor": "Fixture", "product": "fixture-httpd",
                                  "versions": [{"version": "1.0.0", "lessThan": "1.0.1",
                                                "status": "affected"}]}],
                    "descriptions": [{"lang": "en", "value": "Fictional integration fixture."}],
                    "references": [{"url": "https://example.test/advisory", "tags": ["vendor-advisory"]},
                                   {"url": FIX_URL, "tags": ["patch"]}],
                }},
            },
        }
        counts = screen_inventory(({"batch_id": "integration", "source": {}}, [record], {}),
                                  self.db_path,
                                  exploitdb=lambda _: {"verified": False},
                                  metasploit=lambda _: {"verified": False})
        self.assertEqual(counts["prepared"], 1)

    def test_full_pipeline_with_real_docker(self) -> None:
        self.publish_handoff()
        recipe = self.write_target_files()
        connection = sariel.connect(self.db_path)
        try:
            [intake] = semjaza.intake_database(connection)
            self.assertTrue(intake["accepted"], intake)
            self.build_id = intake["build_id"]

            waiting = semjaza.plan_build(connection, self.build_id, recipe, "integration")
            self.assertEqual(waiting["state"], "awaiting_tools")
            with connection:
                kokabiel.approve_tool(connection, "docker", "integration", "integration test engine")
            self.assertEqual(semjaza.plan_build(connection, self.build_id, recipe,
                                                "integration")["state"], "planned")

            result = semjaza.run_build(connection, self.build_id, DockerEngine(), "integration")
            failures = {r: t.get("failure") for r, t in
                        penemue.latest_targets(connection, self.build_id).items()}
            self.assertEqual(result["state"], "ready_for_review", result.get("findings") or failures)
        finally:
            connection.close()

        short = self.build_id[:8]
        for role, body in (("vulnerable", "fixture release 1.0.0"), ("control", "fixture release 1.0.1")):
            instance = f"leviathan-{short}-{role}"
            page = _docker("exec", instance, *HEALTH)
            self.assertEqual(page.stdout.strip(), body)
            self.assertEqual(_docker("network", "inspect", "--format", "{{.Internal}}",
                                     f"{instance}-net").stdout.strip(), "true")
            self.assertEqual(_docker("port", instance).stdout.strip(), "")
            egress = _docker("exec", instance, "wget", "-T", "5", "-q", "-O-", "http://1.1.1.1")
            self.assertNotEqual(egress.returncode, 0, "target reached the internet")
            self.assertIn("unreachable", egress.stderr.lower() + egress.stdout.lower())
        cross = _docker("exec", f"leviathan-{short}-vulnerable", "wget", "-T", "5", "-q", "-O-",
                        f"http://leviathan-{short}-control:8080/")
        self.assertNotEqual(cross.returncode, 0, "vulnerable target reached the control")

        connection = sariel.connect(self.db_path)  # simulated restart
        try:
            self.assertEqual(sariel.get_build(connection, self.build_id)["state"], "ready_for_review")
            vulnerable = f"leviathan-{short}-vulnerable"
            self.assertEqual(_docker("exec", "-u", "0", vulnerable, "sh", "-c",
                                     "echo drift > /www/drift.txt").returncode, 0)
            reset = semjaza.lifecycle(connection, self.build_id, "vulnerable", "reset",
                                      DockerEngine(), "integration")
            self.assertTrue(all(check["healthy"] for check in reset["health"]))
            self.assertTrue(reset["verification"]["ok"], reset["verification"])
            self.assertTrue(reset["verification"]["isolation"]["egress_probe"]["blocked"])
            self.assertNotEqual(_docker("exec", vulnerable, "test", "-e", "/www/drift.txt").returncode, 0)

            semjaza.lifecycle(connection, self.build_id, "vulnerable", "stop", DockerEngine(), "i")
            self.assertEqual(_docker("inspect", "-f", "{{.State.Status}}", vulnerable).stdout.strip(),
                             "exited")
            semjaza.lifecycle(connection, self.build_id, "vulnerable", "start", DockerEngine(), "i")

            approved = semjaza.review(connection, self.build_id, "approve", "integration",
                                      "integration pipeline verified end to end")
            self.assertEqual(approved["state"], "approved")
            self.assertIsNone(sariel.latest_output(connection, self.build_id, "attacker_handoff"))
            evidence = semjaza.collect_consistency(connection, self.build_id, DockerEngine(),
                                                   "integration", fetch_fix)
            self.assertTrue(evidence["consistent"], json.dumps(evidence["evidence"]["checks"]))
            self.assertEqual(evidence["checks"]["target_identity_isolation"], "pass")
            entry = evidence["evidence"]["checks"]["entry_point"]["roles"]
            self.assertEqual({r: e["http_status"] for r, e in entry.items()},
                             {"vulnerable": 200, "control": 200})
            validated = semjaza.validate(connection, self.build_id, "validator-1",
                                         "real containers match version, fix lines, and entry")
            self.assertEqual(validated["state"], "validated")
            self.assertIn("attacker_handoff", validated)
            manifest = penemue.latest_targets(connection, self.build_id)["vulnerable"]
            probe = manifest["isolation"]["egress_probe"]
            self.assertTrue(probe["blocked"], probe)
            self.assertEqual(set(probe["results"].values()), {"blocked"})
            attacker = json.dumps(sariel.latest_output(connection, self.build_id, "attacker_handoff"))
            for forbidden in (short, "control", "1.0.1", "snapshot"):
                self.assertNotIn(forbidden, attacker)

            with connection:
                connection.execute(
                    "INSERT INTO source_records (record_id, revision, sha256) VALUES (?, 2, ?)",
                    (CVE, "d" * 64))
            self.assertEqual(semjaza.reconcile(connection)["excluded_now"], [self.build_id])
            self.assertEqual(sariel.get_build(connection, self.build_id)["state"], "excluded")
        finally:
            connection.close()


if __name__ == "__main__":
    unittest.main()
