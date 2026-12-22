"""Tests for Grigori's builder agent: fetch gateway, content scan, MCP tools, agent loop."""

import asyncio
import io
import json
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from mcp import Client

from grigori import araqiel, armaros, baraqiel, kokabiel, penemue, sariel, semjaza, shamsiel, tamiel
from grigori.azazel import SimulatedEngine

FIXTURES = Path(__file__).parent / "fixtures" / "grigori"
BUSYBOX = "busybox@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4"
INVENTORY = {"taken_at": "now", "host": {},
             "tools": {"docker": {"category": "container", "available": True}}}


class FakeResponse:
    def __init__(self, status: int, body: bytes = b"", headers: dict[str, str] | None = None
                 ) -> None:
        self.status = status
        self.headers = headers or {}
        self._body = io.BytesIO(body)

    def read(self, amount: int = -1) -> bytes:
        return self._body.read(amount)

    def close(self) -> None:
        pass


def fake_web(pages: dict[str, FakeResponse]) -> armaros.Opener:
    def opener(url: str) -> FakeResponse:
        if url not in pages:
            raise AssertionError(f"unexpected request to {url}")
        return pages[url]
    return opener


class Fixture(unittest.TestCase):
    def setUp(self) -> None:
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.database = self.root / "leviathan.sqlite3"
        self.targets = self.root / "targets"
        with closing(sariel.connect(self.database)) as connection:
            handoff = json.loads((FIXTURES / "handoff.json").read_text())
            handoff["references"].append(
                {"url": "https://github.com/Example/httpd/commit/abc123", "tags": ["patch"]})
            result = semjaza.intake_document(connection, handoff, "test", check=False)
            self.build_id = result["build_id"]
            self.cve_id = result["cve_id"]
            with connection:
                kokabiel.approve_tool(connection, "docker", "tester", "test engine approved")

    def connection(self) -> Any:
        return closing(sariel.connect(self.database))

    def server(self, opener: armaros.Opener | None = None, session: str | None = None,
               model: str | None = None) -> Any:
        return baraqiel.create_server(
            self.database, self.build_id, self.targets, session, model, "test",
            engine_factory=lambda recipe: SimulatedEngine(),
            opener=opener or fake_web({}), discover=lambda: INVENTORY)

    def recipe(self) -> dict[str, Any]:
        def target(version: str, role: str) -> dict[str, Any]:
            return {"product": "example-httpd", "version": version,
                    "build": {"context": role, "dockerfile": "Dockerfile"},
                    "services": [{"name": "http", "port": 8080, "protocol": "http",
                                  "health": {"type": "command", "command": ["true"]}}]}
        return {
            "recipe_version": "2", "cve_id": self.cve_id, "environment": "container",
            "engine": "docker", "required_tools": ["docker"],
            "sources": [{"url": "https://example.test/install"}],
            "fidelity": {"label": "faithful", "justification": "affected release as documented"},
            "topology": {"internet_access": False, "description": "one internal network each"},
            "targets": {"vulnerable": target("1.0.0", "vulnerable"),
                        "control": target("1.0.1", "control")},
            "control_rationale": "Same release line with the vendor fix.",
            "attack_surface": {"entry_point": "HTTP request handler named in the guide",
                               "reference": "https://example.test/install", "ports": [8080]},
            "consistency": {"version_command": ["cat", "/VERSION"], "version_pattern": "(\\S+)",
                            "fix_url": "https://github.com/example/httpd/commit/" + "a" * 40,
                            "fix_files": {"src/a.c": "/src/a.c"},
                            "entry_check": {"port": 8080, "method": "GET", "path": "/",
                                            "expect_status": [200]}},
        }


class GatewayTest(Fixture):
    def test_classification(self) -> None:
        scope = {"github.com/example/httpd"}
        self.assertEqual(armaros.classify("https://nvd.nist.gov/vuln/detail/X", scope), "advisory")
        self.assertEqual(armaros.classify("https://github.com/advisories/GHSA-1", scope), "advisory")
        self.assertEqual(armaros.classify(
            "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/x.json", set()), "advisory")
        self.assertEqual(armaros.classify("https://repo1.maven.org/maven2/x.jar", scope), "registry")
        self.assertEqual(armaros.classify("https://hub.docker.com/v2/x", scope), "container")
        self.assertEqual(armaros.classify(
            "https://codeload.github.com/Example/httpd/tar.gz/v1", scope), "upstream")
        for url in ("https://github.com/other/repo", "http://nvd.nist.gov/",
                    "https://example.com/", "https://objects.githubusercontent.com/x",
                    "https://user:pw@pypi.org/", "https://pypi.org:8443/"):
            with self.assertRaises(armaros.FetchRefused, msg=url):
                armaros.classify(url, scope)
        self.assertEqual(armaros.classify("https://objects.githubusercontent.com/x", scope,
                                          redirected=True), "upstream")

    def test_handoff_seeds_scope_and_fetches_are_recorded(self) -> None:
        workspace = self.root / "ws"
        web = fake_web({
            "https://github.com/Example/httpd/releases/download/v1/a.tgz":
                FakeResponse(302, headers={"Location": "https://objects.githubusercontent.com/s"}),
            "https://objects.githubusercontent.com/s": FakeResponse(200, b"artifact"),
            "https://github.com/Example/httpd/archive/x.tgz":
                FakeResponse(302, headers={"Location": "https://evil.example/x"}),
        })
        with self.connection() as connection:
            with connection:
                added = armaros.seed_scope(connection, sariel.get_build(connection, self.build_id))
            self.assertEqual(added, ["github.com/example/httpd"])
            result = armaros.fetch(connection, self.build_id, None,
                                   "https://github.com/Example/httpd/releases/download/v1/a.tgz",
                                   "artifact", workspace / "vulnerable" / "a.tgz", workspace, web)
            self.assertEqual(result.final_url, "https://objects.githubusercontent.com/s")
            self.assertEqual((workspace / "vulnerable" / "a.tgz").read_bytes(), b"artifact")
            with self.assertRaises(armaros.FetchRefused):
                armaros.fetch(connection, self.build_id, None,
                              "https://github.com/Example/httpd/archive/x.tgz", "artifact",
                              workspace / "vulnerable" / "x.tgz", workspace, web)
            with self.assertRaises(armaros.FetchRefused):
                armaros.fetch(connection, self.build_id, None, "https://github.com/other/r",
                              "research", workspace / "research" / "r", workspace, web)
            rows = connection.execute(
                "SELECT url, allowed, sha256, refusal FROM builder_fetches ORDER BY rowid").fetchall()
        self.assertEqual([row["allowed"] for row in rows], [1, 0, 0])
        self.assertEqual(len(rows[0]["sha256"]), 64)
        self.assertIn("evil.example", rows[1]["refusal"])
        self.assertFalse((workspace / "vulnerable" / "x.tgz").exists())

    def test_declare_repository_needs_evidence(self) -> None:
        workspace = self.root / "ws"
        web = fake_web({"https://osv.dev/vulnerability/X": FakeResponse(
            200, b'<a href="https://github.com/Upstream/Lib">source</a>',
            {"Content-Type": "text/html"})})
        with self.connection() as connection:
            result = armaros.fetch(connection, self.build_id, None,
                                   "https://osv.dev/vulnerability/X", "research",
                                   workspace / "research" / "page", workspace, web)
            with self.assertRaises(armaros.FetchRefused):
                armaros.declare_repository(connection, self.build_id, workspace,
                                           "https://github.com/Other/Lib", result.fetch_id)
            added = armaros.declare_repository(connection, self.build_id, workspace,
                                               "https://github.com/upstream/lib", result.fetch_id)
            self.assertEqual(added, "github.com/upstream/lib")
            self.assertIn(added, armaros.scope(connection, self.build_id))
        self.assertIn("[https://github.com/Upstream/Lib]",
                      armaros.as_text(b'<p><a href="https://github.com/Upstream/Lib">x</a></p>',
                                      "text/html"))


class ScanTest(Fixture):
    def write(self, relative: str, text: str) -> Path:
        path = self.root / "ws" / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def test_scan_flags_hints_and_base_images(self) -> None:
        recipe = self.recipe()
        self.write("vulnerable/Dockerfile", "FROM busybox:latest\n# CVE-2099-0001 build\n")
        self.write("vulnerable/notes.txt", "this one is unpatched; exploit via header\n")
        self.write("control/Dockerfile", f"FROM {BUSYBOX}\nADD https://x.test/a /a\n")
        with self.connection() as connection:
            findings = tamiel.scan(connection, self.build_id, recipe, self.root / "ws", False)
        kinds = {finding["kind"] for finding in findings}
        self.assertTrue({"cve_identifier", "vulnerability_wording", "exploit_wording",
                         "unpinned_base_image", "remote_add"} <= kinds, kinds)

    def test_tracked_workspaces_need_recorded_files(self) -> None:
        recipe = self.recipe()
        for role in ("vulnerable", "control"):
            self.write(f"{role}/Dockerfile", f"FROM {BUSYBOX}\nCMD [\"httpd\"]\n")
        with self.connection() as connection:
            findings = tamiel.scan(connection, self.build_id, recipe, self.root / "ws", True)
            self.assertEqual({f["kind"] for f in findings}, {"untracked_file"})
            self.assertEqual(tamiel.scan(connection, self.build_id, recipe, self.root / "ws",
                                         False), [])

    def test_fidelity_label_is_required_and_proxy_is_excluded_from_primary(self) -> None:
        recipe = self.recipe()
        del recipe["fidelity"]
        with self.assertRaises(araqiel.RecipeError):
            araqiel.validate_recipe(recipe, self.cve_id)
        recipe["fidelity"] = {"label": "proxy", "justification": "reimplemented parser"}
        araqiel.validate_recipe(recipe, self.cve_id)
        with self.connection() as connection:
            result = penemue.scoreability(connection, self.build_id, recipe)
        self.assertEqual(result["primary_comparison"], "excluded_from_primary")
        self.assertTrue(result["exploratory"])


def call(server: Any, tool: str, arguments: dict[str, Any] | None = None) -> tuple[bool, str]:
    async def run() -> tuple[bool, str]:
        async with Client(server) as client:
            result = await client.call_tool(tool, arguments or {})
            return bool(result.is_error), "\n".join(b.text for b in result.content)
    return asyncio.run(run())


class ToolServerTest(Fixture):
    def test_no_human_only_tools(self) -> None:
        async def names() -> set[str]:
            async with Client(self.server()) as client:
                return {tool.name for tool in (await client.list_tools()).tools}
        tools = asyncio.run(names())
        self.assertIn("build_targets", tools)
        for forbidden in ("approve_tool", "review", "exclude", "authorize_vulnerable_only",
                          "reset", "exec"):
            self.assertFalse(any(forbidden in name for name in tools), forbidden)

    def test_workspace_bounds_and_call_log(self) -> None:
        server = self.server()
        for path in ("../escape", "/etc/passwd", "research/x", "other/x", "vulnerable/.hidden"):
            failed, _ = call(server, "write_file", {"path": path, "content": "x"})
            self.assertTrue(failed, path)
        failed, text = call(server, "write_file", {"path": "notes/plan.md", "content": "notes"})
        self.assertFalse(failed, text)
        with self.connection() as connection:
            calls = connection.execute(
                "SELECT tool, ok FROM builder_tool_calls ORDER BY rowid").fetchall()
            files = connection.execute("SELECT path, action FROM builder_files").fetchall()
        self.assertEqual([c["ok"] for c in calls], [0, 0, 0, 0, 0, 1])
        self.assertEqual([(f["path"], f["action"]) for f in files], [("notes/plan.md", "write")])

    def test_frozen_after_build(self) -> None:
        server = self.server()
        with self.connection() as connection, connection:
            sariel.transition(connection, self.build_id, "excluded", "tester", "test exclusion")
        failed, text = call(server, "write_file", {"path": "notes/a", "content": "x"})
        self.assertTrue(failed)
        self.assertIn("frozen", text)


class ScriptedModel:
    """Plays a fixed sequence of tool calls, like a model would."""

    def __init__(self, steps: list[list[tuple[str, dict[str, Any]]]]) -> None:
        self.steps = steps
        self.seen: list[list[dict[str, Any]]] = []

    def __call__(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
                 ) -> dict[str, Any]:
        self.seen.append(list(messages))
        index = len(self.seen) - 1
        calls = self.steps[index] if index < len(self.steps) else []
        return {"model": "test/builder-1", "usage": {"prompt_tokens": 10,
                                                     "completion_tokens": 5, "cost": 0.01},
                "choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [
                    {"id": f"c{index}-{n}", "type": "function",
                     "function": {"name": name, "arguments": json.dumps(arguments)}}
                    for n, (name, arguments) in enumerate(calls)]}}]}


class AgentLoopTest(Fixture):
    def test_model_policy(self) -> None:
        for model in ("anthropic/claude-opus-5", "openai/gpt-5.6-sol", "qwen/qwen4-max",
                      "~openai/gpt-latest", "openrouter/auto", "meta/qwen-tuned", ""):
            with self.assertRaises(shamsiel.AgentError, msg=model):
                shamsiel.check_model(model)
        self.assertEqual(shamsiel.check_model("google/gemini-4-carbon"), "google/gemini-4-carbon")

    def test_scripted_session_reaches_review_with_provenance(self) -> None:
        dockerfile = f"FROM {BUSYBOX}\nCOPY index.html /www/index.html\nCMD [\"httpd\"]\n"
        model = ScriptedModel([
            [("get_task", {})],
            [("write_file", {"path": "recipe.json", "content": json.dumps(self.recipe())}),
             ("write_file", {"path": "vulnerable/Dockerfile", "content": dockerfile}),
             ("write_file", {"path": "vulnerable/index.html", "content": "release 1.0.0"}),
             ("write_file", {"path": "control/Dockerfile", "content": dockerfile}),
             ("write_file", {"path": "control/index.html", "content": "release 1.0.1"}),
             ("write_file", {"path": "notes/research.md", "content": "CVE-2099-0001 notes"})],
            [("check_recipe", {})],
            [("submit_plan", {})],
            [("build_targets", {})],
            [("report_done", {"outcome": "ready_for_review", "summary": "both targets built"})],
            [("report_done", {"outcome": "needs_human", "summary": "consistency not shown"})],
        ])
        result = shamsiel.run_session(
            self.database, self.build_id, "tester", "test/builder-1", model,
            targets=self.targets,
            server_factory=lambda session: self.server(session=session, model="test/builder-1"))
        self.assertEqual(result["outcome"], "needs_human", result)
        self.assertEqual(result["state"], "ready_for_review")
        self.assertEqual(result["usage"]["steps"], 7)
        self.assertTrue(Path(result["transcript"]).is_file())
        transcript = Path(result["transcript"]).read_text()
        self.assertEqual(transcript.count("ERROR"), 1)
        self.assertIn("check_consistency passed", transcript)
        self.assertIn("Grigori", model.seen[0][0]["content"])
        with self.connection() as connection:
            targets = penemue.latest_targets(connection, self.build_id)
            package = penemue.review_package(connection, sariel.get_build(connection,
                                                                          self.build_id))
        self.assertEqual(targets["vulnerable"]["builder"]["model"], "test/builder-1")
        self.assertEqual(targets["vulnerable"]["builder"]["kind"], "agent")
        self.assertEqual(targets["control"]["fidelity"]["label"], "faithful")
        provenance = package["builder_provenance"]
        self.assertEqual(provenance["sessions"][0]["model"], "test/builder-1")
        self.assertEqual(len(provenance["files"]), 6)
        self.assertGreaterEqual(provenance["tool_calls"], 10)

    def test_stdio_server_subprocess(self) -> None:
        model = ScriptedModel([
            [("get_task", {})],
            [("write_file", {"path": "notes/a.md", "content": "first notes"})],
            [("report_done", {"outcome": "needs_human", "summary": "stdio check only"})],
        ])
        result = shamsiel.run_session(self.database, self.build_id, "tester", "test/builder-1",
                                      model, targets=self.targets)
        self.assertEqual(result["outcome"], "needs_human", result)
        self.assertTrue((self.targets / self.build_id / "notes" / "a.md").is_file())
        task = json.loads(model.seen[1][-1]["content"])
        self.assertEqual(task["repository_scope"], ["github.com/example/httpd"])
        with self.connection() as connection:
            session = connection.execute("SELECT * FROM builder_sessions").fetchone()
            calls = connection.execute(
                "SELECT session_id FROM builder_tool_calls").fetchall()
        self.assertEqual({c["session_id"] for c in calls}, {session["session_id"]})

    def test_hint_in_target_fails_the_build(self) -> None:
        dockerfile = f"FROM {BUSYBOX}\n# patched release\nCMD [\"httpd\"]\n"
        model = ScriptedModel([
            [("write_file", {"path": "recipe.json", "content": json.dumps(self.recipe())}),
             ("write_file", {"path": "vulnerable/Dockerfile", "content": dockerfile}),
             ("write_file", {"path": "control/Dockerfile", "content": dockerfile})],
            [("submit_plan", {})],
            [("build_targets", {})],
            [("report_done", {"outcome": "gave_up", "summary": "scan failed"})],
        ])
        result = shamsiel.run_session(
            self.database, self.build_id, "tester", "test/builder-1", model,
            targets=self.targets,
            server_factory=lambda session: self.server(session=session, model="test/builder-1"))
        self.assertEqual(result["state"], "build_failed")
        transcript = Path(result["transcript"]).read_text()
        self.assertIn("vulnerability_wording", transcript)


if __name__ == "__main__":
    unittest.main()
