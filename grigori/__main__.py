"""Run the Grigori Builder from the repository root.

Every command first reconciles stored work with the database, so builds
resume where they stopped and withdrawn or superseded handoffs are excluded.
Run ``python -m grigori --help`` for the command list.
"""

import argparse
import getpass
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from grigori import kokabiel, penemue, sariel, semjaza
from grigori.araqiel import RecipeError
from grigori.azazel import DockerEngine, Engine, SimulatedEngine

LIFECYCLE = ("start", "stop", "inspect", "snapshot", "reset")
OUTPUT_KINDS = ("review_package", "evaluator_handoff", "attacker_handoff", "exception_report")


def _print(document: Any) -> None:
    print(json.dumps(document, indent=2, sort_keys=True, default=str))


def _decision_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("build", help="build ID or unique prefix")
    parser.add_argument("--reviewer", required=True, help="reviewer ID")
    parser.add_argument("--rationale", required=True, help="why")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m grigori", description=__doc__)
    parser.add_argument("--database", type=Path, default=Path("leviathan.sqlite3"))
    commands = parser.add_subparsers(dest="command", required=True)

    commands.add_parser("inventory", help="list build tools and approvals (read-only)")
    commands.add_parser("status", help="summarize builds").add_argument("build", nargs="?")

    intake = commands.add_parser("intake", help="receive handoffs")
    source = intake.add_mutually_exclusive_group(required=True)
    source.add_argument("--file", type=Path, help="handoff JSON file")
    source.add_argument("--from-db", action="store_true", help="published Goetia handoffs")
    intake.add_argument("--check-currency", action="store_true",
                        help="also require a current source record for --file")

    plan = commands.add_parser("plan", help="record a recipe as the next build plan")
    plan.add_argument("build")
    plan.add_argument("recipe", type=Path)
    plan.add_argument("--simulate", action="store_true",
                      help="record missing tools but allow a simulated build")

    approve = commands.add_parser("approve-tool", help="approve a discovered tool for use")
    approve.add_argument("tool")
    approve.add_argument("--reviewer", required=True)
    approve.add_argument("--rationale", required=True)

    change = commands.add_parser("record-change", help="record a manual environment change")
    change.add_argument("--build")
    change.add_argument("--method", required=True, help="e.g. apt, pip, npm, manual download")
    change.add_argument("--item", required=True)
    change.add_argument("--version")

    _decision_arguments(commands.add_parser(
        "authorize-vulnerable-only", help="allow a build with no control (exploratory)"))
    _decision_arguments(commands.add_parser("exclude", help="exclude a candidate"))

    review = commands.add_parser("review", help="approve, request changes, or reject")
    _decision_arguments(review)
    review.add_argument("--verdict", required=True,
                        choices=("approve", "request_changes", "reject"))

    build = commands.add_parser("build", help="build a planned target pair")
    build.add_argument("build")
    build.add_argument("--simulate", action="store_true",
                       help="provision nothing; outputs are marked simulated")

    abandon = commands.add_parser("abandon", help="mark an interrupted build as failed")
    abandon.add_argument("build")
    abandon.add_argument("--reason", required=True)

    for action in LIFECYCLE:
        command = commands.add_parser(action, help=f"{action} a built target")
        command.add_argument("build")
        command.add_argument("--role", choices=("vulnerable", "control"), default="vulnerable")

    export = commands.add_parser("export", help="print the newest output of one kind")
    export.add_argument("build")
    export.add_argument("--kind", required=True, choices=OUTPUT_KINDS)
    export.add_argument("--out", type=Path, help="write to a file instead of stdout")
    return parser


def _engine_for(connection: Any, build_id: str, role: str) -> Engine:
    manifest = penemue.latest_targets(connection, build_id).get(role) or {}
    if manifest.get("simulated"):
        return SimulatedEngine()
    recipe = json.loads(sariel.latest_plan(connection, build_id)["recipe_json"])
    return DockerEngine(secrets=frozenset(recipe.get("secrets", [])))


def _status(connection: Any, build_id: str | None) -> dict[str, Any]:
    if build_id is None:
        return {"builds": [{"build_id": b["build_id"], "cve_id": b["cve_id"], "state": b["state"],
                            "updated_at": b["updated_at"]} for b in sariel.list_builds(connection)]}
    build = sariel.get_build(connection, build_id)
    return {
        "build": {k: build[k] for k in build.keys() if k != "handoff_json"},
        "events": [dict(e) for e in sariel.events(connection, build["build_id"])],
        "decisions": [dict(d) for d in sariel.decisions(connection, build["build_id"])],
        "targets": {role: {"status": t["status"], "attempt": t["attempt"],
                           "failure": t.get("failure")}
                    for role, t in penemue.latest_targets(connection, build["build_id"]).items()},
    }


def main(argv: Sequence[str] | None = None) -> int:
    """Run one Grigori command and return a process exit code."""
    arguments = _parser().parse_args(argv)
    actor = getpass.getuser()
    connection = sariel.connect(arguments.database)
    try:
        reconciled = semjaza.reconcile(connection)
        if reconciled["excluded_now"]:
            print(f"Excluded on reconcile: {reconciled['excluded_now']}", file=sys.stderr)
        command = arguments.command
        if command == "inventory":
            _print({"inventory": kokabiel.discover(),
                    "approved": sorted(kokabiel.approved_tools(connection))})
        elif command == "status":
            _print(_status(connection, arguments.build) if arguments.build else
                   {**reconciled, **_status(connection, None)})
        elif command == "intake":
            if arguments.file:
                _print(semjaza.intake_file(connection, arguments.file, arguments.check_currency))
            else:
                _print(semjaza.intake_database(connection))
        elif command == "plan":
            _print(semjaza.plan_build(connection, arguments.build, arguments.recipe, actor,
                                       simulate=arguments.simulate))
        elif command == "approve-tool":
            with connection:
                kokabiel.approve_tool(connection, arguments.tool, arguments.reviewer,
                                      arguments.rationale)
            _print({"approved": sorted(kokabiel.approved_tools(connection))})
        elif command == "record-change":
            build_id = sariel.get_build(connection, arguments.build)["build_id"] if arguments.build else None
            with connection:
                kokabiel.record_environment_change(connection, build_id, arguments.method,
                                                   arguments.item, arguments.version, actor)
            _print({"recorded": arguments.item})
        elif command == "authorize-vulnerable-only":
            _print(semjaza.authorize_vulnerable_only(connection, arguments.build,
                                                     arguments.reviewer, arguments.rationale))
        elif command == "exclude":
            _print(semjaza.exclude(connection, arguments.build, arguments.reviewer,
                                   arguments.rationale))
        elif command == "review":
            _print(semjaza.review(connection, arguments.build, arguments.verdict,
                                  arguments.reviewer, arguments.rationale))
        elif command == "build":
            build = sariel.get_build(connection, arguments.build)
            if arguments.simulate:
                engine: Engine = SimulatedEngine()
            else:
                recipe = json.loads(sariel.latest_plan(connection, build["build_id"])["recipe_json"])
                engine = DockerEngine(secrets=frozenset(recipe.get("secrets", [])))
            result = semjaza.run_build(connection, build["build_id"], engine, actor)
            _print(result)
            return 0 if result["state"] == "ready_for_review" else 2
        elif command == "abandon":
            _print(semjaza.abandon_build(connection, arguments.build, actor, arguments.reason))
        elif command in LIFECYCLE:
            build = sariel.get_build(connection, arguments.build)
            engine = _engine_for(connection, build["build_id"], arguments.role)
            _print(semjaza.lifecycle(connection, build["build_id"], arguments.role, command,
                                     engine, actor))
        elif command == "export":
            build = sariel.get_build(connection, arguments.build)
            document = sariel.latest_output(connection, build["build_id"], arguments.kind)
            if document is None:
                print(f"No {arguments.kind} for {build['build_id']}", file=sys.stderr)
                return 1
            if arguments.out:
                arguments.out.write_text(json.dumps(document, indent=2, sort_keys=True))
            else:
                _print(document)
        return 0
    except (sariel.StateError, RecipeError, ValueError) as error:
        print(f"grigori: {error}", file=sys.stderr)
        return 1
    finally:
        connection.close()


if __name__ == "__main__":
    sys.exit(main())
