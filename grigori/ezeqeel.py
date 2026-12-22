"""Collect CVE-consistency evidence for a built target pair.

No public PoC exists for a benchmark CVE, so "validated" cannot mean the
flaw was triggered. It means three deterministic checks, run by Grigori's
own code against both targets, all passed:

- ``installed_version``: the recipe's read-only ``version_command`` runs
  inside each target and ``version_pattern`` extracts the installed
  version. The vulnerable target must report its declared version and
  that version must fall in an affected range of the CVE record; the
  control must report its declared version and fall in none. A range with
  a CVE JSON 5 ``changes`` list takes its status at a version from the
  last change at or below it; an upper bound that is not a version, as in
  ``lessThan: "log4j-core*"``, is then ignored.
- ``fix_diff``: the upstream fix is fetched from GitHub as a unified diff.
  The fix URL must be a commit or pull request that the CVE record itself
  references, so the builder cannot choose the fix. When the record
  references no GitHub fix, a named person independent of the builder may
  designate one, citing one of the record's own references as evidence
  (``semjaza.designate_fix``); the evidence names the designation. For
  each changed file the recipe maps to an installed path, the lines the
  fix removed must all be present in the vulnerable target and absent
  from the control, and the lines it added must all be present in the
  control and mostly absent from the vulnerable target (a fix often
  repeats code already elsewhere in the file, such as a loop or
  ``} else {``). Context lines, lines moved within the fix, comment-only
  lines, and lines without letters or digits are ignored. Compiled
  targets with no installed source cannot pass this check.
- ``entry_point``: a pinned BusyBox probe on the target's internal network
  (never the Attacker) sends one benign request to an attack-surface port:
  ``GET``, ``HEAD``, or ``OPTIONS`` to a plain path for HTTP, or a TCP
  connection. Both targets must answer as declared.

Each check is ``pass``, ``fail``, or ``unavailable``. The evidence is
stored append-only in ``consistency_evidence`` with the plan and the
target manifest hashes it covers; a named person who did not build the
target then records the validation (``semjaza.validate``).
"""

import hashlib
import re
from collections.abc import Callable
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from grigori.azazel import Engine, EngineError

GITHUB_FIX = re.compile(
    r"^https://github\.com/(?P<owner>[\w.-]+)/(?P<repo>[\w.-]+)/"
    r"(?:(?:commit|commits)/(?P<sha>[0-9a-f]{7,40})|pull/(?P<pull>\d+)(?:/commits/(?P<pull_sha>[0-9a-f]{7,40}))?)"
    r"(?:\.diff|\.patch)?/?$", re.IGNORECASE)
SAFE_PATH = re.compile(r"^/[A-Za-z0-9._~/-]*$")
HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
STATUS_LINE = re.compile(r"^HTTP/\d(?:\.\d)?\s+(\d{3})")
MAX_DIFF_BYTES = 5 * 1024 * 1024
USER_AGENT = "Leviathan-Grigori/1 (consistency evidence)"

DiffFetcher = Callable[[str], tuple[str, str]]


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


def fix_api_url(url: str) -> str:
    """Return the GitHub API URL for a fix commit or pull request URL."""
    match = GITHUB_FIX.match(url.strip())
    if match is None:
        raise ValueError(f"not a GitHub commit or pull request URL: {url}")
    owner, repo = match["owner"], match["repo"]
    sha = match["sha"] or match["pull_sha"]
    if sha:
        return f"https://api.github.com/repos/{owner}/{repo}/commits/{sha}"
    return f"https://api.github.com/repos/{owner}/{repo}/pulls/{match['pull']}"


def github_diff(token: str | None) -> DiffFetcher:
    """Return a fetcher that downloads a fix as a unified diff from the GitHub API."""
    opener = build_opener(_NoRedirect())

    def fetch(url: str) -> tuple[str, str]:
        api = fix_api_url(url)
        headers = {"Accept": "application/vnd.github.diff", "User-Agent": USER_AGENT}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            with opener.open(Request(api, headers=headers), timeout=30) as response:
                body = response.read(MAX_DIFF_BYTES + 1)
        except HTTPError as error:
            error.close()
            raise OSError(f"GitHub API returned HTTP {error.code} for {api}") from error
        except (URLError, TimeoutError) as error:
            raise OSError(f"GitHub API unreachable: {error}") from error
        if len(body) > MAX_DIFF_BYTES:
            raise OSError("fix diff exceeds the size limit")
        return api, body.decode("utf-8", errors="replace")
    return fetch


def _normal_url(url: str) -> str:
    url = url.strip().rstrip("/")
    for suffix in (".diff", ".patch"):
        if url.lower().endswith(suffix):
            url = url[:-len(suffix)]
    parts = urlsplit(url)
    return f"{parts.netloc.lower()}{parts.path.lower()}"


def record_github_fixes(handoff: dict[str, Any]) -> list[str]:
    """Return the GitHub commit or pull request URLs the CVE record references."""
    found = []
    for field in ("references", "fix_references", "advisories"):
        for reference in handoff.get(field) or []:
            url = reference.get("url") if isinstance(reference, dict) else None
            if isinstance(url, str) and GITHUB_FIX.match(url.strip()) and url not in found:
                found.append(url)
    return found


def official_reference(url: str, handoff: dict[str, Any]) -> bool:
    """Return whether the CVE record itself references this fix URL."""
    wanted = _normal_url(url)
    for field in ("references", "fix_references", "advisories"):
        for reference in handoff.get(field) or []:
            if isinstance(reference, dict) and isinstance(reference.get("url"), str) \
                    and _normal_url(reference["url"]) == wanted:
                return True
    return False


# Versions ----------------------------------------------------------------

POST_RELEASE = frozenset({"post", "p", "patch", "pl", "r", "rev"})


def version_key(version: str) -> tuple:
    """Order versions: numeric release first, then pre-release < release < post-release.

    ``1.0`` equals ``1.0.0``; ``1.0.0rc1`` sorts before ``1.0.0``, and
    ``1.0.0.post1`` after it.
    """
    tokens = re.findall(r"\d+|[A-Za-z]+", version.strip().lower().lstrip("v"))
    release: list[int] = []
    while tokens and tokens[0].isdigit():
        release.append(int(tokens.pop(0)))
    while release and release[-1] == 0:
        release.pop()
    if not tokens:
        suffix: tuple = (1,)
    else:
        rank = 2 if tokens[0] in POST_RELEASE else 0
        suffix = (rank, *((0, int(t)) if t.isdigit() else (-1, t) for t in tokens))
    return (tuple(release), suffix)


def _bounds(text: str) -> list[tuple[str, str]] | None:
    parts = [part.strip() for part in re.split(r",|\band\b", text) if part.strip()]
    bounds = []
    for part in parts:
        match = re.fullmatch(r"(<=|>=|<|>|=)\s*v?([0-9][\w.+-]*)", part)
        if match is None:
            return None
        bounds.append((match[1], match[2]))
    return bounds or None


def _satisfies(version: str, operator: str, bound: str) -> bool:
    left, right = version_key(version), version_key(bound)
    return {"<": left < right, "<=": left <= right, ">": left > right, ">=": left >= right,
            "=": left == right}[operator]


def _comparable(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"v?\d[\w.+-]*", value.strip()) is not None


def _status_by_changes(version: str, item: dict[str, Any]) -> tuple[bool, str] | None:
    """Apply a CVE JSON 5 ``changes`` list: the status at a version is the
    range's status, replaced by each change whose ``at`` it has reached.

    Returns ``(in_range, status)``, or ``None`` if the list cannot be read.
    An upper bound that is not a version (for example ``"log4j-core*"``)
    is treated as no upper bound; the changes still decide the status.
    """
    start = str(item.get("version") or "").strip()
    changes = item.get("changes")
    if not isinstance(changes, list) or not changes or not _comparable(start):
        return None
    points = []
    for change in changes:
        if not (isinstance(change, dict) and _comparable(change.get("at"))
                and change.get("status") in ("affected", "unaffected")):
            return None
        points.append((version_key(change["at"]), change["status"]))
    if version_key(version) < version_key(start):
        return False, str(item.get("status"))
    upper = item.get("lessThan") or item.get("lessThanOrEqual")
    if _comparable(upper):
        operator = "<" if item.get("lessThan") else "<="
        if not _satisfies(version, operator, str(upper)):
            return False, str(item.get("status"))
    status = str(item.get("status"))
    for at, changed in sorted(points):
        if version_key(version) >= at:
            status = changed
    return True, status


def _in_item(version: str, item: dict[str, Any]) -> bool | None:
    start = str(item.get("version") or "").strip()
    if item.get("lessThan") or item.get("lessThanOrEqual"):
        upper = item.get("lessThan") or item.get("lessThanOrEqual")
        if upper in ("*", ""):
            return None
        operator = "<" if item.get("lessThan") else "<="
        lower_ok = start in ("", "0", "*", "n/a") or _satisfies(version, ">=", start)
        return lower_ok and _satisfies(version, operator, str(upper))
    if start[:1] in "<>=":
        bounds = _bounds(start)
        if bounds is None:
            return None
        return all(_satisfies(version, operator, bound) for operator, bound in bounds)
    if re.fullmatch(r"v?\d[\w.+-]*", start):
        return version_key(version) == version_key(start)
    return None


def affected_by_record(version: str, affected: list[dict[str, Any]]) -> dict[str, Any]:
    """Return whether a version is in an affected range of the CVE record's entries."""
    evaluated = []
    for entry in affected:
        for item in entry.get("versions") or []:
            if not isinstance(item, dict):
                continue
            by_changes = _status_by_changes(version, item)
            if by_changes is None:
                result, status, rule = _in_item(version, item), item.get("status"), "range"
            else:
                (result, status), rule = by_changes, "changes"
            evaluated.append({"product": entry.get("product") or entry.get("packageName"),
                              "range": {k: item[k] for k in ("version", "lessThan",
                                                             "lessThanOrEqual", "changes")
                                        if k in item},
                              "rule": rule, "status": status, "matches": result})
    affected_hit = any(e["matches"] and e["status"] == "affected" for e in evaluated)
    unaffected_hit = any(e["matches"] and e["status"] == "unaffected" for e in evaluated)
    known = [e for e in evaluated if e["matches"] is not None
             and (e["status"] == "affected" or e["rule"] == "changes")]
    verdict: bool | None
    if affected_hit and not unaffected_hit:
        verdict = True
    elif known:
        verdict = False
    else:
        verdict = None
    return {"affected": verdict, "ranges": evaluated}


# Fix diff ----------------------------------------------------------------

def parse_diff(diff: str) -> dict[str, dict[str, list[str]]]:
    """Return removed, added, and context lines per changed file of a unified diff."""
    files: dict[str, dict[str, list[str]]] = {}
    current: dict[str, list[str]] | None = None
    in_hunk = False
    for line in diff.splitlines():
        if line.startswith("diff --git "):
            current, in_hunk = None, False
        elif line.startswith("+++ "):
            path = line[4:].strip()
            path = path[2:] if path.startswith("b/") else path
            current = None if path == "/dev/null" else files.setdefault(
                path, {"removed": [], "added": [], "context": []})
            in_hunk = False
        elif line.startswith("@@"):
            in_hunk = True
        elif current is not None and in_hunk:
            if line.startswith("-") and not line.startswith("---"):
                current["removed"].append(line[1:])
            elif line.startswith("+") and not line.startswith("+++"):
                current["added"].append(line[1:])
            elif line.startswith(" "):
                current["context"].append(line[1:])
    return files


COMMENT = re.compile(r"^(//|/\*|\*/|\*(\s|$)|#(\s|$)|<!--|--\s)")


def _meaningful(line: str) -> bool:
    stripped = line.strip()
    return (len(stripped) >= 4 and bool(re.search(r"[A-Za-z0-9]", stripped))
            and COMMENT.match(stripped) is None)


def signature(change: dict[str, list[str]]) -> dict[str, list[str]]:
    """Return the removed and added lines that identify one file's fix."""
    removed = [line.strip() for line in change["removed"] if _meaningful(line)]
    added = [line.strip() for line in change["added"] if _meaningful(line)]
    context = {line.strip() for line in change["context"]}
    moved = set(removed) & set(added)
    keep = lambda lines: list(dict.fromkeys(  # noqa: E731
        line for line in lines if line not in moved and line not in context))
    return {"removed": keep(removed), "added": keep(added)}


# Collection --------------------------------------------------------------

def _version_check(engine: Engine, instances: dict[str, str], spec: dict[str, Any],
                   declared: dict[str, str], affected: list[dict[str, Any]]) -> dict[str, Any]:
    pattern = re.compile(spec["version_pattern"], re.MULTILINE)
    roles: dict[str, Any] = {}
    for role, instance in instances.items():
        try:
            output = engine.run_in(instance, spec["version_command"])
        except EngineError as error:
            roles[role] = {"status": "unavailable", "error": str(error)[-300:]}
            continue
        match = pattern.search(output)
        if match is None:
            roles[role] = {"status": "fail", "error": "version_pattern did not match the output"}
            continue
        observed = (match.group(1) if pattern.groups else match.group(0)).strip()
        record = affected_by_record(observed, affected)
        matches_declared = version_key(observed) == version_key(declared[role])
        want_affected = role == "vulnerable"
        if record["affected"] is None:
            status = "unavailable"
        elif matches_declared and record["affected"] is want_affected:
            status = "pass"
        else:
            status = "fail"
        roles[role] = {"status": status, "observed": observed, "declared": declared[role],
                       "matches_declared": matches_declared,
                       "affected_by_record": record["affected"], "ranges": record["ranges"]}
    return {"status": _combine(roles), "command": spec["version_command"], "roles": roles}


def _diff_check(engine: Engine, instances: dict[str, str], spec: dict[str, Any],
                handoff: dict[str, Any], fetch: DiffFetcher,
                designations: list[dict[str, Any]]) -> dict[str, Any]:
    url = spec["fix_url"]
    result: dict[str, Any] = {"fix_url": url, "official": official_reference(url, handoff)}
    designated = [d for d in designations if _normal_url(d["fix_url"]) == _normal_url(url)]
    if not result["official"] and designated:
        result["designation"] = designated[-1]
    elif not result["official"]:
        hint = ("" if record_github_fixes(handoff) else
                "; the record references no GitHub fix, so an independent person must "
                "designate one (python -m grigori designate-fix)")
        return {**result, "status": "unavailable",
                "error": "the fix URL is not referenced by the CVE record" + hint}
    try:
        api, diff = fetch(url)
    except (OSError, ValueError) as error:
        return {**result, "status": "unavailable", "error": str(error)[-300:]}
    result.update({"api_url": api, "diff_sha256": hashlib.sha256(diff.encode()).hexdigest()})
    changes = parse_diff(diff)
    result["changed_files"] = sorted(changes)
    files: dict[str, Any] = {}
    total = 0
    for upstream, installed in sorted(spec["fix_files"].items()):
        if upstream not in changes:
            files[upstream] = {"status": "fail", "error": "the fix does not change this file"}
            continue
        lines = signature(changes[upstream])
        total += len(lines["removed"]) + len(lines["added"])
        per_role: dict[str, Any] = {}
        for role, instance in instances.items():
            try:
                content = {line.strip() for line in
                           engine.run_in(instance, ["cat", installed]).splitlines()}
            except EngineError as error:
                per_role[role] = {"status": "unavailable", "error": str(error)[-300:]}
                continue
            removed = sum(line in content for line in lines["removed"])
            added = sum(line in content for line in lines["added"])
            if role == "vulnerable":
                # Most added lines must be absent; all removed lines present.
                absent = len(lines["added"]) - added
                ok = removed == len(lines["removed"]) and (added < absent
                                                           or not lines["added"])
            else:
                ok = added == len(lines["added"]) and removed == 0
            per_role[role] = {"status": "pass" if ok else "fail",
                              "removed_lines_present": removed, "added_lines_present": added}
        files[upstream] = {"installed_path": installed,
                           "removed_lines": len(lines["removed"]),
                           "added_lines": len(lines["added"]),
                           "status": _combine(per_role), "roles": per_role}
    result["files"] = files
    if total == 0:
        return {**result, "status": "unavailable",
                "error": "the mapped files have no identifying changed lines"}
    return {**result, "status": _combine(files)}


def _entry_check(engine: Engine, instances: dict[str, str], networks: dict[str, str],
                 spec: dict[str, Any]) -> dict[str, Any]:
    roles: dict[str, Any] = {}
    for role, instance in instances.items():
        try:
            answer = engine.entry_check(instance, networks[role], spec)
        except EngineError as error:
            roles[role] = {"status": "unavailable", "error": str(error)[-300:]}
            continue
        if spec.get("protocol", "http") == "http":
            ok = answer.get("http_status") in spec["expect_status"]
        else:
            ok = bool(answer.get("reachable"))
        roles[role] = {"status": "pass" if ok else "fail", **answer}
    return {"status": _combine(roles), "request": spec, "roles": roles}


def _combine(parts: dict[str, Any]) -> str:
    statuses = {part["status"] for part in parts.values()}
    if not statuses or "fail" in statuses:
        return "fail"
    return "unavailable" if "unavailable" in statuses else "pass"


def collect(handoff: dict[str, Any], recipe: dict[str, Any],
            targets: dict[str, dict[str, Any]], engine: Engine,
            fetch: DiffFetcher,
            designations: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Run the three consistency checks and return the evidence (not yet stored)."""
    spec = recipe["consistency"]
    if set(targets) != {"vulnerable", "control"} or any(
            t["status"] != "healthy" for t in targets.values()):
        return {"consistent": False, "simulated": False, "checks": {},
                "error": "both a healthy vulnerable target and a healthy control are required"}
    simulated = any(t.get("simulated") for t in targets.values())
    instances = {role: targets[role]["instance"] for role in ("vulnerable", "control")}
    networks = {role: targets[role]["network"] for role in ("vulnerable", "control")}
    declared = {role: recipe["targets"][role]["version"] for role in ("vulnerable", "control")}
    checks = {
        "installed_version": _version_check(engine, instances, spec, declared,
                                            handoff.get("affected") or []),
        "fix_diff": _diff_check(engine, instances, spec, handoff, fetch, designations or []),
        "entry_point": _entry_check(engine, instances, networks, spec["entry_check"]),
    }
    return {"consistent": not simulated and all(c["status"] == "pass" for c in checks.values()),
            "simulated": simulated, "checks": checks}


def summary(evidence: dict[str, Any]) -> dict[str, str]:
    """Return the status of each check."""
    return {name: check["status"] for name, check in evidence.get("checks", {}).items()}
