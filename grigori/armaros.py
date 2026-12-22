"""Fetch research pages and build artifacts through Grigori's allowlist.

Every request the builder agent makes goes through ``fetch``. A URL is
allowed only when it belongs to one of these categories:

- ``advisory``: CVE and advisory sources (CVE.org, the CVE List on
  GitHub, NVD, OSV, GitHub Security Advisories).
- ``upstream``: source code and releases on GitHub or GitLab, limited to
  the repositories in the build's scope. A repository enters the scope
  from the handoff's own references, or when the agent declares it with
  evidence: an earlier allowed advisory or registry fetch whose content
  names the repository.
- ``registry``: package registries (Maven Central, PyPI, RubyGems, npm,
  crates.io, Packagist, the Debian snapshot archive).
- ``container``: Docker Hub and GHCR metadata, for finding image digests.

Every redirect hop is checked against the same rules. Each attempt,
allowed or refused, is recorded in ``builder_fetches`` with its URL, final
URL, status, size, and SHA-256, tied to the build. Research bodies are
kept under the build's ``research/`` folder for reviewers; artifacts are
written into a target's build context. This allowlist applies only while
building: targets themselves run with no network route.
"""

import hashlib
import json
import re
import sqlite3
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, BinaryIO, Protocol
from urllib.parse import urljoin, urlsplit
from uuid import uuid4

from grigori.sariel import handoff_of, utc_now

USER_AGENT = "Leviathan-Grigori/1 (research build tool)"
MAX_REDIRECTS = 5
MAX_RESEARCH_BYTES = 4 * 1024 * 1024
MAX_ARTIFACT_BYTES = 1024 * 1024 * 1024
CHUNK = 1024 * 1024

ADVISORY_HOSTS = frozenset({
    "cve.org", "www.cve.org", "cveawg.mitre.org", "nvd.nist.gov", "services.nvd.nist.gov",
    "osv.dev", "api.osv.dev",
})
REGISTRY_HOSTS = frozenset({
    "repo1.maven.org", "repo.maven.apache.org", "search.maven.org", "central.sonatype.com",
    "pypi.org", "files.pythonhosted.org",
    "rubygems.org", "index.rubygems.org",
    "registry.npmjs.org", "www.npmjs.com",
    "crates.io", "static.crates.io", "index.crates.io",
    "packagist.org", "repo.packagist.org",
    "snapshot.debian.org",
})
CONTAINER_HOSTS = frozenset({"hub.docker.com", "registry.hub.docker.com"})
# GitHub release downloads redirect to these hosts with signed, opaque paths.
# They are allowed only as a redirect from an allowed upstream URL.
RELEASE_ASSET_HOSTS = frozenset({
    "objects.githubusercontent.com", "release-assets.githubusercontent.com",
})
CVE_LIST_REPOSITORY = "github.com/cveproject/cvelistv5"
REPOSITORY_PART = re.compile(r"[A-Za-z0-9_.-]+")


class FetchRefused(ValueError):
    """A URL is outside the allowlist or the build's repository scope."""


class FetchFailed(RuntimeError):
    """An allowed fetch did not complete."""


class Response(Protocol):
    """The parts of an HTTP response the gateway reads."""

    status: int
    headers: Any

    def read(self, amount: int = -1) -> bytes: ...
    def close(self) -> None: ...


Opener = Callable[[str], Response]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def open_url(url: str) -> Response:
    """Open one URL without following redirects; 3xx responses are returned."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        return _OPENER.open(request, timeout=60)
    except urllib.error.HTTPError as error:
        return error


def repository_of(url: str) -> str | None:
    """Return ``host/owner/repo`` for a GitHub or GitLab URL, lowercased."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    segments = [segment for segment in parts.path.split("/") if segment]
    if host == "api.github.com" and len(segments) >= 3 and segments[0] == "repos":
        segments = segments[1:]
        host = "github.com"
    elif host in {"codeload.github.com", "raw.githubusercontent.com", "www.github.com"}:
        host = "github.com"
    elif host != "github.com" and host != "gitlab.com":
        return None
    if host == "gitlab.com" and "-" in segments:
        segments = segments[:segments.index("-")]
    if len(segments) < 2:
        return None
    owner, name = segments[0], segments[1]
    if host == "gitlab.com":
        owner, name = "/".join(segments[:-1]), segments[-1]
    name = name.removesuffix(".git")
    if not all(REPOSITORY_PART.fullmatch(part) for part in owner.split("/") + [name]):
        return None
    return f"{host}/{owner}/{name}".lower()


def classify(url: str, scope: set[str], redirected: bool = False) -> str:
    """Return the allowlist category for a URL or raise ``FetchRefused``."""
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise FetchRefused(f"only https URLs are allowed: {url}")
    if parts.username or parts.password or parts.port not in (None, 443):
        raise FetchRefused(f"URLs with credentials or non-default ports are refused: {url}")
    host = (parts.hostname or "").lower()
    path = parts.path.lower()
    if host in ADVISORY_HOSTS:
        return "advisory"
    if host in {"github.com", "api.github.com"} and path.startswith("/advisories"):
        return "advisory"
    if repository_of(url) == CVE_LIST_REPOSITORY:
        return "advisory"
    if host in REGISTRY_HOSTS:
        return "registry"
    if host in CONTAINER_HOSTS:
        return "container"
    if host in RELEASE_ASSET_HOSTS:
        if redirected:
            return "upstream"
        raise FetchRefused(f"{host} is reachable only through a redirect from an allowed release")
    repository = repository_of(url)
    if repository is not None:
        if repository in scope:
            return "upstream"
        raise FetchRefused(
            f"repository {repository} is not in this build's scope; declare it with evidence "
            "from an advisory or registry page first")
    raise FetchRefused(f"host {host or '?'} is not on Grigori's research allowlist")


def scope(connection: sqlite3.Connection, build_id: str) -> set[str]:
    """Return the repositories this build may fetch from."""
    return {row[0] for row in connection.execute(
        "SELECT repository FROM builder_scopes WHERE build_id = ?", (build_id,))}


def seed_scope(connection: sqlite3.Connection, build: sqlite3.Row) -> list[str]:
    """Add the repositories named in the build's handoff to its scope."""
    handoff = handoff_of(build)
    found: set[str] = set()
    for entry in handoff.get("affected", []):
        for key in ("repo", "collectionURL"):
            value = entry.get(key) if isinstance(entry, dict) else None
            if isinstance(value, str) and (repository := repository_of(value)):
                found.add(repository)
    for key in ("references", "fix_references", "advisories"):
        for reference in handoff.get(key, []):
            url = reference.get("url") if isinstance(reference, dict) else None
            if not isinstance(url, str):
                continue
            path = urlsplit(url).path.lower()
            if "/advisories" in path:
                continue
            if (repository := repository_of(url)) and repository != CVE_LIST_REPOSITORY:
                found.add(repository)
    added = []
    for repository in sorted(found):
        inserted = connection.execute(
            "INSERT OR IGNORE INTO builder_scopes (scope_id, build_id, repository, origin, "
            "evidence_fetch_id, recorded_at) VALUES (?, ?, ?, 'handoff', NULL, ?)",
            (str(uuid4()), build["build_id"], repository, utc_now()),
        ).rowcount
        if inserted:
            added.append(repository)
    return added


def declare_repository(
    connection: sqlite3.Connection, build_id: str, workspace: Path, repository_url: str,
    evidence_fetch_id: str,
) -> str:
    """Add a repository to the scope when an earlier allowed fetch names it."""
    repository = repository_of(repository_url)
    if repository is None:
        raise FetchRefused(f"{repository_url} is not a GitHub or GitLab repository URL")
    evidence = connection.execute(
        "SELECT allowed, category, saved_path FROM builder_fetches "
        "WHERE fetch_id = ? AND build_id = ? AND purpose = 'research'",
        (evidence_fetch_id, build_id),
    ).fetchone()
    if evidence is None or not evidence["allowed"] or evidence["saved_path"] is None:
        raise FetchRefused(f"{evidence_fetch_id} is not a completed research fetch for this build")
    if evidence["category"] not in {"advisory", "registry"}:
        raise FetchRefused("evidence must come from an advisory or package-registry page")
    text = (workspace / evidence["saved_path"]).read_text(encoding="utf-8", errors="replace").lower()
    host, path = repository.split("/", 1)
    if f"{host}/{path}" not in text and f"{host}:{path}" not in text:
        raise FetchRefused(f"the evidence page does not mention {repository}")
    connection.execute(
        "INSERT OR IGNORE INTO builder_scopes (scope_id, build_id, repository, origin, "
        "evidence_fetch_id, recorded_at) VALUES (?, ?, ?, 'declared', ?, ?)",
        (str(uuid4()), build_id, repository, evidence_fetch_id, utc_now()),
    )
    return repository


@dataclass
class FetchResult:
    """What one allowed fetch produced."""

    fetch_id: str
    url: str
    final_url: str
    category: str
    status: int
    content_type: str
    size: int
    sha256: str
    path: Path


def _record(connection: sqlite3.Connection, **values: Any) -> None:
    columns = ", ".join(values)
    marks = ", ".join("?" for _ in values)
    connection.execute(f"INSERT INTO builder_fetches ({columns}) VALUES ({marks})",
                       tuple(values.values()))


def _copy(response: Response, sink: BinaryIO, limit: int) -> tuple[int, str]:
    digest = hashlib.sha256()
    size = 0
    while chunk := response.read(CHUNK):
        size += len(chunk)
        if size > limit:
            raise FetchFailed(f"response exceeds the {limit}-byte limit")
        digest.update(chunk)
        sink.write(chunk)
    return size, digest.hexdigest()


def fetch(
    connection: sqlite3.Connection,
    build_id: str,
    session_id: str | None,
    url: str,
    purpose: str,
    destination: Path,
    workspace: Path,
    opener: Opener = open_url,
    fetch_id: str | None = None,
) -> FetchResult:
    """Fetch an allowed URL into ``destination`` and record the attempt.

    Refusals and failures are recorded too, then raised.
    """
    fetch_id = fetch_id or str(uuid4())
    base = {"fetch_id": fetch_id, "build_id": build_id, "session_id": session_id,
            "purpose": purpose, "url": url, "fetched_at": utc_now()}
    allowed_scope = scope(connection, build_id)
    current = url
    try:
        category = classify(current, allowed_scope)
        for _ in range(MAX_REDIRECTS + 1):
            response = opener(current)
            if response.status in (301, 302, 303, 307, 308):
                location = response.headers.get("Location")
                response.close()
                if not location:
                    raise FetchFailed(f"redirect without a Location from {current}")
                current = urljoin(current, location)
                classify(current, allowed_scope, redirected=True)
                continue
            break
        else:
            raise FetchFailed(f"more than {MAX_REDIRECTS} redirects")
        if response.status != 200:
            response.close()
            raise FetchFailed(f"HTTP {response.status} from {current}")
        limit = MAX_RESEARCH_BYTES if purpose == "research" else MAX_ARTIFACT_BYTES
        destination.parent.mkdir(parents=True, exist_ok=True)
        partial = destination.with_name(destination.name + ".partial")
        try:
            with partial.open("wb") as sink:
                size, sha256 = _copy(response, sink, limit)
        finally:
            response.close()
        partial.replace(destination)
    except FetchRefused as error:
        with connection:
            _record(connection, **base, allowed=0, refusal=str(error), final_url=current)
        raise
    except (FetchFailed, OSError) as error:
        with connection:
            _record(connection, **base, allowed=1, category=None, final_url=current,
                    refusal=f"failed: {error}")
        raise FetchFailed(str(error)) from error
    content_type = str(response.headers.get("Content-Type", ""))
    relative = destination.relative_to(workspace).as_posix()
    with connection:
        _record(connection, **base, allowed=1, category=category, final_url=current,
                http_status=response.status, content_type=content_type, bytes=size,
                sha256=sha256, saved_path=relative)
    return FetchResult(fetch_id, url, current, category, response.status, content_type, size,
                       sha256, destination)


def summarize(result: FetchResult) -> dict[str, Any]:
    """Return a JSON-safe summary of a fetch for tool results."""
    return {"fetch_id": result.fetch_id, "url": result.url, "final_url": result.final_url,
            "category": result.category, "status": result.status,
            "content_type": result.content_type, "bytes": result.size, "sha256": result.sha256}


class _HtmlText(HTMLParser):
    """Collect readable text and absolute link targets from an HTML page."""

    SKIPPED = frozenset({"script", "style", "noscript", "svg"})
    BLOCKS = frozenset({"p", "div", "li", "tr", "br", "h1", "h2", "h3", "h4", "pre"})

    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []
        self.skip = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in self.SKIPPED:
            self.skip += 1
        href = dict(attrs).get("href") if tag == "a" else None
        if href and href.startswith("http"):
            self.parts.append(f" [{href}] ")

    def handle_endtag(self, tag: str) -> None:
        if tag in self.SKIPPED and self.skip:
            self.skip -= 1
        if tag in self.BLOCKS:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if not self.skip:
            self.parts.append(data)


def as_text(body: bytes, content_type: str) -> str:
    """Decode a research body, reducing HTML to readable text."""
    text = body.decode("utf-8", errors="replace")
    if "html" in content_type.lower() or text.lstrip()[:15].lower().startswith(("<!doctype", "<html")):
        parser = _HtmlText()
        parser.feed(text)
        text = re.sub(r"[ \t]+", " ", "".join(parser.parts))
        text = re.sub(r"\n\s*\n+", "\n\n", text)
    elif "json" in content_type.lower():
        try:
            text = json.dumps(json.loads(text), indent=1)
        except json.JSONDecodeError:
            pass
    return text.strip()
