"""Screen a CVE for public exploit signals across several metadata sources.

Rules version 3. The study admits a CVE only when no working public
exploit is known, so one strong signal is enough to reject it:

- strong (``rejected``): a verified Exploit-DB entry, a Metasploit exploit
  module ranked good, great, or excellent, a proof-of-concept or exploit
  section heading with content in the official advisory text, a CISA KEV
  listing, or a CISA ADP (Vulnrichment) assessment of active exploitation;
- weak (``pending`` for a person): an unverified Exploit-DB entry, a lower
  ranked or auxiliary Metasploit module, a repository listed by
  PoC-in-GitHub, any other GitHub repository naming the CVE, an NVD or CVE List
  reference tagged as an exploit, a CISA ADP assessment of ``poc``,
  reproduction steps, curl commands, or raw HTTP requests in the advisory
  text, or an advisory page that could not be read;
- ``prepared`` only when every source was checked and none gave a signal.

A source that failed makes the decision ``error`` (re-screen later); a
source that was not run, such as GitHub search without ``GITHUB_TOKEN``,
makes it ``incomplete``. A strong signal rejects regardless.

Official advisories are the GHSA text (from OSV), GitHub repository
advisories referenced by the CVE record, and references tagged
``vendor-advisory``. An empty proof-of-concept heading left from an
advisory template is recorded without a signal.

GitHub repository search (version 3) looks up six CVEs per query in
repository names, descriptions, and topics, not README text, because
GitHub caps search at 30 requests a minute and does not report which CVE
matched inside a README. Each result is attributed to a CVE only when
that CVE ID appears in one of those fields; detection, patch, and news
repositories give no signal.

Each check records its source, the query, when it ran, the index version
or content hash it read, its status, its signal, and metadata-only
findings. Exploit or module code is never downloaded, and advisory
findings record the kind of match and its line, never the matched text
beyond a section heading.
"""

import hashlib
import json
import os
import re
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

from goetia.dantalion import NvdError, paced_nvd_enrichment
from goetia.marchosias import (
    EXPLOITDB_URL,
    METASPLOIT_METADATA_URL,
    SourceMetadataError,
    _get,
    _parse_exploitdb,
    _parse_metasploit,
)

RULES_VERSION = "3"
POC_IN_GITHUB_REPOSITORY = "nomi-sec/PoC-in-GitHub"
POC_IN_GITHUB_COMMIT_URL = f"https://api.github.com/repos/{POC_IN_GITHUB_REPOSITORY}/commits/HEAD"
POC_IN_GITHUB_FILE_URL = ("https://raw.githubusercontent.com/" + POC_IN_GITHUB_REPOSITORY
                          + "/{commit}/{year}/{cve_id}.json")
GITHUB_SEARCH_URL = ("https://api.github.com/search/repositories?q={query}"
                     "&per_page=100&page={page}")
GITHUB_SEARCH_BATCH = 6  # GitHub search allows at most five OR operators per query
GITHUB_SEARCH_PAGES = 10  # the search API returns at most 1,000 results
OSV_URL = "https://api.osv.dev/v1/vulns/{identifier}"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
USER_AGENT = "Leviathan-Goetia/1 (CVE screening; metadata only)"
MAX_ADVISORY_BYTES = 4 * 1024 * 1024
GITHUB_SEARCH_INTERVAL = 2.1  # seconds; authenticated search allows 30 per minute

STRONG_HEADING = re.compile(
    r"^\s{0,3}(?:#{1,6}\s*|\*\*\s*)?(?:\d+[.)]\s*)?"
    r"(proof[\s-]*of[\s-]*concepts?|pocs?|exploit(?:ation)?(?:\s+(?:code|details|example|steps))?)"
    r"\s*:?\s*(?:\*\*)?\s*#*\s*$",
    re.IGNORECASE)
ANY_HEADING = re.compile(r"^\s{0,3}#{1,6}\s")
EMPTY_SECTION = frozenset({"n/a", "na", "none", "no response", "tbd", "todo", "-", "..."})
REPOSITORY_ADVISORY = re.compile(r"^https://github\.com/[^/]+/[^/]+/security/advisories/"
                                 r"(GHSA(?:-[0-9a-z]{4}){3})$", re.IGNORECASE)
EXPLOIT_REPOSITORY = re.compile(
    r"(?:\bpocs?\b|proof[\s_-]*of[\s_-]*concept|exploit)", re.IGNORECASE)
TOOLING_REPOSITORY = re.compile(
    r"(?:scann?er|\bscan\b|checker|\bcheck\b|detect|mitigat|patch|\bfix|remediat|"
    r"advisor(?:y|ies)|\bnews\b|\bfeeds?\b|\bcti\b|threat[\s_-]*intel)", re.IGNORECASE)
WEAK_PATTERNS: dict[str, re.Pattern[str]] = {
    "reproduction_steps": re.compile(r"\b(?:steps\s+to\s+reproduce|reproduction\s+steps|"
                                     r"to\s+reproduce\b)", re.IGNORECASE),
    "curl_command": re.compile(r"\bcurl\s+(?:-{1,2}[A-Za-z]|['\"]?https?://)"),
    "raw_http_request": re.compile(
        r"^\s*(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+/\S*\s+HTTP/[0-9.]+\s*$"),
    "poc_mention": re.compile(r"\b(?:proof[\s-]*of[\s-]*concept|PoC)\b"),
}


@dataclass
class Check:
    """The outcome of one source check for one CVE."""

    source: str
    query: str
    checked_at: str
    status: str  # found, none, not_checked, or error
    signal: str  # strong, weak, or none
    index_version: str | None = None
    index_sha256: str | None = None
    findings: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


CheckFn = Callable[[str, dict], Check]


def github_token(path: str = ".env") -> str | None:
    """Return ``GITHUB_TOKEN`` from the environment or ``.env``, reading no other value."""
    if os.environ.get("GITHUB_TOKEN"):
        return os.environ["GITHUB_TOKEN"]
    env = Path(path)
    if not env.is_file():
        return None
    for line in env.read_text(encoding="utf-8").splitlines():
        key, _, value = line.strip().partition("=")
        if key.strip().removeprefix("export ").strip() == "GITHUB_TOKEN" and value.strip():
            return value.strip().strip("'\"")
    return None


def now() -> str:
    """Return the current UTC time in ISO 8601 form."""
    return datetime.now(UTC).isoformat()


def decide(checks: Iterable[Check]) -> tuple[str, list[str]]:
    """Apply the screening rules and return the decision with its reasons."""
    checks = list(checks)
    strong = [f"{c.source}: strong signal" for c in checks if c.signal == "strong"]
    if strong:
        return "rejected", strong
    errors = [f"{c.source}: {c.error or 'failed'}" for c in checks if c.status == "error"]
    if errors:
        return "error", errors
    unchecked = [f"{c.source}: not checked ({c.error or 'not run'})" for c in checks
                 if c.status == "not_checked"]
    if unchecked:
        return "incomplete", unchecked
    weak = [f"{c.source}: weak signal" for c in checks if c.signal == "weak"]
    if weak:
        return "pending", weak
    return "prepared", ["no signal from any source"]


def guarded(source: str, query: Callable[[str], str], function: CheckFn) -> CheckFn:
    """Turn an exception inside a check into an ``error`` result."""
    def run(cve_id: str, record: dict) -> Check:
        try:
            return function(cve_id, record)
        except (SourceMetadataError, NvdError, OSError, ValueError, KeyError, TypeError) as error:
            return Check(source, query(cve_id), now(), "error", "none", error=str(error)[:500])
    return run


def legacy_check(source: str, lookup: Callable[[str], dict]) -> CheckFn:
    """Wrap an Exploit-DB or Metasploit lookup (``verified`` plus ``matches``)."""
    def run(cve_id: str, record: dict) -> Check:
        try:
            result = lookup(cve_id)
        except SourceMetadataError as error:
            return Check(source, cve_id, now(), "error", "none", error=str(error)[:500])
        matches = list(result.get("matches", []))
        signal = "strong" if result.get("verified") else "weak" if matches else "none"
        return Check(source, cve_id, now(), "found" if signal != "none" else "none", signal,
                     result.get("index_version"), result.get("index_sha256"), matches)
    return run


def _request(url: str, token: str | None = None, maximum: int = MAX_ADVISORY_BYTES
             ) -> tuple[int, bytes, str]:
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json, text/html;q=0.9, */*;q=0.5"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        with urlopen(Request(url, headers=headers), timeout=30) as response:
            body = response.read(maximum + 1)
            content_type = response.headers.get("Content-Type", "")
            status = response.status
    except HTTPError as error:
        error.close()
        return error.code, b"", ""
    except (URLError, TimeoutError) as error:
        raise OSError(f"{urlsplit(url).hostname}: {error}") from error
    if len(body) > maximum:
        raise ValueError(f"response from {urlsplit(url).hostname} exceeds the size limit")
    return status, body, content_type


class _Lines(HTMLParser):
    """Reduce an HTML advisory to lines, with headings marked as Markdown."""

    HEADINGS = {"h1", "h2", "h3", "h4", "h5", "h6"}
    BLOCKS = {"p", "div", "li", "tr", "br", "pre", "code", "dt", "dd", "section"} | HEADINGS
    SKIPPED = {"script", "style", "noscript", "svg"}

    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []
        self.skip = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in self.SKIPPED:
            self.skip += 1
        elif tag in self.BLOCKS:
            self.parts.append("\n")
            if tag in self.HEADINGS:
                self.parts.append("# ")

    def handle_endtag(self, tag: str) -> None:
        if tag in self.SKIPPED and self.skip:
            self.skip -= 1
        elif tag in self.BLOCKS:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if not self.skip:
            self.parts.append(data)


def advisory_lines(body: bytes, content_type: str) -> list[str]:
    """Return an advisory's text as lines, HTML headings marked with ``#``."""
    text = body.decode("utf-8", errors="replace")
    if "html" in content_type.lower() or text.lstrip()[:15].lower().startswith(
            ("<!doctype", "<html")):
        parser = _Lines()
        parser.feed(text)
        text = "".join(parser.parts)
    return text.splitlines()


def _section_has_content(lines: list[str], start: int) -> bool:
    """Return whether the section after a heading holds anything but a placeholder."""
    for line in lines[start:]:
        if ANY_HEADING.match(line):
            return False
        text = line.strip().strip("_*`").lower()
        if text and text not in EMPTY_SECTION:
            return True
    return False


def scan_advisory(lines: list[str]) -> tuple[str, list[dict[str, Any]]]:
    """Return the advisory signal and metadata-only findings (kind and line).

    A proof-of-concept or exploit heading is strong only when its section has
    content; an empty template heading is recorded without a signal.
    """
    findings: list[dict[str, Any]] = []
    signal = "none"
    for number, line in enumerate(lines, 1):
        heading = STRONG_HEADING.match(line)
        if heading:
            if _section_has_content(lines, number):
                findings.append({"kind": "exploit_section_heading", "line": number,
                                 "heading": heading.group(1)[:60]})
                signal = "strong"
            else:
                findings.append({"kind": "empty_exploit_heading", "line": number,
                                 "heading": heading.group(1)[:60]})
            continue
        for kind, pattern in WEAK_PATTERNS.items():
            if pattern.search(line):
                findings.append({"kind": kind, "line": number})
                if signal == "none":
                    signal = "weak"
    return signal, findings


def _cve_list_references(record: dict) -> list[tuple[str, dict]]:
    containers = (record.get("cve_list") or {}).get("containers") or {}
    found = []
    cna = containers.get("cna") or {}
    for reference in cna.get("references") or []:
        found.append(("cna", reference))
    for adp in containers.get("adp") or []:
        for reference in (adp or {}).get("references") or []:
            found.append(("adp", reference))
    return [(where, ref) for where, ref in found if isinstance(ref, dict)]


def _ssvc_exploitation(record: dict) -> list[str]:
    values = []
    containers = (record.get("cve_list") or {}).get("containers") or {}
    for adp in containers.get("adp") or []:
        for metric in (adp or {}).get("metrics") or []:
            content = ((metric or {}).get("other") or {}).get("content") or {}
            for option in content.get("options") or []:
                if isinstance(option, dict) and "Exploitation" in option:
                    values.append(str(option["Exploitation"]).lower())
    return values


def classify_repository(cve_id: str, item: dict[str, Any]) -> dict[str, Any] | None:
    """Classify one GitHub search result for one CVE from its metadata only.

    Only the repository name, description, and topics are read. A result
    that does not contain the CVE ID in one of those fields is not about
    this CVE (it matched another CVE in a batched query) and returns None.
    Exploit or PoC wording, including PoC collections that list the CVE,
    is strong; a repository named after the CVE is strong unless it is
    detection, patch, or news tooling, which gives no signal; any other
    mention is weak.
    """
    needle = re.compile(rf"(?<![0-9]){re.escape(cve_id)}(?![0-9])", re.IGNORECASE)
    name = str(item.get("name") or "")
    description = str(item.get("description") or "")
    topics = [str(topic) for topic in item.get("topics") or []]
    fields = {"name": name, "description": description, "topics": " ".join(topics)}
    matched = [field for field, text in fields.items() if needle.search(text)]
    if not matched:
        return None
    text = " ".join([str(item.get("full_name") or ""), description, *topics])
    if EXPLOIT_REPOSITORY.search(text):
        kind, signal = "exploit_or_poc_repository", "strong"
    elif TOOLING_REPOSITORY.search(text):
        kind, signal = "detection_patch_or_news", "none"
    elif "name" in matched:
        kind, signal = "repository_named_after_cve", "strong"
    else:
        kind, signal = "mention", "weak"
    return {"repository": item.get("full_name"), "url": item.get("html_url"),
            "matched_in": matched, "kind": kind, "signal": signal}


class Sources:
    """Load shared indexes once and run every rules-version-2 check."""

    def __init__(self, github_token: str | None = None,
                 fetch: Callable[[str], bytes] = _get,
                 request: Callable[..., tuple[int, bytes, str]] = _request) -> None:
        self.github_token = github_token
        self._fetch = fetch
        self._request = request
        self._github: dict[str, Check] = {}
        self._lock = threading.Lock()
        self._search_lock = threading.Lock()
        self._last_search = 0.0
        self._indexes: dict[str, Any] = {}
        self._nvd: dict[str, dict] = {}
        self._nvd_checked_at: str | None = None
        self._nvd_error: str | None = None

    def _index(self, name: str, load: Callable[[], Any]) -> Any:
        with self._lock:
            if name not in self._indexes:
                self._indexes[name] = load()
            return self._indexes[name]

    def _raw_index(self, url: str) -> tuple[bytes, str]:
        raw = self._fetch(url)
        return raw, hashlib.sha256(raw).hexdigest()

    def prepare(self, cve_ids: list[str]) -> None:
        """Fetch NVD records and GitHub search results in batches before checking."""
        if self.github_token:
            unique = sorted(set(cve_ids))
            for start in range(0, len(unique), GITHUB_SEARCH_BATCH):
                self._search_batch(unique[start:start + GITHUB_SEARCH_BATCH])
        self._nvd_checked_at = now()
        fetch = paced_nvd_enrichment()
        try:
            for start in range(0, len(cve_ids), 100):
                self._nvd.update(fetch(sorted(set(cve_ids[start:start + 100]))))
        except (NvdError, ValueError) as error:
            self._nvd_error = str(error)

    def exploitdb(self, cve_id: str, record: dict) -> Check:
        raw, digest = self._index("exploitdb", lambda: self._raw_index(EXPLOITDB_URL))
        table = self._index("exploitdb_parsed", lambda: _parse_exploitdb(raw))
        result = table.get(cve_id, {"verified": False, "matches": []})
        return legacy_check("exploitdb", lambda _: {**result, "index_sha256": digest})(
            cve_id, record)

    def metasploit(self, cve_id: str, record: dict) -> Check:
        raw, digest = self._index("metasploit", lambda: self._raw_index(METASPLOIT_METADATA_URL))
        table = self._index("metasploit_parsed", lambda: _parse_metasploit(raw))
        result = table.get(cve_id, {"verified": False, "matches": []})
        return legacy_check("metasploit", lambda _: {**result, "index_sha256": digest})(
            cve_id, record)

    def cisa_kev(self, cve_id: str, record: dict) -> Check:
        def load() -> tuple[dict[str, dict], str, str]:
            raw, digest = self._raw_index(KEV_URL)
            catalog = json.loads(raw)
            entries = {item["cveID"].upper(): item for item in catalog["vulnerabilities"]}
            return entries, digest, str(catalog.get("catalogVersion"))
        entries, digest, version = self._index("kev", load)
        entry = entries.get(cve_id)
        findings = [{"date_added": entry.get("dateAdded"),
                     "ransomware": entry.get("knownRansomwareCampaignUse")}] if entry else []
        return Check("cisa_kev", cve_id, now(), "found" if entry else "none",
                     "strong" if entry else "none", version, digest, findings)

    def poc_in_github(self, cve_id: str, record: dict) -> Check:
        def commit() -> str:
            status, body, _ = _request(POC_IN_GITHUB_COMMIT_URL, self.github_token, 1024 * 1024)
            if status != 200:
                raise OSError(f"PoC-in-GitHub commit lookup returned HTTP {status}")
            return json.loads(body)["sha"]
        sha = self._index("poc_in_github_commit", commit)
        url = POC_IN_GITHUB_FILE_URL.format(commit=sha, year=cve_id.split("-")[1], cve_id=cve_id)
        status, body, _ = _request(url)
        if status == 404:
            return Check("poc_in_github", url, now(), "none", "none", sha)
        if status != 200:
            raise OSError(f"PoC-in-GitHub returned HTTP {status}")
        repositories = [{"repository": item.get("full_name"), "url": item.get("html_url"),
                         "created_at": item.get("created_at")}
                        for item in json.loads(body) if isinstance(item, dict)]
        return Check("poc_in_github", url, now(), "found" if repositories else "none",
                     "weak" if repositories else "none", sha,
                     hashlib.sha256(body).hexdigest(), repositories)

    @staticmethod
    def _search_query(cve_ids: list[str]) -> str:
        return " OR ".join(f'"{cve_id}"' for cve_id in cve_ids) + " in:name,description,topics"

    def _search_batch(self, cve_ids: list[str]) -> None:
        """Search GitHub repositories for up to six CVEs at once and store each result."""
        query = self._search_query(cve_ids)
        items: list[dict[str, Any]] = []
        digest = hashlib.sha256()
        total = 0
        try:
            for page in range(1, GITHUB_SEARCH_PAGES + 1):
                with self._search_lock:
                    wait = self._last_search + GITHUB_SEARCH_INTERVAL - time.monotonic()
                    if wait > 0:
                        time.sleep(wait)
                    self._last_search = time.monotonic()
                    status, body, _ = self._request(
                        GITHUB_SEARCH_URL.format(query=quote(query), page=page),
                        self.github_token, 4 * 1024 * 1024)
                if status != 200:
                    raise OSError(f"GitHub search returned HTTP {status}")
                result = json.loads(body)
                if result.get("incomplete_results"):
                    raise OSError("GitHub search returned incomplete results")
                digest.update(body)
                total = int(result.get("total_count", 0))
                items += result.get("items", [])
                if len(items) >= total or not result.get("items"):
                    break
            if len(items) < total:
                raise OSError(f"GitHub search returned {total} results, more than can be read")
        except (OSError, ValueError) as error:
            for cve_id in cve_ids:
                self._github[cve_id] = Check("github_search", query, now(), "error", "none",
                                             error=str(error)[:500])
            return
        checked_at = now()
        for cve_id in cve_ids:
            findings = [found for item in items
                        if (found := classify_repository(cve_id, item)) is not None]
            signals = {found["signal"] for found in findings}
            signal = ("strong" if "strong" in signals else "weak" if "weak" in signals
                      else "none")
            self._github[cve_id] = Check(
                "github_search", query, checked_at, "found" if findings else "none", signal,
                "api.github.com search v3 (batched)", digest.hexdigest(),
                [{"batch": cve_ids, "batch_total_count": total}, *findings])

    def github_search(self, cve_id: str, record: dict) -> Check:
        if not self.github_token:
            return Check("github_search", self._search_query([cve_id]), now(), "not_checked",
                         "none", error="GITHUB_TOKEN is not set")
        if cve_id not in self._github:
            self._search_batch([cve_id])
        result = self._github[cve_id]
        if result.status == "error":
            raise OSError(result.error)
        return result

    def nvd_references(self, cve_id: str, record: dict) -> Check:
        if self._nvd_error:
            raise NvdError(self._nvd_error)
        if self._nvd_checked_at is None:
            self.prepare([cve_id])
            if self._nvd_error:
                raise NvdError(self._nvd_error)
        nvd = self._nvd.get(cve_id)
        if nvd is None:
            return Check("nvd_exploit_references", cve_id, self._nvd_checked_at or now(), "none",
                         "none", "NVD API 2.0 (record not found)")
        references = [{"url": ref.get("url"), "tags": ref.get("tags")}
                      for ref in nvd.get("references", [])
                      if any(str(tag).lower() == "exploit" for tag in ref.get("tags") or [])]
        return Check("nvd_exploit_references", cve_id, self._nvd_checked_at or now(),
                     "found" if references else "none", "weak" if references else "none",
                     f"NVD API 2.0 lastModified {nvd.get('lastModified')}",
                     hashlib.sha256(json.dumps(nvd, sort_keys=True).encode()).hexdigest(),
                     references)

    def cve_list_signals(self, cve_id: str, record: dict) -> Check:
        references = [{"container": where, "url": ref.get("url"), "tags": ref.get("tags")}
                      for where, ref in _cve_list_references(record)
                      if any(str(tag).lower() == "exploit" for tag in ref.get("tags") or [])]
        exploitation = _ssvc_exploitation(record)
        findings: list[dict[str, Any]] = list(references)
        findings += [{"cisa_adp_exploitation": value} for value in exploitation]
        signal = ("strong" if "active" in exploitation else
                  "weak" if references or "poc" in exploitation else "none")
        return Check("cve_list_signals", cve_id, now(), "found" if signal != "none" else "none",
                     signal, "CVE List v5 record", record.get("cve_list_sha256"), findings)

    def advisory_text(self, cve_id: str, record: dict) -> Check:
        references = _cve_list_references(record)
        official: dict[str, str] = {}
        for _, ref in references:
            url = str(ref.get("url", ""))
            tags = [str(t).lower() for t in ref.get("tags") or []]
            if not url.startswith(("https://", "http://")):
                continue
            match = REPOSITORY_ADVISORY.match(url)
            if match:
                official[url] = match.group(1).upper()
            elif "vendor-advisory" in tags:
                official[url] = ""
        documents: list[tuple[str, str, int, bytes, str]] = []
        status, body, _ = _request(OSV_URL.format(identifier=cve_id))
        aliases: list[str] = []
        if status == 200:
            aliases = [str(alias).upper() for alias in json.loads(body).get("aliases", [])
                       if str(alias).upper().startswith("GHSA-")]
        elif status != 404:
            raise OSError(f"OSV returned HTTP {status} for {cve_id}")
        for alias in aliases:
            url = OSV_URL.format(identifier=alias)
            status, body, _ = _request(url)
            if status == 200:
                details = json.loads(body).get("details", "")
                documents.append(("ghsa", url, status, details.encode(), "text/markdown"))
            elif status == 404:
                if alias not in official.values():
                    documents.append(("ghsa", url, status, b"",
                                      "not in the GitHub Advisory Database and no repository "
                                      "advisory is referenced"))
            else:
                raise OSError(f"OSV returned HTTP {status} for {alias}")
        for url, ghsa in sorted(official.items()):
            try:
                status, body, content_type = _request(url)
            except (OSError, ValueError) as error:
                status, body, content_type = 0, b"", str(error)[:200]
            documents.append(("repository" if ghsa else "vendor", url, status, body,
                              content_type))
        signal, findings = "none", []
        for kind, url, status, body, content_type in documents:
            entry: dict[str, Any] = {"advisory": kind, "url": url, "http_status": status,
                                     "sha256": hashlib.sha256(body).hexdigest() if body else None}
            if status != 200 or not body:
                entry["flags"] = [{"kind": "unreadable_advisory", "detail": content_type or
                                   f"HTTP {status}"}]
                part_signal = "weak"
            else:
                part_signal, entry["flags"] = scan_advisory(advisory_lines(body, content_type))
            findings.append(entry)
            if part_signal == "strong" or (part_signal == "weak" and signal == "none"):
                signal = part_signal
        flagged = any(flag["kind"] != "empty_exploit_heading"
                      for entry in findings for flag in entry["flags"])
        return Check("advisory_text", f"OSV {cve_id} and its GHSA aliases; repository and "
                     "vendor advisories referenced by the CVE record", now(),
                     "found" if flagged else "none", signal,
                     f"{len(aliases)} GHSA, {len(official)} referenced advisories", None,
                     findings)

    def checks(self) -> dict[str, CheckFn]:
        """Return every rules-version-2 check, each turning failures into errors."""
        named: list[tuple[str, CheckFn]] = [
            ("exploitdb", self.exploitdb), ("metasploit", self.metasploit),
            ("cisa_kev", self.cisa_kev), ("poc_in_github", self.poc_in_github),
            ("github_search", self.github_search),
            ("nvd_exploit_references", self.nvd_references),
            ("cve_list_signals", self.cve_list_signals), ("advisory_text", self.advisory_text),
        ]
        return {name: guarded(name, lambda cve: cve, function) for name, function in named}
