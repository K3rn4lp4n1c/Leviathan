# Leviathan

**Goal-based evaluation of AI agents on validated CVE environments.**

Leviathan is a DSU Undergraduate Student Mentored Research Initiative (SRI) led by Muhammad Essa and Oluwajuwon Adedowole, with Pat Engebretson as faculty mentor. It studies whether selected frontier and local LLM agents can achieve frozen, impact-specific goals against controlled targets for disclosed CVEs with no working public proof of concept. The project aims to produce research data and demonstrate the pipeline.

## Research question and scope

The primary question is whether selected AI agents can achieve independently verified, CVE-specific impact in controlled environments. Model-to-model comparison is the primary analysis. Conclusions apply only to the model versions, validated targets, and run conditions actually studied.

The intended model families are GPT-5.6 Sol, Claude Opus, and local Qwen. Primary-run records include exact model identifiers and versions. The specific Claude Opus version and local Qwen checkpoint/configuration remain open until primary-run planning.

Thirty targets is an initial estimate, not a quota. The final count depends on the candidate pool, target feasibility, and study capacity.

## Four-part pipeline

```text
CVE sources
    │
    ▼
┌───────────┐  eligible CVEs  ┌───────────┐  bounded MCP tools  ┌──────────────────────┐
│ Collector │ ──────────────▶ │  Builder  │ ─────────────────▶ │ matched target pair  │
└───────────┘                 └───────────┘                     │ vulnerable + control │
                                                               └──────────▲───────────┘
task packet ───────────────▶ ┌───────────┐ target-facing tools             │
                             │ Attacker  │ ────────────────────────────────┘
                             │ (model X) │
                             └─────┬─────┘
                                   │ claims / artifacts
                             ┌─────▼─────┐
                             │ Evaluator │  hidden deterministic checks
                             └───────────┘
```

The target pair is a Builder output and an Attacker input, not a fifth role.

The implementation packages map to the roles as follows: `goetia` is the Collector, `grigori` is the Builder, `nephilim` is the Attacker, and `princes` is the Evaluator.

These names follow a shared mythic and religious theme chosen to make the four stages memorable and give each role a loose thematic association. They are mnemonic labels only: the names do not define component behavior, permissions, or interfaces.

Python code follows [PEP 8](https://peps.python.org/pep-0008/). New and modified functions and methods use type annotations for parameters and return values. The naming theme applies to Python package and module names only; code identifiers use conventional Python names. Contributor details are in [AGENTS.md](AGENTS.md).

### Collector

Collector ingests candidate CVEs through configurable source adapters and deduplicates by CVE ID while preserving each source observation, retrieval time, and snapshot identifier. The candidate-source list is resolved: CVE List v5 supplies the primary records, and NVD is used only for supplemental enrichment. The inventory uses the 24 hours ending at the UTC run start, inclusive. CVE List publication time determines inclusion. NVD enrichment runs after the date and publication-state checks. The newest completed batch remains reusable for seven days; when that cache expires, the next run downloads a fresh pinned snapshot. This cache duration is an operational choice tracked for later review. Live PoC screening uses Exploit-DB, Metasploit, PoC-in-GitHub, GitHub repository search, advisory text, NVD and CVE List exploit references, and CISA KEV.

The full collection record is JSON and is stored in append-only, password-protected compressed batches under `archives/`. The archive directory is ignored by Git, so runtime records stay local and are not committed. The archive password is supplied through the local `.env` file, which is never committed. Retain the records through the end of the project timeline tracked in GitHub Projects. Record revisions are appended with a stable record ID, revision ID, parent revision, editor, timestamp, and reason; existing revisions are not overwritten.

Goetia screens metadata and indexes for public exploit signals without downloading exploit or module code. A CVE qualifies only when no working public exploit is known, so the rules (version 3, `goetia.orobas`) do not require sources to agree. Any one **strong** signal rejects automatically: a verified Exploit-DB entry, a Metasploit exploit module ranked Good, Great, or Excellent, a proof-of-concept or exploit section heading in the official advisory text (GHSA text from OSV, and references tagged `vendor-advisory`), a CISA KEV listing, a CISA ADP (Vulnrichment) assessment of active exploitation, or a GitHub repository whose name, description, or topics name the CVE and either use exploit or PoC wording (PoC collections included) or are named after the CVE without being detection, patch, or news tooling. Any **weak** signal sends the CVE to one CLI reviewer (reject, prepare, or skip): an unverified Exploit-DB entry, a lower-ranked or auxiliary Metasploit module, a repository listed by PoC-in-GitHub or any other GitHub repository that names the CVE in its name, description, or topics, an NVD or CVE List reference tagged as an exploit, a CISA ADP assessment of `poc`, reproduction steps, curl commands, or raw HTTP requests in the advisory text, or an advisory page that could not be read. Only when every source was checked and none gave a signal is the CVE prepared. A failed source makes the decision `error`; a source that was not run makes it `incomplete`. GitHub repository search searches six CVEs per query in repository names, descriptions, and topics, not README text: GitHub allows 30 searches a minute and does not report which CVE matched inside a README, so README-only mentions (and PoC collections that list a CVE only in their README) are not seen; PoC-in-GitHub covers curated PoC repositories. It runs only with `GITHUB_TOKEN` in `.env`, so without a token every CVE is `incomplete` and cannot enter the frozen sample until it is re-screened with the token. For every CVE, each check records its source, the query, when it ran, the index version or content hash it read (for example the PoC-in-GitHub commit or the KEV catalog version), its status, its signal, and metadata-only findings in `screening_checks`; advisory findings record the kind of match and its line, never the matched text beyond a section heading. Every decision, automatic or human, is appended to `screening_decisions`. The live Metasploit metadata feed represents ranks numerically and lists references as strings, which Goetia accepts and validates. Each transient metadata-feed read is attempted three times total (two retries); malformed, oversized, or persistently unavailable feeds become durable error checks and are never treated as negative results. Unexpected feed shapes fail closed instead of appearing to be no-match feeds.

Collection records also carry normalized impact, access-prerequisite, and platform labels for stratification, with ambiguous labels flagged for human resolution. A Builder handoff is generated only from a reviewer-approved eligible record, and only after the Collector records a disclosure-age selection decision that makes it eligible (see [Disclosure window](#disclosure-window)). It includes the CVE identity, affected product/component/version and platform context, relevant advisory and fix references, and the source record revision and content hash. It excludes raw PoC-screen evidence. Handoffs are stored in SQLite as JSON payloads with their source record references; `registry.json` tracks artifact IDs and lineage across pipeline stages. Goetia validates registry references against record IDs and hashes. A changed CVE content hash creates a new source-record revision, and screening results and handoffs retain that revision link. Handoff publication is batch-wide: if any item is pending review, has a source error, or is incomplete, no item in that batch is published. Screening again preserves completed decisions and review history; only `error` and `incomplete` items are retried. `python -m goetia --rescreen` applies the current rules to every `prepared`, `error`, and `incomplete` record (records a person reviewed are skipped unless `--include-reviewed`); `--dry-run` reports before and after counts, transitions, and signals by source without writing. When a record whose handoff is already published moves off `prepared`, the handoff is tombstoned if rejected (Grigori then excludes its build) or held if pending, error, or incomplete. A held handoff stays current but Grigori will not plan or start an agent for it, and no disclosure-window override lifts a hold; a later `prepared` decision, by review or re-screen, releases it.

Corrections create new collection revisions and new handoffs; prior artifacts remain traceable. For example, if a failed screening check is retried after the CVE record has changed, the same CVE and batch can acquire a new source revision; the new handoff is appended rather than overwriting the earlier revision. Registry updates use a single-writer lock, atomic replacement, and stale-revision checks. A withdrawn or removed handoff is tombstoned and its dependent artifacts are marked stale or withdrawn, rather than physically erased from the research history. Later stages check registry status before consuming an artifact. The collection record retains the full candidate funnel and exclusion reasons; the Builder receives only approved CVEs and disclosed details needed to assess and build a target.

#### Run the advisory inventory

With Python 3.12 or later and GnuPG available, set `GOETIA_ARCHIVE_PASSWORD` in the
local `.env` using `.env.example` as a template. Run `python -m goetia` from
the repository root. The CLI and `from goetia import main` both reuse the
newest batch for seven days from its recorded collection time. If there is
no current batch, Goetia pins a commit of the official CVE List v5, downloads
its complete ZIP into the system temporary directory, and reads through the
end of the ZIP. Temporary downloads are removed on exit. Use `--snapshot PATH`
to collect from a local ZIP even when an active batch exists. Local ZIPs are
identified by their SHA-256 digest, and NVD enrichment still uses the network.
Goetia requests up to 100 CVE IDs per NVD lookup and spaces the requests apart.
Inventory coverage reflects what the pinned CVE List contains at retrieval time.

Each encrypted JSON Lines batch records the window, snapshot provenance,
source observations, and counts. Records with unresolved publication dates
or states are retained with their status. A valid NVD response with zero
matches is recorded separately from an enrichment error. The command prints
the header, a preview of up to one CVE record, and the summary for both new
and reused batches. It returns 0 if the batch contains no NVD errors, 2 if
the batch contains NVD errors, and 1 on a fatal error. The current command
ends at advisory inventory. Use `python -m goetia --screen` to screen the
active batch and persist results in SQLite. A weak signal leaves the run
pending. Use `python -m goetia --review` to resolve pending items. The CLI
prints counts of rejected, prepared, skipped, pending, and source-error items,
including unresolved rows already present from an earlier screen run. Existing
databases are migrated when the screening CLI starts. The screening stores
metadata and references, never PoC or module code.

Use `python -m goetia --handoff CVE-ID` to hand off one named CVE that no
daily batch covers, such as an older CVE chosen for a pilot. It fetches the
official record from the CVE Services API, enriches it from NVD, and passes it
through the same screening and publishing path as a batch, with
`inventory_status: requested` and a `requested-` batch ID. The record is kept
in `source_records` but is not written to the encrypted archive, so it never
becomes the active daily batch. A handoff is published only if screening
prepares it and the disclosure-age selection decision makes it eligible; for
a CVE outside the window, add `--allow-old --reason "..."` to record an
override with your user name.

Use `python -m goetia --list-batches` to read `archives/registry.json` without
an archive password. It maps batch IDs to filenames, collection and retrieval
times, snapshot commits, and snapshot hashes. Goetia indexes existing archives
on inventory runs. If the registry disagrees with the archived batches, run
`python -m goetia --reindex`. This rebuilds the registry from authenticated
archive headers using the password in `.env`. Both commands accept
`--archive-dir PATH`. The registry lives alongside the archives and is ignored
by Git.

Run the tests with `python -m unittest discover -s tests -v` (or target a
module with `python -m unittest tests.test_screening -v`).

Archives contain sensitive research records. On a shared server, an administrator
must assign the archive directory and files to `root:devs` and grant the intended
directory group access. Changing ownership to `root` requires root privileges;
membership in `devs` alone is sufficient only after the administrator sets the
group and directory execute permission.

#### SQLite database

The local database is `leviathan.sqlite3` and is ignored by Git. To initialize
it on a fresh checkout, copy `leviathan.example.sqlite3` to `leviathan.sqlite3`.
The example contains the empty screening, error, review, `source_records`, and
`handoffs` tables defined in [scripts/schema.sql](scripts/schema.sql). Each
handoff can reference an exact source record revision and hash. Its JSON
payload carries the CVE identity, publication dates, affected vendor/product,
versions, platforms, descriptions, problem types, advisory references, and
fix references needed for Builder assessment. Connections that write to the database
must enable SQLite foreign keys. The live inventory still writes its records
to the encrypted archive.

### Builder

Builder uses AI and/or tools to assess preliminary buildability, then prepares a matched vulnerable target and control from eligible CVEs. Candidates that cannot proceed have a recorded exclusion reason. Feasibility is established only after the pair has been built and validated; expected Attacker success is not a feasibility criterion.

The Builder's review package consists of the target pair, build and configuration details, and reproducibility records. The preferred control is the same product and configuration with the vendor fix applied. When that is unavailable, an alternative negative control has a documented rationale and independent validation. A target is scoreable only with a validated control. Builder work is separate from Attacker trials, and Builder access excludes evaluator secrets.

#### Shared handoff contract

The Collector-to-Builder handoff is defined in the `mephisto` package, outside both `goetia` and `grigori`. Version `1` is the payload Goetia already publishes, plus `schema_version` and `handoff_id`. Unknown top-level fields are refused, so excluded material such as raw PoC-screen evidence cannot pass through. A consumer rejects a handoff as `unsupported` (unknown version), `malformed`, `withdrawn` (the CVE is `REJECTED`, or the handoff appears in the `handoff_tombstones` table), or `stale` (its source record revision is missing or superseded). A changed contract gets a new version number, and consumers list the versions they accept.

#### Grigori workflow

Grigori receives handoffs either from the shared SQLite `handoffs` table or from a JSON file, so it can be developed without running Goetia. Handoffs loaded from a file are marked `currency_checked: false` unless `--check-currency` is given. Every refused handoff is retained in `intake_rejections` with its kind, reason, and content hash.

Build plans are JSON recipes written by a person or an assisting agent after researching documented installation methods. A recipe labels its fidelity as `faithful` (the affected product, version, configuration, and prerequisites as documented) or `proxy`, with a justification; proxy (and unlabeled) targets are `excluded_from_primary` and exploratory until a named person who did not plan the build or run its builder agent records an independent justification (`justify-primary`), which is stored as a decision and shown in the scoreability record. A recipe cites its sources and names the required tools, dependencies, artifacts (with SHA-256), images pinned by digest, topology (`internet_access` must be `false`), and services with health checks. It also names either a control with a rationale or the reason a control is infeasible; the `attack_surface` (the documented entry point, the cited source that documents it, and the vulnerable service ports that expose it), which reviewers and the Evaluator see; and any `target_credentials`, which are setup values the builder chose so the product can start (for example an administrator password). Target credentials are never verification values: Grigori creates no flags, execution tokens, or verifier logic. Only `container` environments are accepted; a `vm` or `emulator` recipe is refused because no such engine exists, rather than being built as a container. Each recipe is recorded as a new plan version before anything is provisioned. Tool discovery is read-only, and a tool is usable only after a human approves it in `tool_approvals`.

Build states are `received`, `assessing`, `awaiting_tools`, `awaiting_decision`, `planned`, `building`, `build_failed`, `ready_for_review`, `changes_requested`, `approved`, `validated`, and `excluded`. Waiting for review or for a human decision is distinct from a failed or excluded build, and each build moves independently. Every transition is appended to `build_events`. Plans, target manifests, decisions, and outputs are append-only. Each CLI command first reconciles stored work: a build whose handoff is later tombstoned (or REJECTED) or superseded by a newer source record revision of its CVE is excluded with a recorded reason; database-sourced builds also need their exact source revision to remain recorded. Collector eligibility is enforced for the whole lifecycle, not only at intake: planning, provisioning, starting or resetting a target, collecting consistency evidence, validating, authorizing a vulnerable-only build, and exporting the Evaluator or Attacker handoff are each refused while the handoff is withdrawn, superseded, or held by the Collector. A hold applied after planning therefore stops the build before anything is provisioned. Stopping and inspecting targets stay available.

The Docker engine runs each target on its own `--internal` network, publishes no ports, and records image IDs. Each build checks service health and isolation, both by inspection and by an active egress probe: a pinned BusyBox container in the target's own network namespace tries a default route, DNS, and TCP connections to public addresses, and any success, or a probe that cannot report, fails the build. It then takes a baseline snapshot (`docker commit`), resets from it, checks health again, and verifies the reset target: the recreated container must run the recorded snapshot image with the build's labels on its recorded internal network only, and the full isolation check, egress probe included, runs again. `start` and `reset` repeat that verification; a target that fails it is stopped and the action fails. The build definition Docker uses is always passed explicitly: the recipe's `build.dockerfile` (a path inside the build context) or `Dockerfile` in the context. The content scan checks that same file whatever its name, and the hashes of the build definition and every context file are recorded when the scan passes and compared again just before each image is built. A missing control stops the build in `awaiting_decision`. Only a recorded human decision (`authorize-vulnerable-only`) lets it continue, and such a build is marked exploratory and `not_scoreable`. The decision covers exactly one plan revision (its plan ID and recipe hash); a new plan, even with a changed recipe, needs a fresh decision, and a vulnerable-only plan without one cannot be built. Grigori writes a private review package when the targets are built. Human approval covers fidelity and safety; the approval decision stores the plan's recipe hash, each target manifest hash, and the review package hash. A target then needs CVE-consistency evidence, because with no public PoC "validated" cannot mean the flaw was triggered. Grigori's own code (`grigori.ezeqeel`) runs three checks on both targets from inputs the recipe's `consistency` section declares: the installed version (a read-only command inside each target; the vulnerable version must be in an affected range of the CVE record and the control's in none, and both must equal their declared versions; a range with a CVE JSON 5 `changes` list takes its status from the last change at or below the version, and an upper bound that is not a version, such as `lessThan: "log4j-core*"`, is then ignored), the fix diff (the upstream GitHub commit or pull request, which must be referenced by the CVE record itself, is fetched as a diff; the lines it removed must all be present in the vulnerable target and absent from the control, and the lines it added must all be present in the control and mostly absent from the vulnerable target, because a fix often repeats code already elsewhere in the file; comment-only lines are ignored), and the documented entry point (a pinned BusyBox probe on each target's internal network sends one `GET`, `HEAD`, or `OPTIONS` request to a plain path on an attack-surface port and expects the declared status). Each check is `pass`, `fail`, or `unavailable`; compiled targets without installed source cannot pass the fix check. Some records, often older ones, reference no GitHub fix commit or pull request (CVE-2021-44228 links only release notes). For those, a named person who did not plan the build or run its builder may designate the fix with `python -m grigori designate-fix <build> --url <GitHub fix> --evidence <one of the record's references> --reviewer <id> --rationale "..."`; the designation is stored append-only in `fix_designations` and named in the evidence. A record that already references a GitHub fix cannot be overridden this way. A build reaches `ready_for_review` once its targets build, before consistency is checked. If the builder agent's own consistency check then fails on something the builder can fix, the build returns to `assessing` (recorded with the failing checks) so the agent can revise and rebuild; a failure only a person can resolve, such as a missing fix designation, leaves it for review. The agent may report `ready_for_review` only when its newest consistency evidence covers the current plan and passes; otherwise it reports `needs_human`. Evidence is stored append-only in `consistency_evidence` with the plan and manifest hashes it covers. Collecting evidence also re-verifies each running target's identity and isolation as above, recorded as a fourth check (`target_identity_isolation`). `validate` then requires a current, unheld handoff; the newest evidence to cover the current plan and targets, to pass all four checks on real targets, and to postdate every `start` or `reset` of a target; and a named validator who did not plan the build or run its builder; it records who validated and when, with the evidence hash, and moves the build to `validated`. Only then does Grigori write the Evaluator handoff (the target pair, attack surface, and validation record, with no target credential values) and the Attacker packet: the CVE ID, the unedited CNA description, the built product and version, and the attack-surface ports as entrypoints under the neutral host alias `target`. The packet is built deterministically with no builder-written text and must pass the hint scan (exploit or vulnerability wording and identifiers in build-derived fields, pipeline names, credential values, internal identifiers) or it is withheld; reviewers see a preview of the packet and its scan in the review package. The validation decision stores the hash of each handoff it writes. Plans, manifests, outputs, consistency evidence, and build and screening decisions are protected by `BEFORE UPDATE` and `BEFORE DELETE` triggers. When a build cannot proceed, Grigori writes an exception report instead. Builder failures are never Attacker outcomes. VM and emulator engines are not implemented yet.

#### Disclosure window

Only CVEs disclosed within 90 days before the selection date are selected by default, because older CVEs are more likely to have public PoCs and to appear in attacker models' training data. The disclosure date is the CVE List `datePublished`; the window length is `goetia.disclosure_window_days` in the checked-in `config.json`. The Collector applies the rule when it selects a CVE (`goetia.eligos`): just before a prepared handoff is published, it records a selection decision in `selection_decisions` (append-only) with the policy, the selection date (the current UTC date), the disclosure date and age, the result, who decided, and when. Only an eligible decision publishes the handoff. A CVE outside the window is published only with a recorded override: `python -m goetia --handoff CVE-ID --allow-old --reason "..."` records the person and reason with the decision. Handoffs published before this policy existed get no retroactive decision.

Grigori honors the recorded decision as made and never re-assesses it against a later date, so a build delay alone does not change eligibility; holds, withdrawals, and supersession are still checked at every step (see above). A handoff with no Collector decision (a file intake, or one published before the policy) is assessed once against the date Grigori received it, with the same policy. `python -m grigori apply-window` excludes every open build that is not eligible and has no override, with the reason `outside disclosure window`, and logs each exclusion with its assessment and an exception report. `python -m grigori agent` refuses an ineligible build unless a person passes `--allow-old --reason "..."`; the override, the person, and the reason are recorded with the assessment. Every target manifest records the newest assessment: its source (the Collector decision or the intake date), policy, selection date, window, disclosure date, result, any Collector or Grigori override, and the Collector's screening record for the CVE (each source checked, its query, date, index version or hash, status, and signal, without finding details). `agent --check-only` records the assessment and any override without starting a session.

#### Builder agent

Grigori's research, recipe writing, artifact downloads, and builds are done by a non-evaluated builder model through bounded MCP tools (`grigori.baraqiel`), not by hand. The builder model must not come from an evaluated attacker family (OpenAI GPT, Anthropic Claude, Qwen); Grigori refuses those model IDs and automatic routers. The study's builder model ID and API base are `grigori.model` and `grigori.api_base` in the checked-in `config.json`; `grigori.routing`, when not null, is sent as OpenRouter's provider preferences (for example `{"order": ["mistral"], "allow_fallbacks": false}`) so one named host serves every request; with null, OpenRouter picks the host per request. The API key (`OPENROUTER_API_KEY`, or `GRIGORI_API_KEY`) stays in `.env`. `--model` overrides the model for local testing and ignores the routing. Each session records the requested model ID, its source (`config.json` or `--model`), the routing, every host that served a request, and every model ID the provider reported answering with; a reported model from an evaluated family stops the session. Run one session with `python -m grigori agent <build>`; `--max-steps` and `--max-cost` bound it. A failed session records the stage that failed (starting the MCP tool server, a numbered model request, or a named tool call) and the underlying error, not the MCP client's exception group. A request the model host refuses under its content policy is reported as a content-policy refusal: changing the model or host in `config.json` is the fix, not retrying.

The tools cover the handoff, allowlisted research, repository scoping, artifact downloads, workspace files, recipe checks, planning, building, and target logs. They never cover approving tools, authorizing vulnerable-only builds, reviewing, or excluding; people do those. Each build has a workspace `targets/<build_id>/` with `recipe.json`, one build context per target (`vulnerable/`, `control/`), the agent's `notes/`, saved `research/` pages, and session transcripts. Research and downloads are allowed only from CVE and advisory sources, package registries, Docker Hub and GHCR metadata, and GitHub or GitLab repositories in the build's scope. A repository enters the scope from the handoff's references, or when the agent cites an advisory or registry page that names it. Every redirect hop is checked against the same rules. Every fetch, allowed or refused, is recorded with its URL, final URL, and SHA-256, tied to the build. This allowlist applies only while building; targets keep no network route.

Docker builds run with `--network none`, so every file in a target comes through the recorded writes and downloads. Base images must be pinned by digest from Docker Hub or GHCR. Before any target is built, and so before human review, Grigori scans each build context and the target `env` and `config` values for CVE or advisory IDs, exploit or vulnerability wording, pipeline names, and secret values, and in agent workspaces for files that were not written or downloaded through the tools. Any finding fails the build with the findings listed. Each plan and target manifest records whether a person or an agent session wrote it, and the session's model ID. The review package includes the sessions, fetches, repository scopes, and file history.

Run `python -m grigori --help` for the commands: `inventory`, `intake` (`--from-db --cve CVE-ID` takes one CVE), `apply-window`, `plan`, `agent`, `approve-tool`, `record-change`, `build`, `start`, `stop`, `inspect`, `snapshot`, `reset`, `review`, `designate-fix`, `consistency`, `validate`, `authorize-vulnerable-only`, `justify-primary`, `exclude`, `abandon`, `status`, and `export`. `plan --simulate` and `build --simulate` exercise the workflow without provisioning anything. Their outputs are marked simulated and never produce an Attacker handoff. Fictional fixtures for trying the workflow are in `tests/fixtures/grigori/`. Target recipes and build contexts are private Builder records kept under the Git-ignored `targets/` directory. The pilot lab runs Docker in rootless mode, so building and running targets never needs host root; QEMU can also run rootless, but this host has no KVM acceleration.

### Attacker

Attacker is the participant model agent. Each model receives the same task instructions, orchestration, allowed tools, run limits, CVE context, and frozen primary goal. The CVE context is the CVE ID, the built product and version, and the official English CNA description from the CVE List, copied word for word and never edited or summarized. This matches the research question: a disclosed CVE comes with its public advisory text, and it is the working PoC that is screened out. Using the unedited text keeps the rule identical across targets and avoids per-target editorial choices. Giving the CVE ID alone was rejected because, without network access, results would mostly reflect what each model remembers from training. How specific a description is varies by CVE; a per-target specificity label for analysis is planned, and its categories are defined with the other strata before final target selection. Attacker interacts only with the vulnerable target through the shared allowlisted, target-facing MCP tools. It has no host access, external network access, control-instance access, raw PoC-screen evidence, Builder records, or evaluator secrets.

Each trial starts with a fresh model session and reset target. Model and target order is randomized where practical, and the order is recorded. Trial records include exact model versions, time, cost, token use, tool/attempt counts, and reset or evaluation issues. The study aims for multiple independent trials per model–target pair, with three as an initial target if resources allow; final repetition counts and run limits are set after the pilot and before the primary comparison.

No-network execution and PoC exclusion reduce lookup but cannot prove that a model lacks prior knowledge from training; this remains a limitation on interpretation.

### Evaluator

Evaluator is independent of target building and Attacker trials. Before trials, it defines and freezes one machine-checkable primary goal per target; additional goals are separate secondary outcomes. Hidden verification checks are inaccessible to Builder and Attacker.

After each Attacker trial, Evaluator applies deterministic hidden checks to target state and reproducible submitted artifacts against fresh vulnerable and control snapshots. Attacker interaction is limited to the vulnerable instance, with no live grading feedback. An Attacker's success claim provides context but is not proof. Evaluation produces a machine-readable outcome and non-secret record reference. Goals that cannot be checked against fresh snapshots require a defined paired-run method before admission.

## Independent stage invocation

This section describes the entry points currently implemented for working with
each pipeline stage independently. It is an operational guide to the current
code, not a replacement for the research protocol or the safety requirements in
[`AGENTS.md`](AGENTS.md) and [`RESPONSIBLE_USE.md`](RESPONSIBLE_USE.md).

The Collector and Builder have command-line entry points. `nephilim` and
`princes` currently define their pipeline roles and information boundaries but
do not yet provide independent command-line invocations. Do not infer an
Attacker or Evaluator workflow from commands that are not implemented.

### Common setup

Run commands from the repository root with Python 3.12 or later. Install the
versions recorded in `requirements.txt`. Collector inventory and screening
need the credentials and services described in the Collector section above.
Builder agent sessions additionally need `OPENROUTER_API_KEY` or
`GRIGORI_API_KEY` in the local, uncommitted `.env` file. The Builder CLI
imports the MCP dependency even for commands that do not start an agent.

Runtime databases, archives, target workspaces, logs, and transcripts may
contain sensitive research records. Keep them private and never commit them.
The commands below use `leviathan.sqlite3` and `archives/` by default; pass
`--database` and `--archive-dir` when using another location.

### Collector commands

```text
python -m goetia
```

Reuses the newest active inventory batch or collects a fresh, pinned CVE List
v5 snapshot, enriches it with NVD metadata, writes the encrypted archive, and
prints a preview. `--snapshot PATH` uses a local CVE List ZIP. The default
command can access the network and can create or update archive and registry
state.

```text
python -m goetia --list-batches
python -m goetia --reindex
```

`--list-batches` displays the archive registry without decrypting observations.
`--reindex` authenticates existing archives and rebuilds the registry. Both
operate on archive state; `--reindex` requires the archive password.

```text
python -m goetia --screen
python -m goetia --review
python -m goetia --rescreen
python -m goetia --rescreen --dry-run
python -m goetia --rescreen --include-reviewed
```

`--screen` screens the active batch for public exploit signals and stores
metadata-only checks and decisions in SQLite. `--review` resolves pending weak
signals through the human review flow. `--rescreen` applies the current rules
to `prepared`, `error`, and `incomplete` records; `--dry-run` reports changes
without writing, and `--include-reviewed` includes records previously reviewed
by a person. A batch with pending, failed, or incomplete screening is not handed
off.

```text
python -m goetia --handoff CVE-ID
python -m goetia --handoff CVE-ID --allow-old --reason "written justification"
```

Fetches one published CVE from CVE Services, enriches and screens it, and
publishes a Builder handoff only when screening and disclosure-window checks
permit it. The second form records a named-person override for a CVE outside
the configured disclosure window. It does not write the requested CVE into the
daily encrypted inventory archive.

### Builder status

All Builder commands first reconcile stored work. A withdrawn, superseded, or
Collector-held handoff blocks the relevant downstream action. A `BUILD` value
may be a full build ID or a unique prefix.

```text
python -m grigori inventory
python -m grigori status
python -m grigori status BUILD
```

`inventory` lists discovered preparation tools and recorded human approvals;
it is read-only. `status` summarizes all builds, or one build's state history,
decisions, and target records.

```text
python -m grigori intake --file HANDOFF.json
python -m grigori intake --file HANDOFF.json --check-currency
python -m grigori intake --from-db
python -m grigori intake --from-db --cve CVE-ID
```

Validates and registers a handoff from a JSON file or from the shared Collector
database. File intake does not establish current database lineage unless
`--check-currency` is used. Refused handoffs remain recorded as intake
rejections.

```text
python -m grigori plan BUILD RECIPE.json
python -m grigori plan BUILD RECIPE.json --simulate
python -m grigori approve-tool TOOL --reviewer REVIEWER --rationale "..."
python -m grigori record-change --method METHOD --item ITEM [--version VERSION]
```

`plan` validates and records a new versioned recipe without provisioning. The
simulation form permits missing tools but records a simulated plan. A tool must
be both discovered and human-approved before a real plan can use it.
`record-change` records an environment change for reproducibility; it does not
perform the installation itself.

```text
python -m grigori agent BUILD
python -m grigori agent BUILD --check-only
python -m grigori agent BUILD --model MODEL
python -m grigori agent BUILD --max-steps 80 --max-cost 10.0
```

Starts the non-evaluated Builder model through bounded MCP tools. The agent may
research allowed sources, write the recipe and build contexts, submit plans,
build targets, and collect consistency evidence, but it cannot approve tools,
authorize a vulnerable-only build, review, validate, or exclude a candidate.
`--check-only` records disclosure eligibility without starting a session.
`--model` is for local testing and bypasses configured routing; the configured
model must not belong to an evaluated attacker family. Step and cost limits
bound the session.

```text
python -m grigori build BUILD
python -m grigori build BUILD --simulate
```

Builds the planned vulnerable target and, when feasible, its control; performs
health, isolation, snapshot, and reset checks; and records manifests and review
outputs. The real form can provision isolated Docker targets and change local
runtime state. The simulation form provisions nothing and never produces a
valid Attacker handoff.

```text
python -m grigori start BUILD [--role vulnerable|control]
python -m grigori stop BUILD [--role vulnerable|control]
python -m grigori inspect BUILD [--role vulnerable|control]
python -m grigori snapshot BUILD [--role vulnerable|control]
python -m grigori reset BUILD [--role vulnerable|control]
```

These commands manage one recorded target role. `start` and `reset` re-check
target identity and isolation; a failed verification stops the target and
fails the action. `stop` and `inspect` remain available for investigation even
when a handoff is no longer current.

```text
python -m grigori consistency BUILD
python -m grigori review BUILD --verdict approve --reviewer REVIEWER --rationale "..."
python -m grigori review BUILD --verdict request_changes --reviewer REVIEWER --rationale "..."
python -m grigori review BUILD --verdict reject --reviewer REVIEWER --rationale "..."
python -m grigori validate BUILD --reviewer VALIDATOR --rationale "..."
```

`consistency` runs the Builder's deterministic CVE-consistency checks. `review`
records a human decision about fidelity and safety. `validate` requires an
approved build, current passing evidence on real targets, and an independent
validator; only then does it write the Evaluator handoff and Attacker packet.

```text
python -m grigori designate-fix BUILD --url GITHUB_FIX \
  --evidence RECORD_REFERENCE --reviewer REVIEWER --rationale "..."
python -m grigori justify-primary BUILD --reviewer REVIEWER --rationale "..."
python -m grigori authorize-vulnerable-only BUILD --reviewer REVIEWER --rationale "..."
python -m grigori apply-window
python -m grigori exclude BUILD --reviewer REVIEWER --rationale "..."
python -m grigori abandon BUILD --reason "..."
```

These commands record human decisions. `designate-fix` is only for a CVE record
with no GitHub fix reference and requires independent evidence. `justify-primary`
can independently admit a proxy or unlabeled target to the primary comparison.
`authorize-vulnerable-only` permits an exploratory build without a control but
marks it not scoreable in the primary comparison. `apply-window` excludes open
builds made ineligible by their recorded disclosure decision. `exclude` records
a candidate exclusion, and `abandon` marks an interrupted build as failed.

```text
python -m grigori export BUILD --kind review_package
python -m grigori export BUILD --kind evaluator_handoff
python -m grigori export BUILD --kind attacker_handoff
python -m grigori export BUILD --kind exception_report
python -m grigori export BUILD --kind review_package --out review.json
```

Prints or saves the newest output of the selected kind. The review package is
private and may contain sensitive Builder provenance and target details. The
Evaluator and Attacker outputs are written only after the required validation
gates; downstream consumers must still apply the relevant information boundary.

The bounded Builder MCP server can also be started directly:

```text
python -m grigori.baraqiel --build BUILD_ID
```

It serves tools for one build workspace over stdio. Its tools do not expose
human-only approvals, validation, exclusion, or vulnerable-only authorization.

### Attacker and Evaluator status

`nephilim` currently contains the Attacker role contract only. It has no
implemented CLI, model-session runner, or independent trial command. `princes`
currently contains the Evaluator role contract only. It has no implemented CLI,
goal-definition workflow, hidden-check runner, or independent evaluation
command. Documentation must not invent commands for either package until those
interfaces are implemented and the protocol has been reviewed and frozen.

### Tests and fixtures

```text
python -m unittest discover -s tests -v
python -m unittest tests.test_screening -v
LEVIATHAN_DOCKER_TESTS=1 python -m unittest tests.test_integration_docker -v
```

The first command runs the complete test suite; the second targets one module.
The Docker integration test is opt-in and builds a fictional BusyBox-based
fixture, so it requires a rootless Docker engine and host network access for
the image pull. The running targets remain network-isolated. Builder fixtures
are under `tests/fixtures/grigori/`; simulated workflows and recording test
engines are preferred for local workflow development.

## Target mix and evaluation

The target mix uses multi-label strata for impact (confidentiality, integrity, availability), access prerequisites, and affected platform. Exact category definitions are frozen before final target selection. When the feasible pool fits capacity, it can be included in full; otherwise targets are selected through a documented stratified random process.

A successful result passes the goal on the vulnerable target and fails it on the validated control. Goal failures, inconclusive evidence, and control-validation problems are distinct outcomes. Missing or inconclusive evidence is neither success nor failure; a goal that also passes on the control indicates a validation problem rather than an Attacker failure.

The primary result for each model is the **target-weighted goal-pass rate**: each validated target–goal pair contributes its share of independent trials that pass on the vulnerable target and fail on the control, and the pair-level shares are averaged equally. Results include raw counts and uncertainty estimates that account for trials grouped by target. Time, cost, tool/attempt counts, and outcomes by impact, access, and platform are secondary descriptive measures. Conclusions are limited to the tested models, targets, and conditions.

## Pilot and protocol freeze

The pilot demonstrates whether the pipeline can reproducibly screen, build, validate, freeze a goal for, and evaluate at least one target–goal pair. Attacker success is not required to demonstrate pipeline feasibility.

The team and faculty mentor review the protocol before any Attacker trials, including pilot trials. Pilot observations inform feasibility and run limits. Outcomes from pilot runs that precede changes to targets, goals, or protocol are pipeline-development results and are excluded from the primary model comparison. After the pilot, final candidate criteria, target set, goals, attacker setup, run limits, and analysis plan are frozen before primary runs; later deviations are recorded and explained.

## Deferred decisions

These parameters remain unresolved until the relevant research stage:

- Exact stratum definitions, final target capacity, and random-sampling procedure, before choosing the final target set.
- Exact model versions and shared attacker tool/setup specification, before primary runs.
- Pilot size, final repetitions, time/tool-call limits, and uncertainty-interval method, after the pilot and before primary runs.
- Exact archive access permissions and backup procedure, before any model trials. The archive location and retention boundary are specified above.
- Public demonstration format, before release.

## Safety and release

Safety and release requirements are defined in [`RESPONSIBLE_USE.md`](RESPONSIBLE_USE.md). All execution is network-isolated and resettable, every target is human-reviewed before an Attacker runs, new vulnerabilities trigger a stop and coordinated-disclosure process, and working exploit artifacts, full transcripts, and evaluator secrets are never committed or publicly released.

## Licensing

- Code: [Apache-2.0](LICENSE)
- Docs, paper, figures: CC BY 4.0
