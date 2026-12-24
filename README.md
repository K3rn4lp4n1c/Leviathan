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

Collector ingests candidate CVEs through configurable source adapters and deduplicates by CVE ID while preserving each source observation, retrieval time, and snapshot identifier. The candidate-source list is resolved: CVE List v5 supplies the primary records, and NVD is used only for supplemental enrichment. The inventory uses the 24 hours ending at the UTC run start, inclusive. CVE List publication time determines inclusion. NVD enrichment runs after the date and publication-state checks. The newest completed batch remains reusable for seven days; when that cache expires, the next run downloads a fresh pinned snapshot. This cache duration is an operational choice tracked for later review. Live PoC screening uses Exploit-DB and Metasploit metadata.

The full collection record is JSON and is stored in append-only, password-protected compressed batches under `archives/`. The archive directory is ignored by Git, so runtime records stay local and are not committed. The archive password is supplied through the local `.env` file, which is never committed. Retain the records through the end of the project timeline tracked in GitHub Projects. Record revisions are appended with a stable record ID, revision ID, parent revision, editor, timestamp, and reason; existing revisions are not overwritten.

Goetia screens source metadata from Exploit-DB and Metasploit without downloading exploit or module code. A verified Exploit-DB match is a CVE-linked entry whose source metadata marks it verified. A Metasploit match is an exact CVE reference on an exploit module ranked Good, Great, or Excellent. The live Metasploit metadata feed represents those ranks numerically and lists references as strings, which Goetia accepts and validates. Both positive signals reject automatically. Both negative signals prepare a Builder handoff. A split signal pauses the run for one CLI reviewer to choose reject, prepare, or skip. Goetia preserves metadata references, review dates, decisions, and rationale. Each transient metadata-feed read is attempted three times total (two retries); malformed, oversized, or persistently unavailable feeds become durable per-source SQLite error rows and are never treated as negative results. Unexpected feed shapes fail closed instead of appearing to be no-match feeds.

Collection records also carry normalized impact, access-prerequisite, and platform labels for stratification, with ambiguous labels flagged for human resolution. A Builder handoff is generated only from a reviewer-approved eligible record. It includes the CVE identity, affected product/component/version and platform context, relevant advisory and fix references, and the source record revision and content hash. It excludes raw PoC-screen evidence. Handoffs are stored in SQLite as JSON payloads with their source record references; `registry.json` tracks artifact IDs and lineage across pipeline stages. Goetia validates registry references against record IDs and hashes. A changed CVE content hash creates a new source-record revision, and screening results and handoffs retain that revision link. Handoff publication is batch-wide: if any item is pending review or has a source error, no item in that batch is published. Re-screening preserves completed decisions and review history; only errored checks are retried.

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
active batch and persist results in SQLite. A split signal leaves the run
pending. Use `python -m goetia --review` to resolve pending items. The CLI
prints counts of rejected, prepared, skipped, pending, and source-error items,
including unresolved rows already present from an earlier screen run. Existing
databases are migrated when the screening CLI starts. The screening stores
metadata and references, never PoC or module code.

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

### Attacker

Attacker is the participant model agent. Each model receives the same task instructions, orchestration, allowed tools, run limits, concise CVE and affected-version context, and frozen primary goal. Attacker interacts only with the vulnerable target through the shared allowlisted, target-facing MCP tools. It has no host access, external network access, control-instance access, raw PoC-screen evidence, Builder records, or evaluator secrets.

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
Attacker or Evaluator workflow from the commands below.

### Common setup

Run commands from the repository root with Python 3.12 or later. Install the
versions recorded in `requirements.txt`; the Builder CLI imports the MCP
dependency even for read-only commands. Collector inventory and screening need
the credentials and services described in the Collector section above. Builder
agent sessions additionally need `OPENROUTER_API_KEY` or `GRIGORI_API_KEY` in
the local, uncommitted `.env` file.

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

### Builder commands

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
