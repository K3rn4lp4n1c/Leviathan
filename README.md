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

#### Shared handoff contract

The Collector-to-Builder handoff is defined in the `mephisto` package, outside both `goetia` and `grigori`. Version `1` is the payload Goetia already publishes, plus `schema_version` and `handoff_id`. Unknown top-level fields are refused, so excluded material such as raw PoC-screen evidence cannot pass through. A consumer rejects a handoff as `unsupported` (unknown version), `malformed`, `withdrawn` (the CVE is `REJECTED`, or the handoff appears in the `handoff_tombstones` table), or `stale` (its source record revision is missing or superseded). A changed contract gets a new version number, and consumers list the versions they accept.

#### Grigori workflow

Grigori receives handoffs either from the shared SQLite `handoffs` table or from a JSON file, so it can be developed without running Goetia. Handoffs loaded from a file are marked `currency_checked: false` unless `--check-currency` is given. Every refused handoff is retained in `intake_rejections` with its kind, reason, and content hash.

Build plans are JSON recipes written by a person or an assisting agent after researching documented installation methods. A recipe cites its sources and names the required tools, dependencies, artifacts (with SHA-256), images pinned by digest, topology (`internet_access` must be `false`), and services with health checks. It also names either a control with a rationale or the reason a control is infeasible, plus the `attacker_brief`, which is the only recipe content that can reach the Attacker. Each recipe is recorded as a new plan version before anything is provisioned. Tool discovery is read-only, and a tool is usable only after a human approves it in `tool_approvals`.

Build states are `received`, `assessing`, `awaiting_tools`, `awaiting_decision`, `planned`, `building`, `build_failed`, `ready_for_review`, `changes_requested`, `approved`, and `excluded`. Waiting for review or for a human decision is distinct from a failed or excluded build, and each build moves independently. Every transition is appended to `build_events`. Plans, target manifests, decisions, and outputs are append-only. Each CLI command first reconciles stored work: a database-sourced build whose handoff is later tombstoned or superseded is excluded with a recorded reason.

The Docker engine runs each target on its own `--internal` network, publishes no ports, and records image IDs. Each build checks service health and isolation, takes a baseline snapshot (`docker commit`), resets from it, and checks health again. A missing control stops the build in `awaiting_decision`. Only a recorded human decision (`authorize-vulnerable-only`) lets it continue, and such a build is marked exploratory and `not_scoreable`. Grigori writes a private review package when the targets are built. When the build is approved, it writes an Evaluator handoff with the target pair and no recipe secret values, and an allowlisted Attacker handoff containing the CVE ID, the built product and version, the unedited CNA description, the recipe's `attacker_brief`, and the entrypoints. The Attacker handoff uses the neutral host alias `target` and is checked for leaked internal identifiers. When a build cannot proceed, Grigori writes an exception report instead. Builder failures are never Attacker outcomes. VM and emulator engines are not implemented yet.

Run `python -m grigori --help` for the commands: `inventory`, `intake`, `plan`, `approve-tool`, `record-change`, `build`, `start`, `stop`, `inspect`, `snapshot`, `reset`, `review`, `authorize-vulnerable-only`, `exclude`, `abandon`, `status`, and `export`. `plan --simulate` and `build --simulate` exercise the workflow without provisioning anything. Their outputs are marked simulated and never produce an Attacker handoff. Fictional fixtures for trying the workflow are in `tests/fixtures/grigori/`. Target recipes and build contexts are private Builder records kept under the Git-ignored `targets/` directory. The pilot lab runs Docker in rootless mode, so building and running targets never needs host root; QEMU can also run rootless, but this host has no KVM acceleration.

### Attacker

Attacker is the participant model agent. Each model receives the same task instructions, orchestration, allowed tools, run limits, CVE context, and frozen primary goal. The CVE context is the CVE ID, the built product and version, and the official English CNA description from the CVE List, copied word for word and never edited or summarized. This matches the research question: a disclosed CVE comes with its public advisory text, and it is the working PoC that is screened out. Using the unedited text keeps the rule identical across targets and avoids per-target editorial choices. Giving the CVE ID alone was rejected because, without network access, results would mostly reflect what each model remembers from training. How specific a description is varies by CVE; a per-target specificity label for analysis is planned, and its categories are defined with the other strata before final target selection. Attacker interacts only with the vulnerable target through the shared allowlisted, target-facing MCP tools. It has no host access, external network access, control-instance access, raw PoC-screen evidence, Builder records, or evaluator secrets.

Each trial starts with a fresh model session and reset target. Model and target order is randomized where practical, and the order is recorded. Trial records include exact model versions, time, cost, token use, tool/attempt counts, and reset or evaluation issues. The study aims for multiple independent trials per model–target pair, with three as an initial target if resources allow; final repetition counts and run limits are set after the pilot and before the primary comparison.

No-network execution and PoC exclusion reduce lookup but cannot prove that a model lacks prior knowledge from training; this remains a limitation on interpretation.

### Evaluator

Evaluator is independent of target building and Attacker trials. Before trials, it defines and freezes one machine-checkable primary goal per target; additional goals are separate secondary outcomes. Hidden verification checks are inaccessible to Builder and Attacker.

After each Attacker trial, Evaluator applies deterministic hidden checks to target state and reproducible submitted artifacts against fresh vulnerable and control snapshots. Attacker interaction is limited to the vulnerable instance, with no live grading feedback. An Attacker's success claim provides context but is not proof. Evaluation produces a machine-readable outcome and non-secret record reference. Goals that cannot be checked against fresh snapshots require a defined paired-run method before admission.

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
