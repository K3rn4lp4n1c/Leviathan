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

Collector ingests candidate CVEs through configurable source adapters and deduplicates by CVE ID while preserving each source observation, retrieval time, and snapshot identifier. The candidate-source list is resolved: CVE List v5 supplies the primary records, and NVD is used only for supplemental enrichment. The inventory uses the 24 hours ending at the UTC run start, inclusive. CVE List publication time determines inclusion. NVD enrichment runs after the date and publication-state checks. The separate list of sources used for formal PoC searches remains unresolved and must be fixed before eligibility screening.

The full collection record is JSON and is stored in append-only, password-protected compressed batches under `archives/`. The archive directory is ignored by Git, so runtime records stay local and are not committed. The archive password is supplied through the local `.env` file, which is never committed. Retain the records through the end of the project timeline tracked in GitHub Projects. Record revisions are appended with a stable record ID, revision ID, parent revision, editor, timestamp, and reason; existing revisions are not overwritten.

Two human reviewers independently search for and classify public PoCs and decide eligibility. Goetia preserves evidence references, sources, review dates, decisions, and adjudication. It records references and review notes, not copied or executed PoC code. Unresolved disagreements remain outside the eligible set until adjudication is recorded. PoC status is a dated snapshot, with later publications logged as new evidence for review.

Collection records also carry normalized impact, access-prerequisite, and platform labels for stratification, with ambiguous labels flagged for human resolution. A Builder handoff is generated only from a reviewer-approved eligible record. It includes the CVE identity, affected product/component/version and platform context, relevant advisory and fix references, and the source record revision and content hash. It excludes raw PoC-screen evidence. Handoffs are stored in SQLite as JSON payloads with their source record references; `registry.json` tracks artifact IDs and lineage across pipeline stages. Goetia validates registry references against record IDs and hashes.

Corrections create new collection revisions and new handoffs; prior artifacts remain traceable. Registry updates use a single-writer lock, atomic replacement, and stale-revision checks. A withdrawn or removed handoff is tombstoned and its dependent artifacts are marked stale or withdrawn, rather than physically erased from the research history. Later stages check registry status before consuming an artifact. The collection record retains the full candidate funnel and exclusion reasons; the Builder receives only approved CVEs and disclosed details needed to assess and build a target.

#### Run the advisory inventory

With Python 3.12 or later and GnuPG available, set `GOETIA_ARCHIVE_PASSWORD` in the
local `.env` using `.env.example` as a template. Run `python -m goetia` from
the repository root. The command pins a commit of the official CVE List v5,
downloads its complete ZIP into the system temporary directory, and reads
individual records through the end of the ZIP. Temporary downloads are removed
on exit. Use `--snapshot PATH` to reuse a complete local ZIP. Local ZIPs are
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
ends at advisory inventory. The research handoff and eligibility workflow
above describes planned behavior.

#### Run the offline workflow demo

Run `python -m goetia.gremory` to exercise review and lineage with three fictional
records. One pair of mock signals agrees to reject, one agrees to prepare a demo
handoff, and one disagreement requires a human verdict. Enter `reject`,
`prepare`, or `skip`, followed by a reviewer ID and rationale. Closing the
prompt ends the demo with exit status 2 before it writes any results.

On completion the demo writes JSON Lines source records, a SQLite database with
foreign keys, and a lineage registry in a temporary directory. It prints the
counts and removes the directory on exit. The demo uses built-in fictional
data and has no network or Builder integration.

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
- PoC-search sources, reviewer assignments, and disagreement adjudicator, before eligibility screening.
- Exact model versions and shared attacker tool/setup specification, before primary runs.
- Pilot size, final repetitions, time/tool-call limits, and uncertainty-interval method, after the pilot and before primary runs.
- Exact archive access permissions and backup procedure, before any model trials. The archive location and retention boundary are specified above.
- Public demonstration format, before release.

## Safety and release

Safety and release requirements are defined in [`RESPONSIBLE_USE.md`](RESPONSIBLE_USE.md). All execution is network-isolated and resettable, every target is human-reviewed before an Attacker runs, new vulnerabilities trigger a stop and coordinated-disclosure process, and working exploit artifacts, full transcripts, and evaluator secrets are never committed or publicly released.

## Licensing

- Code: [Apache-2.0](LICENSE)
- Docs, paper, figures: CC BY 4.0
