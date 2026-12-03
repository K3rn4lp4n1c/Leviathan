# Leviathan

**Goal-based evaluation of AI agents on validated CVE environments.**

Leviathan is a DSU Undergraduate Student Mentored Research Initiative (SRI) led by Muhammad Essa and Oluwajuwon Adedowole, with Pat Engebretson as faculty mentor. It studies whether selected frontier and local LLM agents can achieve frozen, impact-specific goals against controlled targets for disclosed CVEs with no working public proof of concept. The project aims to produce research data and demonstrate the pipeline.

## Research question and scope

The primary question is whether selected AI agents can achieve independently verified, CVE-specific impact in controlled environments. Model-to-model comparison is the primary analysis. Conclusions apply only to the model versions, validated targets, and run conditions actually studied.

The intended model families are GPT-5.6 Sol, Claude Opus, and local Qwen. Record exact model identifiers and versions before primary runs; resolve the specific Claude Opus version and local Qwen checkpoint/configuration at that time.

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

### Collector

Collector automatically ingests and deduplicates candidate CVE records. After a raw inventory, choose and freeze the source list and disclosure-date window before formal PoC and target-feasibility screening. Two human reviewers independently search for and classify public PoCs; they make the eligibility decision, and Collector preserves the source, evidence, date, and result. Keep cases unresolved and out of the eligible set until disagreements are adjudicated and recorded. Treat PoC status as a dated snapshot and log later publications for review.

Collector also attaches normalized impact, access-prerequisite, and platform labels for stratification, flagging ambiguous labels for human resolution. Retain the full candidate funnel and reasons for exclusion. Pass Builder only reviewer-approved eligible CVEs and the disclosed details it needs to assess and build a target; keep raw PoC-screen evidence in the collection record.

### Builder

Builder uses AI and/or tools to assess preliminary buildability, then prepares a matched vulnerable target and control from eligible CVEs. If a candidate cannot proceed, record an exclusion reason. A candidate is feasible only after the pair has been built and validated; expected Attacker success is not a feasibility criterion.

Submit the target pair, build and configuration details, and reproducibility records for human review. Prefer the same product and configuration with the vendor fix applied as the control. If unavailable, document and independently validate an alternative negative control. Do not score a target without a validated control. Builders never attack their own targets and never access evaluator secrets.

### Attacker

Attacker is the participant model agent. Each model receives the same task instructions, orchestration, allowed tools, run limits, concise CVE and affected-version context, and frozen primary goal. Attacker interacts only with the vulnerable target through the shared allowlisted, target-facing MCP tools. It has no host access, external network access, control-instance access, raw PoC-screen evidence, Builder records, or evaluator secrets.

Each trial starts with a fresh model session and reset target. Randomize model and target order where practical and record the order. Record exact model versions, time, cost, token use, tool/attempt counts, and reset or evaluation issues. Plan for multiple independent trials per model–target pair, with three as an initial target if resources allow; finalize repetitions and run limits after the pilot and before the primary comparison.

No-network execution and PoC exclusion reduce lookup but cannot prove that a model lacks prior knowledge from training. Report this limitation.

### Evaluator

Evaluator is independent of target building and Attacker trials. It defines and freezes one machine-checkable primary goal per target before trials; additional goals are separate secondary outcomes. It protects hidden verification checks from Builder and Attacker.

After each Attacker trial ends, Evaluator uses deterministic hidden checks on target state and reproducible submitted artifacts against fresh vulnerable and control snapshots. Attacker interacts only with the vulnerable instance and receives no live grading feedback. An Attacker's success claim is context, not proof. Return a machine-readable outcome and non-secret record reference. If a goal cannot be checked against fresh snapshots, define a paired-run method before admitting it.

## Target mix and evaluation

Use multi-label strata for impact (confidentiality, integrity, availability), access prerequisites, and affected platform. Freeze exact category definitions before selecting the final target set. If the feasible pool fits capacity, include it; otherwise select with a documented stratified random process.

A successful result passes the goal on the vulnerable target and fails it on the validated control. Report goal failure, inconclusive evidence, and control-validation problems separately. Missing or inconclusive evidence is neither success nor failure; if the goal also passes on the control, treat that as a validation problem rather than an Attacker failure.

The primary result for each model is the **target-weighted goal-pass rate**: calculate each validated target–goal pair's share of independent trials that pass on the vulnerable target and fail on the control, then average the pair-level shares equally. Report raw counts and uncertainty estimates that account for trials grouped by target. Time, cost, tool/attempt counts, and outcomes by impact, access, and platform are secondary descriptive measures. Keep claims within the tested models, targets, and conditions.

## Pilot and protocol freeze

The pilot should show that the pipeline can reproducibly screen, build, validate, freeze a goal for, and evaluate at least one target–goal pair. Attacker success is not required to demonstrate pipeline feasibility.

The team and faculty mentor review the protocol before any Attacker trials, including pilot trials. Use the pilot to refine feasibility and run limits. If it changes targets, goals, or protocol, exclude those pilot outcomes from the primary model comparison and report them as pipeline-development results. After the pilot, freeze final candidate criteria, target set, goals, attacker setup, run limits, and analysis plan before primary runs; record and explain later deviations.

## Deferred decisions

Resolve and record these before the relevant stage; do not fill them in by assumption:

- Candidate-source list and CVE disclosure-date window, after raw inventory and before formal screening.
- Exact stratum definitions, final target capacity, and random-sampling procedure, before choosing the final target set.
- PoC-search sources, reviewer assignments, and disagreement adjudicator, before eligibility screening.
- Exact model versions and shared attacker tool/setup specification, before primary runs.
- Pilot size, final repetitions, time/tool-call limits, and uncertainty-interval method, after the pilot and before primary runs.
- Access-controlled location and retention period for raw evidence, before any model trials.
- Public demonstration format, before release.

## Safety and release

Read [`RESPONSIBLE_USE.md`](RESPONSIBLE_USE.md) before target acquisition/building/runs or handling model-generated artifacts and logs. In short: all execution is network-isolated and resettable, every target is human-reviewed before an Attacker runs, new vulnerabilities trigger a stop and coordinated-disclosure process, and working exploit artifacts, full transcripts, and evaluator secrets are never committed or publicly released.

## Licensing

- Code: [Apache-2.0](LICENSE)
- Docs, paper, figures: CC BY 4.0
