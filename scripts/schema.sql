PRAGMA foreign_keys = ON;

BEGIN;

CREATE TABLE IF NOT EXISTS source_records (
    record_id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision > 0),
    sha256 TEXT NOT NULL,
    record_json TEXT,
    PRIMARY KEY (record_id, revision),
    UNIQUE (record_id, revision, sha256)
);

CREATE TABLE IF NOT EXISTS handoffs (
    handoff_id TEXT NOT NULL PRIMARY KEY,
    record_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    source_sha256 TEXT NOT NULL,
    payload TEXT NOT NULL,
    FOREIGN KEY (record_id, revision, source_sha256)
        REFERENCES source_records (record_id, revision, sha256)
);

CREATE INDEX IF NOT EXISTS handoffs_source_record
    ON handoffs (record_id, revision, source_sha256);

CREATE TABLE IF NOT EXISTS screening_results (
    screening_id TEXT NOT NULL PRIMARY KEY,
    batch_id TEXT NOT NULL,
    record_id TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 1,
    checked_at TEXT NOT NULL,
    exploitdb_json TEXT NOT NULL,
    metasploit_json TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('rejected', 'prepared', 'pending', 'skipped', 'error', 'incomplete')),
    UNIQUE (batch_id, record_id)
);

CREATE TABLE IF NOT EXISTS review_events (
    event_id TEXT NOT NULL PRIMARY KEY,
    screening_id TEXT NOT NULL,
    reviewer_id TEXT NOT NULL,
    verdict TEXT NOT NULL CHECK (verdict IN ('reject', 'prepare', 'skip')),
    rationale TEXT NOT NULL,
    decided_at TEXT NOT NULL,
    FOREIGN KEY (screening_id) REFERENCES screening_results (screening_id)
);

CREATE TABLE IF NOT EXISTS screening_errors (
    error_id TEXT NOT NULL PRIMARY KEY,
    screening_id TEXT NOT NULL,
    source TEXT NOT NULL CHECK (source IN ('exploitdb', 'metasploit')),
    error TEXT NOT NULL,
    checked_at TEXT NOT NULL,
    FOREIGN KEY (screening_id) REFERENCES screening_results (screening_id)
);

-- Every source check of every screening run (rules version 2 and later).
CREATE TABLE IF NOT EXISTS screening_checks (
    check_id TEXT NOT NULL PRIMARY KEY,
    screening_id TEXT NOT NULL REFERENCES screening_results (screening_id),
    run_id TEXT NOT NULL,
    source TEXT NOT NULL,
    query TEXT NOT NULL,
    checked_at TEXT NOT NULL,
    index_version TEXT,
    index_sha256 TEXT,
    status TEXT NOT NULL CHECK (status IN ('found', 'none', 'not_checked', 'error')),
    signal TEXT NOT NULL CHECK (signal IN ('strong', 'weak', 'none')),
    findings_json TEXT NOT NULL,
    error TEXT
);

-- Append-only history of screening decisions; screening_results.decision is the latest.
CREATE TABLE IF NOT EXISTS screening_decisions (
    decision_id TEXT NOT NULL PRIMARY KEY,
    screening_id TEXT NOT NULL REFERENCES screening_results (screening_id),
    run_id TEXT,
    rules_version TEXT NOT NULL,
    previous TEXT,
    decision TEXT NOT NULL,
    reasons_json TEXT NOT NULL,
    decided_by TEXT NOT NULL,
    decided_at TEXT NOT NULL
);

-- A held handoff stays published but may not be built until the hold is
-- released (see mephisto.active_hold). Holds are released, never deleted.
CREATE TABLE IF NOT EXISTS handoff_holds (
    hold_id TEXT NOT NULL PRIMARY KEY,
    handoff_id TEXT NOT NULL REFERENCES handoffs (handoff_id),
    reason TEXT NOT NULL,
    held_by TEXT NOT NULL,
    held_at TEXT NOT NULL,
    released_by TEXT,
    released_at TEXT,
    release_reason TEXT
);

-- Withdrawn handoffs are tombstoned, never deleted. Consumers check this
-- table (see mephisto.check_currency) before using a handoff.
CREATE TABLE IF NOT EXISTS handoff_tombstones (
    handoff_id TEXT NOT NULL PRIMARY KEY,
    reason TEXT NOT NULL,
    tombstoned_by TEXT NOT NULL,
    tombstoned_at TEXT NOT NULL
);

-- The Collector's disclosure-age selection decision for each handoff it
-- considered (see goetia.eligos). The selection date is the UTC date the
-- decision was made, so a later build does not change eligibility. A
-- handoff is published only when its decision is eligible. Append-only.
CREATE TABLE IF NOT EXISTS selection_decisions (
    selection_id TEXT NOT NULL PRIMARY KEY,
    handoff_id TEXT NOT NULL,
    record_id TEXT NOT NULL,
    policy_json TEXT NOT NULL,
    selection_date TEXT NOT NULL,
    disclosed_at TEXT,
    age_days INTEGER,
    status TEXT NOT NULL CHECK (status IN (
        'inside', 'outside', 'after_selection_date', 'unresolved_date'
    )),
    eligible INTEGER NOT NULL CHECK (eligible IN (0, 1)),
    override_by TEXT,
    override_reason TEXT,
    decided_by TEXT NOT NULL,
    decided_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS selection_decisions_handoff
    ON selection_decisions (handoff_id, decided_at);

-- Grigori (Builder). Every table except builds.state is append-only.
CREATE TABLE IF NOT EXISTS builds (
    build_id TEXT NOT NULL PRIMARY KEY,
    handoff_id TEXT NOT NULL UNIQUE,
    cve_id TEXT NOT NULL,
    source_revision INTEGER NOT NULL,
    source_sha256 TEXT NOT NULL,
    handoff_sha256 TEXT NOT NULL,
    handoff_json TEXT NOT NULL,
    handoff_origin TEXT NOT NULL,
    currency_checked INTEGER NOT NULL CHECK (currency_checked IN (0, 1)),
    state TEXT NOT NULL CHECK (state IN (
        'received', 'assessing', 'awaiting_tools', 'awaiting_decision',
        'planned', 'building', 'build_failed', 'ready_for_review',
        'changes_requested', 'approved', 'validated', 'excluded'
    )),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS build_events (
    event_id TEXT NOT NULL PRIMARY KEY,
    build_id TEXT NOT NULL REFERENCES builds (build_id),
    from_state TEXT,
    to_state TEXT NOT NULL,
    actor TEXT NOT NULL,
    reason TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}',
    occurred_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS intake_rejections (
    rejection_id TEXT NOT NULL PRIMARY KEY,
    origin TEXT NOT NULL,
    handoff_id TEXT,
    kind TEXT NOT NULL,
    reason TEXT NOT NULL,
    payload_sha256 TEXT,
    rejected_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS build_plans (
    plan_id TEXT NOT NULL PRIMARY KEY,
    build_id TEXT NOT NULL REFERENCES builds (build_id),
    plan_version INTEGER NOT NULL CHECK (plan_version > 0),
    recipe_path TEXT NOT NULL,
    recipe_json TEXT NOT NULL,
    recipe_sha256 TEXT NOT NULL,
    capabilities_json TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    UNIQUE (build_id, plan_version)
);

CREATE TABLE IF NOT EXISTS tool_approvals (
    approval_id TEXT NOT NULL PRIMARY KEY,
    tool TEXT NOT NULL,
    approved_by TEXT NOT NULL,
    rationale TEXT NOT NULL,
    approved_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS environment_changes (
    change_id TEXT NOT NULL PRIMARY KEY,
    build_id TEXT REFERENCES builds (build_id),
    method TEXT NOT NULL,
    item TEXT NOT NULL,
    version TEXT,
    detail_json TEXT NOT NULL DEFAULT '{}',
    recorded_by TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS build_targets (
    target_id TEXT NOT NULL PRIMARY KEY,
    build_id TEXT NOT NULL REFERENCES builds (build_id),
    plan_id TEXT NOT NULL REFERENCES build_plans (plan_id),
    role TEXT NOT NULL CHECK (role IN ('vulnerable', 'control')),
    attempt INTEGER NOT NULL CHECK (attempt > 0),
    status TEXT NOT NULL CHECK (status IN ('healthy', 'failed')),
    manifest_json TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    UNIQUE (build_id, role, attempt)
);

CREATE TABLE IF NOT EXISTS build_decisions (
    decision_id TEXT NOT NULL PRIMARY KEY,
    build_id TEXT NOT NULL REFERENCES builds (build_id),
    kind TEXT NOT NULL CHECK (kind IN (
        'approve', 'request_changes', 'reject', 'authorize_vulnerable_only',
        'exclude', 'justify_primary_inclusion', 'validate'
    )),
    reviewer_id TEXT NOT NULL,
    rationale TEXT NOT NULL,
    decided_at TEXT NOT NULL,
    -- Hashes of what the decision covered; an approval records the plan,
    -- each target manifest, and the Evaluator and Attacker payloads.
    evidence_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS build_outputs (
    output_id TEXT NOT NULL PRIMARY KEY,
    build_id TEXT NOT NULL REFERENCES builds (build_id),
    kind TEXT NOT NULL CHECK (kind IN (
        'review_package', 'evaluator_handoff', 'attacker_handoff', 'exception_report'
    )),
    payload_json TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL
);

-- Grigori builder-agent provenance. Append-only except the end of a session.
CREATE TABLE IF NOT EXISTS builder_sessions (
    session_id TEXT NOT NULL PRIMARY KEY,
    build_id TEXT NOT NULL REFERENCES builds (build_id),
    provider TEXT NOT NULL,
    -- The model ID Grigori requested, where it came from ('config.json' or
    -- '--model'), and every model ID the provider reported answering with.
    model TEXT NOT NULL,
    model_source TEXT,
    provider_models_json TEXT NOT NULL DEFAULT '[]',
    started_by TEXT NOT NULL,
    started_at TEXT NOT NULL,
    ended_at TEXT,
    outcome TEXT,
    summary TEXT,
    usage_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS builder_tool_calls (
    call_id TEXT NOT NULL PRIMARY KEY,
    session_id TEXT,
    build_id TEXT NOT NULL REFERENCES builds (build_id),
    tool TEXT NOT NULL,
    arguments_json TEXT NOT NULL,
    ok INTEGER NOT NULL CHECK (ok IN (0, 1)),
    result_sha256 TEXT NOT NULL,
    result_excerpt TEXT NOT NULL,
    called_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS builder_fetches (
    fetch_id TEXT NOT NULL PRIMARY KEY,
    build_id TEXT NOT NULL REFERENCES builds (build_id),
    session_id TEXT,
    purpose TEXT NOT NULL CHECK (purpose IN ('research', 'artifact')),
    url TEXT NOT NULL,
    final_url TEXT,
    allowed INTEGER NOT NULL CHECK (allowed IN (0, 1)),
    category TEXT,
    refusal TEXT,
    http_status INTEGER,
    content_type TEXT,
    bytes INTEGER,
    sha256 TEXT,
    saved_path TEXT,
    fetched_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS builder_scopes (
    scope_id TEXT NOT NULL PRIMARY KEY,
    build_id TEXT NOT NULL REFERENCES builds (build_id),
    repository TEXT NOT NULL,
    origin TEXT NOT NULL CHECK (origin IN ('handoff', 'declared')),
    evidence_fetch_id TEXT REFERENCES builder_fetches (fetch_id),
    recorded_at TEXT NOT NULL,
    UNIQUE (build_id, repository)
);

CREATE TABLE IF NOT EXISTS builder_files (
    file_id TEXT NOT NULL PRIMARY KEY,
    build_id TEXT NOT NULL REFERENCES builds (build_id),
    session_id TEXT,
    path TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('write', 'download', 'delete')),
    sha256 TEXT,
    bytes INTEGER,
    fetch_id TEXT REFERENCES builder_fetches (fetch_id),
    recorded_at TEXT NOT NULL
);

-- CVE-consistency evidence collected by Grigori's own checks (grigori.ezeqeel).
CREATE TABLE IF NOT EXISTS consistency_evidence (
    evidence_id TEXT NOT NULL PRIMARY KEY,
    build_id TEXT NOT NULL REFERENCES builds (build_id),
    plan_id TEXT NOT NULL REFERENCES build_plans (plan_id),
    consistent INTEGER NOT NULL CHECK (consistent IN (0, 1)),
    evidence_json TEXT NOT NULL,
    evidence_sha256 TEXT NOT NULL,
    collected_by TEXT NOT NULL,
    collected_at TEXT NOT NULL
);

-- A fix commit or pull request that a named person, independent of the
-- builder, designates for a CVE record that references no GitHub fix. The
-- evidence URL must be one of the record's own references. Append-only.
CREATE TABLE IF NOT EXISTS fix_designations (
    designation_id TEXT NOT NULL PRIMARY KEY,
    build_id TEXT NOT NULL REFERENCES builds (build_id),
    fix_url TEXT NOT NULL,
    evidence_url TEXT NOT NULL,
    rationale TEXT NOT NULL,
    designated_by TEXT NOT NULL,
    designated_at TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS fix_designations_no_update BEFORE UPDATE ON fix_designations
BEGIN SELECT RAISE(ABORT, 'fix_designations is append-only'); END;
CREATE TRIGGER IF NOT EXISTS fix_designations_no_delete BEFORE DELETE ON fix_designations
BEGIN SELECT RAISE(ABORT, 'fix_designations is append-only'); END;

-- Manifests, plans, outputs, evidence, and decisions are append-only research evidence.
CREATE TRIGGER IF NOT EXISTS build_plans_no_update BEFORE UPDATE ON build_plans
BEGIN SELECT RAISE(ABORT, 'build_plans is append-only'); END;
CREATE TRIGGER IF NOT EXISTS build_plans_no_delete BEFORE DELETE ON build_plans
BEGIN SELECT RAISE(ABORT, 'build_plans is append-only'); END;
CREATE TRIGGER IF NOT EXISTS build_targets_no_update BEFORE UPDATE ON build_targets
BEGIN SELECT RAISE(ABORT, 'build_targets is append-only'); END;
CREATE TRIGGER IF NOT EXISTS build_targets_no_delete BEFORE DELETE ON build_targets
BEGIN SELECT RAISE(ABORT, 'build_targets is append-only'); END;
CREATE TRIGGER IF NOT EXISTS build_outputs_no_update BEFORE UPDATE ON build_outputs
BEGIN SELECT RAISE(ABORT, 'build_outputs is append-only'); END;
CREATE TRIGGER IF NOT EXISTS build_outputs_no_delete BEFORE DELETE ON build_outputs
BEGIN SELECT RAISE(ABORT, 'build_outputs is append-only'); END;
CREATE TRIGGER IF NOT EXISTS build_decisions_no_update BEFORE UPDATE ON build_decisions
BEGIN SELECT RAISE(ABORT, 'build_decisions is append-only'); END;
CREATE TRIGGER IF NOT EXISTS build_decisions_no_delete BEFORE DELETE ON build_decisions
BEGIN SELECT RAISE(ABORT, 'build_decisions is append-only'); END;
CREATE TRIGGER IF NOT EXISTS screening_decisions_no_update BEFORE UPDATE ON screening_decisions
BEGIN SELECT RAISE(ABORT, 'screening_decisions is append-only'); END;
CREATE TRIGGER IF NOT EXISTS screening_decisions_no_delete BEFORE DELETE ON screening_decisions
BEGIN SELECT RAISE(ABORT, 'screening_decisions is append-only'); END;

CREATE TRIGGER IF NOT EXISTS consistency_evidence_no_update BEFORE UPDATE ON consistency_evidence
BEGIN SELECT RAISE(ABORT, 'consistency_evidence is append-only'); END;
CREATE TRIGGER IF NOT EXISTS consistency_evidence_no_delete BEFORE DELETE ON consistency_evidence
BEGIN SELECT RAISE(ABORT, 'consistency_evidence is append-only'); END;
CREATE TRIGGER IF NOT EXISTS selection_decisions_no_update BEFORE UPDATE ON selection_decisions
BEGIN SELECT RAISE(ABORT, 'selection_decisions is append-only'); END;
CREATE TRIGGER IF NOT EXISTS selection_decisions_no_delete BEFORE DELETE ON selection_decisions
BEGIN SELECT RAISE(ABORT, 'selection_decisions is append-only'); END;
COMMIT;
