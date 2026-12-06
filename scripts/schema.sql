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
    decision TEXT NOT NULL CHECK (decision IN ('rejected', 'prepared', 'pending', 'skipped', 'error')),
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

-- Withdrawn handoffs are tombstoned, never deleted. Consumers check this
-- table (see mephisto.check_currency) before using a handoff.
CREATE TABLE IF NOT EXISTS handoff_tombstones (
    handoff_id TEXT NOT NULL PRIMARY KEY,
    reason TEXT NOT NULL,
    tombstoned_by TEXT NOT NULL,
    tombstoned_at TEXT NOT NULL
);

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
        'changes_requested', 'approved', 'excluded'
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
        'exclude'
    )),
    reviewer_id TEXT NOT NULL,
    rationale TEXT NOT NULL,
    decided_at TEXT NOT NULL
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

COMMIT;
