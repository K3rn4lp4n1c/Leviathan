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

COMMIT;
