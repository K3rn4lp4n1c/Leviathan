"""Collect, screen, and hand off candidate CVEs for the Leviathan pipeline.

"Come thou peaceably, visibly and affably" - The Lesser Key of Solomon, 2001
Goetia ingests CVE List v5 as the primary candidate source and uses NVD only
for supplemental enrichment. It deduplicates by CVE ID and stores versioned
full collection records as JSON in append-only, password-protected compressed
batches under archives/. The archive password comes from the local .env file.
It coordinates independent human PoC reviews and preserves their dated
evidence references and adjudications; the formal PoC-search source list is a
study-level setting documented in README.md. It generates Watchers handoffs
only for approved eligible CVEs; each handoff carries sourced
affected-environment context and links to its collection record revision.

SQLite stores handoff JSON and source references. The cross-stage registry
tracks artifact lineage and status. Corrections create new revisions; withdrawn
handoffs and dependent artifacts are tombstoned or marked stale rather than
silently erased. Goetia does not build targets or determine target feasibility.
"""
