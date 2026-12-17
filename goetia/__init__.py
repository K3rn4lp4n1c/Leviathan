"""Collect public CVE advisory metadata for the Leviathan project.

"Come thou peaceably, visibly and affably" - The Lesser Key of Solomon, 2001

Goetia ingests CVE List v5 as the primary candidate source and uses NVD only
for supplemental enrichment. It deduplicates by CVE ID and stores inventory
observations as JSON Lines in append-only, encrypted compressed batches under
archives/. The archive password comes from the local .env file.
The inventory pins a complete snapshot and uses a 24-hour UTC publication
window computed once at run start. Each batch includes source provenance and
an inventory summary. The local registry indexes batch provenance, and
main() returns the newest active batch or collects a fresh one.
If the registry disagrees with the archived batches, run
``python -m goetia --reindex`` to rebuild it from authenticated archive headers.
The CLI can screen Exploit-DB and Metasploit metadata and review split signals
without downloading exploit or module code. ``vassago`` screens and hands off
one named CVE outside the daily window through the same path. Before any
handoff is published, ``eligos`` records the disclosure-age selection
decision (policy from ``config.json``, on the current UTC date); only an
eligible decision, or one with a recorded override, publishes the handoff.
"""

from goetia.paimon import main as main
