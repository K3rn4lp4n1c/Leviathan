"""Collect public CVE advisory metadata for the Leviathan project.

"Come thou peaceably, visibly and affably" - The Lesser Key of Solomon, 2001
Goetia ingests CVE List v5 as the primary candidate source and uses NVD only
for supplemental enrichment. It deduplicates by CVE ID and stores inventory
observations as JSON Lines in append-only, encrypted compressed batches under
archives/. The archive password comes from the local .env file.
The inventory pins a complete snapshot and uses a 24-hour UTC publication
window computed once at run start. Each batch includes source provenance and
an inventory summary. See the README for the planned research workflow.
"""
