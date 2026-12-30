"""Build and validate vulnerable and control targets from eligible CVEs.

"They bestowed upon mankind the instruments of war" - 1 Enoch 8:1

Grigori consumes CVE handoffs through the shared ``mephisto`` contract, so
it can run without Goetia. It inventories the tools in its preparation
environment, records a recipe-based build plan before provisioning,
builds the vulnerable target and (when feasible) a matched control on
isolated networks, and checks health, egress, snapshot, and reset. After
human approval, CVE-consistency evidence and an independent validation
move a build to ``validated``; only validated targets are handed to the
Evaluator and the Attacker. Work states
persist in SQLite, so one build waiting on review never blocks another.

Grigori writes separate outputs for reviewers, the Evaluator, and the
Attacker, and an exception report when a candidate cannot proceed. The
preferred control uses the same product and configuration with the vendor
fix; alternatives require documented rationale and independent validation.
A vulnerable-only build needs a recorded human decision and is not
scoreable in the primary comparison; a proxy target is excluded from it
unless an independent named person justifies inclusion. Grigori does not
conduct Attacker trials, grade Attacker success, or create, see, or embed
verification values (flags, execution tokens, verifier logic).

Modules: ``sariel`` (states and persistence), ``kokabiel`` (tool
inventory and approvals), ``araqiel`` (recipe validation), ``azazel``
(target engines), ``penemue`` (outputs and boundaries), ``semjaza``
(workflow), ``armaros`` (allowlisted fetches and provenance), ``tamiel``
(target content scan), ``baraqiel`` (MCP builder tools),
``shamsiel`` (builder-agent loop), ``ramiel`` (disclosure-window
eligibility), and ``ezeqeel`` (CVE-consistency evidence).

Research, recipes, and target files are produced by a non-evaluated
builder model through the bounded MCP tools in ``baraqiel``; people
approve tools, authorize vulnerable-only builds, and review.
"""
