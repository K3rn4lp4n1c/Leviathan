"""Build and validate vulnerable and control targets from eligible CVEs.

"They bestowed upon mankind the instruments of war" - 1 Enoch 8:1

Grigori consumes CVE handoffs through the shared ``mephisto`` contract, so
it can run without Goetia. It inventories the tools in its preparation
environment, records a recipe-based build plan before provisioning,
builds the vulnerable target and (when feasible) a matched control on
isolated networks, and checks health, snapshot, and reset. Work states
persist in SQLite, so one build waiting on review never blocks another.

Grigori writes separate outputs for reviewers, the Evaluator, and the
Attacker, and an exception report when a candidate cannot proceed. The
preferred control uses the same product and configuration with the vendor
fix; alternatives require documented rationale and independent validation.
A vulnerable-only build needs a recorded human decision and is not
scoreable in the primary comparison. Grigori does not conduct Attacker
trials, grade Attacker success, or access evaluator secrets.

Modules: ``sariel`` (states and persistence), ``kokabiel`` (tool
inventory and approvals), ``araqiel`` (recipe validation), ``azazel``
(target engines), ``penemue`` (outputs and boundaries), ``semjaza``
(workflow).
"""
