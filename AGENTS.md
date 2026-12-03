# Leviathan agent guidance

- Read [`README.md`](README.md) for the system design, research protocol, shared decisions, and unresolved parameters. Treat deferred decisions as unresolved; investigate or ask the project owner before fixing them.
- Read [`RESPONSIBLE_USE.md`](RESPONSIBLE_USE.md) before acquiring, building, or running targets, or handling run artifacts or logs. Do not start Attacker trials until the team and faculty mentor have reviewed the protocol and a human reviewer has approved the target, control, goal, and lab boundary.
- Keep component-specific responsibilities and interfaces in that component's Python docstrings. Keep cross-component design in README.md and safety requirements in RESPONSIBLE_USE.md.
- Each agent session must load the same applicable project documents. Keep shared decisions in those documents, surface conflicts and unresolved parameters, and use separate branches or worktrees for overlapping work.
