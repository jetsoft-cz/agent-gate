# Security policy

agent-gate stands between AI agents and infrastructure, so a flaw in it can matter more than a flaw in an ordinary tool. Reports are welcome.

## Reporting a vulnerability

Please do **not** open a public issue for a security problem. Use GitHub's private reporting instead: on the repository page open **Security → Report a vulnerability**. The report is visible only to the maintainers.

Include, as far as you can:

- what an attacker can do (read a secret, run a write without approval, reach a target without a right, …) and from which position – an agent, a signed-in person without the right, somebody on the network;
- the version or commit, and the relevant part of the configuration with secrets removed;
- steps to reproduce.

## What counts

The design and its threat model are in [docs/design.md](docs/design.md) (§12). Anything that breaks a guarantee stated there is in scope – in particular:

- an agent obtaining a credential, or any secret value, through the gate;
- a write executed without the approval of the person whose agent asked, or with content other than what was shown;
- a read path that can be used to write;
- a person seeing or using a target they have no right on;
- a credential in memory beyond what the unlocked people need at their level, served to a person whose own unlock did not load it, or a write approved while the approver is unlocked read-only (docs/enhancements/0007-scoped-unlock.md);
- a way around the audit log.

Out of scope, by design: a person who approves a harmful write (the gate only shows exactly what is being approved), and whoever administers the gate VM or its hypervisor.

## Supported versions

Only the latest state of the `main` branch is supported.
