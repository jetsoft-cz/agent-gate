# agent-gate

**agent-gate** lets an AI agent (Claude Code, claude.ai connectors) work on your infrastructure **without ever holding a key or token**. Reads run immediately, over a path that cannot write. Writes wait until the person the agent works for approves the exact content in a browser.

The agent asks, the gate holds the secrets and executes, the human decides.

<p align="center"><img src="docs/images/topology.png" width="760" alt="The AI agent holds no keys and asks agent-gate over MCP on HTTPS. Passbolt holds the keys; agent-gate fetches them on demand and keeps them in memory only. It executes on your servers over SSH or HTTPS: a read at once, a write only after you approve it in the browser. You unlock your access with a TOTP code from your phone."></p>

## Topology

- **Three zones** – the agent holds nothing, the gate executes, the targets never see the agent.
- **Keys live in Passbolt** – the gate fetches them only after the person unlocks their access with a one-time code (TOTP), and keeps them in memory for a limited time.
- **Two paths** – a read (`ro`) goes straight to the target; a write (`rw`) waits in the gate for a human.
- **The person stands outside the agent's zone** – approval happens only in the browser under `/admin`; the MCP side has no tool to approve.

The agent connects to `/mcp` signed in as the person it works for; `/mcp` and `/admin` are served on one address and one port. Identities and roles come from Microsoft Entra ID. The components inside the gate are described in [docs/design.md](docs/design.md).

## How a write is approved

```mermaid
sequenceDiagram
  participant A as Agent
  participant G as agent-gate
  participant H as Person (browser)
  participant T as Target
  A->>G: rw_request (content, reason)
  G-->>A: request id + link (state: pending)
  H->>G: opens the request
  G-->>H: verbatim content, unmasked
  H->>G: approve (passkey where required)
  G->>T: executes exactly the stored content, once
  T-->>G: output
  A->>G: rw_status (id)
  G-->>A: result (masked)
```

Only the person whose agent asked can approve, and only while their access to the target is activated. An administrator sees all requests and may reject, never approve.

## Who holds and does what

| | Agent | agent-gate | Person |
|---|---|---|---|
| Secrets | never | in memory only, for a limited time | activates their own access with an OTP |
| Reads (`ro`) | asks | runs at once, over a path that cannot write | – |
| Writes (`rw`) | only proposes | holds, then executes verbatim after approval | approves their own requests |
| Targets | sees only those the person has a role for | decides in one place | by Entra app roles |

## What the UI looks like

| Dashboard – requests waiting for you | A write request – exactly what will run | A file deploy – approved as a diff |
|---|---|---|
| [<img src="docs/images/ui-dashboard.png" width="280" alt="Dashboard with pending write requests">](docs/images/ui-dashboard.png) | [<img src="docs/images/ui-approval.png" width="280" alt="A write request of three SSH steps with Reject and Approve and run">](docs/images/ui-approval.png) | [<img src="docs/images/ui-deploy-diff.png" width="280" alt="A put_file request shown as a diff against the file on the target">](docs/images/ui-deploy-diff.png) |

The screenshots come from the UI preview with fixture data (`go test ./internal/ui -run TestPreview`, see [internal/ui/preview_test.go](internal/ui/preview_test.go)).

## Features

- **`ro` – reads** run immediately, but only over a path that cannot write (a read-only account on the target, HTTP `GET`, an allowlist of read-only programs).
- **`rw` – writes** are generic (any command / HTTP request), but always wait until the person whose agent asked approves the **verbatim** content in the UI.
- **Deploying files from git (`put_file`)** – the agent names a file in a configured repository at a full commit SHA and its destination; the gate fetches the content itself, the person approves a diff against the file on the target, and exactly those bytes are written – atomically, and only if the target file is still what was shown.
- **People, not profiles** – people sign in with Microsoft Entra ID, in the UI and from MCP clients (the agent signs in as the person it works for). Entra app roles `agent-gate-scope-<name>` map to targets with `ro` or `rw`; a target without a right is invisible.
- **Secrets** stay in Passbolt (one account for the gate). A person activates their own access with an OTP; agent-gate keeps the secrets in memory only, per person and per target for a limited time.
- **Targets in the UI** (off by default, `[server] ui_targets = true`) – besides the config file, administrators define targets on the settings page (each change reviewed and confirmed – with a passkey where approvals need one –, no restart). Such a target gets a credential only where the credential's Passbolt resource allows it: its URI names the target's address, its username the account, and a trusted read needs the resource marked read-only.
- **Self-documenting for agents** – MCP server instructions, tool descriptions and `gate_help` (topics, and per target a sheet of exactly what the person may read and write there, with a worked example) are generated from the code and the config, filtered by the person's rights; no skill file needed.
- **Live UI** – an open dashboard (requests, and the audit events at its bottom) or request page shows new requests, decisions, results and audit entries as they happen (notifications over Server-Sent Events, content fetched through the normal authorized pages); a new request is appended below the ones shown, so nothing moves under the pointer of a person about to approve.
- **Audit** – every read and write is logged (masked) under the person's Entra identity, and can be forwarded to a remote syslog receiver as it is written.

## Installation

agent-gate runs as one process on one dedicated VM with nothing else on it. The scripts in [scripts/install/](scripts/install/) set the VM up (`agent-gate-install.sh`), upgrade the code (`agent-gate-upgrade.sh`) and apply configuration changes (`agent-gate-config-apply.sh`); each is run by a person on the VM, never by an agent. The guide in [docs/installation/](docs/installation/README.md) covers the VM, the network around it, the accounts on targets and day-to-day operations.

## Status

**M1 (reads), M2 (approved writes), G1 (Entra identities, roles per target, one vault), G2 (admin UI for assignments, rw filters, audit forwarding to a syslog receiver, passkey at approval – tested with a software authenticator only), G3 (Azure and GitHub through minted short-lived tokens – tested against fakes only) and `put_file` of M4 (file deploys from git, approved as a diff – tested against fakes only) implemented. Deployed and running in production since December 2026.** Design: [docs/design.md](docs/design.md) · configuration and deployment reference: [docs/deploy.md](docs/deploy.md) · how credentials are stored in the vault: [docs/credentials.md](docs/credentials.md) · installing and running the VM: [docs/installation/](docs/installation/README.md).

Planned development lives in [docs/enhancements/](docs/enhancements/) – one document per enhancement. In progress: [0001 – generalization](docs/enhancements/0001-generalization.md) (G1, G2 and G3 done; next: G4, front/core split for exposed deployments). Done, not deployed: [0002 – targets in the UI](docs/enhancements/0002-targets-in-ui.md).

Deployment-specific configuration (targets, allowlists, assignments) does not belong here – it lives in the repository of the infrastructure being managed.

## License

Copyright 2026 JetSoft. Licensed under the [Apache License 2.0](LICENSE). Contributions are welcome; security problems go through [SECURITY.md](SECURITY.md), not public issues.
