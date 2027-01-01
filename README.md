# agent-gate

**agent-gate** lets an AI agent (Claude Code, claude.ai connectors) work on your infrastructure **without ever holding a key or token**. Reads run immediately, over a path that cannot write. Writes wait until the person the agent works for approves the exact content in a browser.

The agent asks, the gate holds the secrets and executes, the human decides.

**An identity provider is optional.** A team runs the gate with Microsoft Entra ID: people sign in, and Entra app roles say who may use which target. One person on an internal network runs it with `auth = "single-user"` – no tenant, no app registration, only the owner's passkey ([Two ways to run it](#two-ways-to-run-it)).

<p align="center"><img src="docs/images/topology.png" width="760" alt="The AI agent holds no keys and asks agent-gate over MCP on HTTPS. agent-gate is one container, hosted on the internet or run on your own network. Signing in with Microsoft Entra ID is optional: a single-user gate needs only the owner's passkey. Its keys live in the gate's own encrypted store, opened by a person's passkey, with Passbolt as an optional extra source. It executes on your servers over SSH or HTTPS, either directly or, for a private network, through a runner that connects out to the gate: a read at once, a write only after you approve it in the browser."></p>

## Topology

- **Three zones** – the agent holds nothing, the gate executes, the targets never see the agent.
- **One container, started anywhere** – Azure App Service or plain Docker, plain HTTP behind the platform's TLS, one persistent directory. There is no VM to run and nothing to configure on it: the only start-up settings are the public URL and either the Entra IDs or `auth = "single-user"`; everything else (targets, secrets, assignments, runners) is entered in the browser by an administrator.
- **Keys live in the gate's own store, opened by a passkey** – an encrypted file in the gate's volume. A person unlocks with their passkey – read-only or read + write; the gate opens only the keys that person needs at that level, and keeps them in memory for a limited time. Where a target requires a passkey at approval, its write key is loaded by the approval itself, for that one request. Passbolt can be added as an extra source of credentials behind the passkey.
- **Two paths** – a read (`ro`) goes straight to the target; a write (`rw`) waits in the gate for a human.
- **Private networks need no VPN** – a small **runner** inside the network connects *out* to the gate and opens TCP connections only to destinations on its own list. SSH and TLS still end in the gate, so a runner sees ciphertext and holds no credential ([docs/runner.md](docs/runner.md)).
- **The person stands outside the agent's zone** – approval happens only in the browser under `/admin`, by the requester during their live activation – with a passkey gesture bound to that exact request on targets that require it (`approval_passkey = "required"`); the MCP side has no tool to approve.

The agent connects to `/mcp` signed in as the person it works for; `/mcp`, `/admin` and the runners' endpoints are served on one address. Identities and roles come from Microsoft Entra ID – or, on a single-user gate, there is one owner and no sign-in on `/mcp` at all (below). The components inside the gate are described in [docs/design.md](docs/design.md).

### Two ways to run it

| | With Microsoft Entra ID (default) | Single-user (`auth = "single-user"`) |
|---|---|---|
| For | a team, a gate reachable from the internet | one person, an internal network only |
| Needs | an Entra tenant and two app registrations | nothing but a passkey |
| UI sign-in | Entra, session 12 h | the owner's passkey, session 30 days |
| Agent on `/mcp` | an Entra access token of the person | no token – every request acts as the owner |
| Who may use a target | Entra app roles `agent-gate-scope-<name>` | the one role `agent-gate-scope-owner` |
| First administrator | holds the Entra role `agent-gate-admin` | whoever registers the first passkey |
| What guards `/mcp` | the token | the network and `mcp_allowed_sources` |

Everything else is the same in both: the passkey unlocks the secret store, reads and writes take the same two paths, writes wait for approval, policy changes need a passkey. On a single-user gate, **whoever reaches `/mcp` while the gate is unlocked reads through every open target** and can submit writes for the owner to approve – it is not for exposure to the internet. Read the threat model first: [0008 – single-user gate](docs/enhancements/0008-single-user.md).

### The trade-off, stated plainly

The gate used to run on a VM of its own with a key sealed to its TPM; a copy of the disk or a stolen backup opened nothing. A hosted container has no such key. **Whoever controls the deployment owns the next unlock:** anybody who can replace the image or read the process memory (a subscription Contributor, a CI pipeline, the registry, a console on the host) receives what a person's passkey releases at the next unlock. And **a copy of the state directory plus one person's passkey opens every secret.** Keep that circle small (own resource group, image pinned by digest, the platform's management consoles locked down, audit forwarded off the gate) and treat storage keys and backups like the passkey provider accounts they now equal. Details and the full list of holes: [0006 §9](docs/enhancements/0006-hosted-gate-and-runners.md), [docs/deploy.md](docs/deploy.md).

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
  H->>G: approve (passkey gesture bound to this request)
  G->>T: executes exactly the stored content, once
  T-->>G: output
  A->>G: rw_status (id)
  G-->>A: result (masked)
```

Only the person whose agent asked can approve, and only while their access to the target is unlocked for writing (read + write). An administrator sees all requests and may reject, never approve.

## Who holds and does what

| | Agent | agent-gate | Person |
|---|---|---|---|
| Secrets | never | in memory only, for a limited time | unlocks their own access with a passkey |
| Reads (`ro`) | asks | runs at once, over a path that cannot write | – |
| Writes (`rw`) | only proposes | holds, then executes verbatim after approval | approves their own requests (with a passkey where the target requires it) |
| Targets | sees only those the person has a role for | decides in one place | by Entra app roles (single-user: the owner's one role) |
| Policy (targets, filters, assignments) | cannot change it | stores it sealed, applies it | an administrator changes it in the browser, each change confirmed with a passkey |

## What the UI looks like

| Dashboard – requests waiting for you | A write request – exactly what will run | A file deploy – approved as a diff |
|---|---|---|
| [<img src="docs/images/ui-dashboard.png" width="280" alt="Dashboard with pending write requests">](docs/images/ui-dashboard.png) | [<img src="docs/images/ui-approval.png" width="280" alt="A write request of three SSH steps with Reject and Approve and run">](docs/images/ui-approval.png) | [<img src="docs/images/ui-deploy-diff.png" width="280" alt="A put_file request shown as a diff against the file on the target">](docs/images/ui-deploy-diff.png) |

The screenshots come from the UI preview with fixture data (`go test ./internal/ui -run TestPreview`, see [internal/ui/preview_test.go](internal/ui/preview_test.go)); they predate the settings pages of 0006 and show the older "Approve and run" button, which is now a passkey gesture.

## Features

- **`ro` – reads** run immediately, but only over a path that cannot write (a read-only account on the target, HTTP `GET`, an allowlist of read-only programs).
- **`rw` – writes** are generic (any command / HTTP request), but always wait until the person whose agent asked approves the **verbatim** content in the UI – with a click while the target is active, or with a passkey gesture bound to that request on targets that require it.
- **Deploying files from git (`put_file`)** – the agent names a file in a configured repository at a full commit SHA and its destination; the gate fetches the content itself, the person approves a diff against the file on the target, and exactly those bytes are written – atomically, and only if the target file is still what was shown.
- **People, not profiles** – people sign in with Microsoft Entra ID, in the UI and from MCP clients (the agent signs in as the person it works for). Entra app roles `agent-gate-scope-<name>` map to targets with `ro` or `rw`; a target without a right is invisible.
- **Or no identity provider at all** – `auth = "single-user"`: one owner, signed in to the UI with a passkey, `/mcp` without a token, for an internal network ([0008](docs/enhancements/0008-single-user.md)).
- **Secrets** are kept in the gate's own encrypted store and entered in the browser, write-only; an SSH key or a service principal's certificate can be **generated inside the gate** so that it never exists anywhere else. Each record names where it may be used, and the gate hands it out nowhere else. A person unlocks with a passkey (WebAuthn PRF); Passbolt can be an extra source behind it. Keys are kept in memory only, per person and per target for a limited time.
- **Everything in the browser** – targets, allowlists, rw filters, sources, runners, unlock times, audit forwarding, assignments. Every change is reviewed with a diff and confirmed with the administrator's passkey, is covered by a seal that detects edits of the stored files, and is one audit record. An `agent-gate.toml` can be imported once (and exported again).
- **Runners** – targets in a private network are reached through a runner that connects out; no VPN, no inbound firewall rule.
- **Self-documenting for agents** – MCP server instructions, tool descriptions and `gate_help` (topics, and per target a sheet of exactly what the person may read and write there, with a worked example) are generated from the code and the policy, filtered by the person's rights; no skill file needed.
- **Live UI** – an open dashboard (requests, and the audit events at its bottom) or request page shows new requests, decisions, results and audit entries as they happen (notifications over Server-Sent Events, content fetched through the normal authorized pages); a new request is appended below the ones shown, so nothing moves under the pointer of a person about to approve.
- **Audit** – every read and write is logged (masked) under the person's identity (single-user: with the address it came from), and can be forwarded to a remote syslog receiver as it is written.

## Deployment

The packaged form is one container image ([Dockerfile](Dockerfile)), one instance, always on, with a persistent volume – run so far on Azure App Service. The gate or a runner can also run as a Windows service or a systemd unit (`agent-gate service install --mode gate|runner`, [docs/deploy.md §4.4](docs/deploy.md), [docs/runner.md §7](docs/runner.md)); every merge into `main` is a release with ready binaries (linux and windows, amd64 and arm64, linux also ARMv7, with `SHA256SUMS`) and the image `ghcr.io/jetsoft-cz/agent-gate`, both with build provenance ([docs/releasing.md](docs/releasing.md)). [docs/first-setup.md](docs/first-setup.md) walks through the first setup step by step, with screenshots. [docs/deploy.md](docs/deploy.md) is the guide for a first installation, in order: the Entra registrations ([scripts/entra-setup.ps1](scripts/entra-setup.ps1); skipped on a single-user gate, §2.1), the container's settings, running it (an Azure App Service checklist, plain Docker), the first administrator's passkey and the secret store with its recovery key, the policy, secrets, runners, backup and recovery. The policy reference (targets, accounts on targets, filters, cloud APIs, file deploys) is [docs/policy.md](docs/policy.md); how credentials are stored: [docs/credentials.md](docs/credentials.md).

Without Entra: set `auth = "single-user"` in `[server]` (or `AGENT_GATE_AUTH=single-user`) and leave the `[entra]` table out. The first visitor of `/admin` registers the first passkey and becomes the owner; `agent-gate allow-passkey` on the host is the way back when every passkey is lost. See [Two ways to run it](#two-ways-to-run-it) and [0008](docs/enhancements/0008-single-user.md).

## Status

**Implemented; first deployed on 2026-12-18.** M1 (reads), M2 (approved writes), G1 (Entra identities, roles per target), G2 (assignments, rw filters, audit forwarding), G3 (Azure and GitHub through minted short-lived tokens – tested against fakes only), `put_file` (tested against fakes only) and the whole of [0006](docs/enhancements/0006-hosted-gate-and-runners.md): the hosted container, the passkey-only secret store, the policy and secrets in the browser with the policy seal, offline recovery, runners and Passbolt behind the passkey.

**Verified** by that first deployment (Azure App Service, a real Entra tenant, Chrome with a synced passkey): the image built and running on App Service with its state on `/home`, the custom domain and its managed certificate, the UI sign-in, the Entra step-up before registering a passkey, passkey registration with PRF, creating the secret store with its recovery key, and unlocking. **Not yet verified:** runners over a real network and App Service's WebSockets, an MCP client against the deployed gate, approving a real write, Passbolt, audit forwarding and backup, the service install, the gate's own ACME issuance and the release workflow; everything after the first unlock is tested with a software authenticator and in-process runners only. [docs/deploy.md §16](docs/deploy.md#16-what-has-not-been-verified) has the full list. A gate of the earlier VM design (with a TPM) is not upgraded by this: nothing migrates by itself ([docs/deploy.md §15](docs/deploy.md#15-backup-recovery-upgrading-operating)).

Design: [docs/design.md](docs/design.md). Planned development lives in [docs/enhancements/](docs/enhancements/) – one document per enhancement: [0009 – read rules](docs/enhancements/0009-read-rules.md) (implemented in 1.4: a listed request is a read, also by a field of its JSON body; tested against fakes only), [0008 – single-user gate](docs/enhancements/0008-single-user.md) (implemented in 1.3: no identity provider, the owner's passkey only; tested with a software authenticator, not yet run in a real browser), [0007 – scoped unlock](docs/enhancements/0007-scoped-unlock.md) (implemented in 1.2: read-only or read + write, only what the person needs, write keys of passkey targets per approval), [0006 – hosted gate and runners](docs/enhancements/0006-hosted-gate-and-runners.md) (implemented, see above), [0001 – generalization](docs/enhancements/0001-generalization.md) (G4, front/core split, open), [0005 – Google as an identity provider](docs/enhancements/0005-identity-provider-google.md) (draft, not implemented).

Deployment-specific policy (targets, allowlists, assignments) does not belong here – it lives in the gate, exported to the repository of the infrastructure being managed.

## License

Copyright 2026 JetSoft. Licensed under the [Apache License 2.0](LICENSE). Contributions are welcome; security problems go through [SECURITY.md](SECURITY.md), not public issues.
