# 0001 – Generalizing agent-gate: Entra identities, roles per target, MCP over OAuth, cloud APIs

**Kind:** enhancement – a planned development of the tool, with the choices made along the way
**Status:** agreed 2026-12-05, G1 implemented, G2 implemented (2026-12-06; passkeys tested with a software authenticator only), G3 implemented · first draft 2026-11-23
**Builds on:** [design.md](../design.md) (v0.3, M1 + M2 implemented, never deployed)

> **Note (2026-12-17):** historical. The VM, Passbolt-only and file-deployed parts of this document are superseded by [0006](0006-hosted-gate-and-runners.md): the gate is one container configured in the browser, secrets live in its own store opened by a passkey (Passbolt optional), and policy is changed with an administrator's passkey (I4 became I4′). Section numbers cited from `deploy.md` or `docs/installation` here refer to the VM-era versions (see git history); [design.md](../design.md) describes the tool as built.

## 1. Why

agent-gate was built for one shape of deployment: an agent on a dedicated VM, identified by a static token per *profile*, each profile with its own Passbolt account and a fixed list of targets; humans were a flat list of Google e-mail addresses who could all unlock and approve everything.

It should become a tool that can be installed into any environment from which the managed resources are visible, and used by several people and by agents running anywhere – including Claude Code cloud sessions, where the only way in is MCP.

The four invariants of the design stay and everything below is judged against them:

- **I1** The agent never holds secrets.
- **I2** A read is guaranteed to be a read by the target or by the gate, never by the agent.
- **I3** A write executes only the verbatim content a human approved, once.
- **I4** What a target is and how its read guarantee is produced is deployed by humans; nothing reachable by an agent can change it.

> **Changed 2026-12-17** by [0006](0006-hosted-gate-and-runners.md) §6: I4 is replaced by **I4′** – *Policy – what a
> target is, how its read is guaranteed, where a credential may go, who gets what – changes only by an administrator's
> passkey gesture bound to that exact change. A UI session alone, an MCP token, or write access to the stored files
> cannot change it.* The policy is no longer deployed from a file; it is stored in the gate's state directory, sealed
> with a key derived from the secret store, and edited in the UI (0006 §12 "As built"). Statements below that rely
> on "deployed by humans" (the table in §3, the rejected "database-backed policy" in §8) describe the earlier model.

## 2. How it works after the change

1. **A person signs in with Microsoft Entra ID** – to the UI in a browser, and from Claude through the MCP sign-in. It is the same account in both places, so the write requests waiting in the UI are the ones *that person's* agents submitted.
2. **Entra app roles decide what the person may do.** One role lets them in at all; further roles are permissions. The gate maps each permission role to targets with `ro` or `rw`.
3. **The person activates their access with an OTP** of the gate's single Passbolt account. The gate loads the secrets into memory; the activation is personal and time-limited, per target.
4. **Reads run immediately**, over a path that cannot write.
5. **Writes wait** until the same person approves the verbatim content in the UI.
6. **Targets are reached with system accounts** held by the gate (SSH keys, API tokens, an Azure service principal, a GitHub App). Target systems see the gate; *who* did it is recorded in the gate's audit log under the Entra identity.

There are no profiles, no static agent tokens and no per-user secrets any more.

## 3. Decisions

### 3.1 Identity: Entra ID only

- One configurable Entra tenant (`[entra]` in the config: tenant, application). Guests of that tenant work like members.
- A person is identified by the token's **`oid`** within that tenant; name and e-mail are labels.
- The issuer is always tenant-specific; tokens from other tenants are rejected.
- **Not built:** other identity providers. Google was considered as a second option and dropped: it has no app roles in tokens and cannot issue a token addressed to the gate, so it would need a second way of assigning roles and could not serve MCP sign-in at all – two authorization paths to test instead of one.

### 3.2 Roles

Roles are **Entra app roles** defined on the gate's app registration and assigned to users (and guests) in Entra. They arrive in the `roles` claim of both the UI sign-in and the MCP access token.

| Role | Meaning |
|---|---|
| `agent-gate-member` | may sign in and use the gate. Without this role or `agent-gate-admin` the gate refuses the person entirely. |
| `agent-gate-admin` | may sign in; additionally edits role → target assignments, sees all requests and the whole audit log (dashboard, switch *View all*), can lock everything. Fixed name. |
| `agent-gate-scope-<name>` | a **permission role**, e.g. `agent-gate-scope-site`, `agent-gate-scope-azure-read`; what it grants is defined in the gate. |

- Three kinds of app roles, nothing else: `agent-gate-member`, `agent-gate-admin` and `agent-gate-scope-<name>`. Any other role on the app registration is ignored by the gate. `<name>` is `[a-z0-9][a-z0-9._-]*`, lower case, the whole value at most 63 characters.
- Access to targets comes **only** from permission roles. `agent-gate-admin` alone grants no target – an administrator who should also operate gets a permission role like everybody else.
- The app registration must have *assignment required* switched on, so Entra itself issues no token to people without a role.
- A changed role assignment takes effect at the person's next sign-in / token refresh.

### 3.3 Targets and assignments – two places, strictly separated

| What | Where | Who changes it |
|---|---|---|
| **Target definitions** – address, kind, how reads are guaranteed (`ro` mode, allowlists, `why`), credentials used, unlock time, passkey requirement | config file, deployed by a human (I4) | whoever deploys the gate |
| **Assignments** – permission role → target → `ro` \| `rw` (optionally narrowed by a named rw filter) | a file managed by the gate (`assignments.json` in the state directory) | `agent-gate-admin` in the UI; every change is an audit record with the old and the new value |

- There is no mixing: the config holds no assignments, the UI cannot touch a target definition. The UI shows target definitions read-only.
- A person's effective right on a target is the **highest** right over all permission roles they hold (`rw` includes `ro`). No role for a target → the target is invisible to them (`list_targets` does not show it, calls answer `not_found`).
- An assignment naming a target that no longer exists in the config is ignored and flagged in the UI.
- `rw` can only be assigned on a target that defines an `rw` access.

Authorization is the single lock between people and targets (§3.4), so it is one small package with one decision function and exhaustive tests, and **every** entry point – MCP tools, UI pages, approval, execution – goes through it.

### 3.4 Secrets: one Passbolt account for the gate

- The gate has **one Passbolt account**. Its private key (with passphrase) is sealed to the vTPM as today.
- Its TOTP secret is stored as a Passbolt resource and **shared with the personal Passbolt accounts** of the people who may unlock. Each of them reads the current code from their own Passbolt; who has it is managed by sharing.
- **Activation is personal.** A person enters the OTP in the UI; the gate logs in to Passbolt with it (so the OTP is verified by the Passbolt server), loads the secrets into memory and records an activation for *that person*. Other people's access is not opened by it.
- **Time limit per target.** A global default (`[unlock] default_ttl`) and an optional `unlock_ttl` per target. The person's access to a target ends when that target's time has passed since their activation; a sensitive target can therefore close after 30 minutes while others stay open for the day. Secrets stay in memory while at least one activation of anybody is still live and are wiped when the last one ends, on *Lock all*, and on restart.
- Consequence, accepted: which person reaches which secret rests on the gate's authorization alone – Passbolt is not a second lock between people. Hence the weight on §3.3.

Considered and dropped: a dedicated Passbolt account per user (two independent locks, but an extra account and TOTP per person and per-user sealed keys); typing the key passphrase at every unlock.

### 3.5 Agents: MCP authenticated by Entra, the gate is only a resource server

Every agent – Claude Code on a workstation, a cloud session, a claude.ai connector, a managed agent – connects over MCP and signs in **as the person it works for**. The client keeps the sign-in (refresh token), so an agent running without its human present keeps working, but only while that person's activation (§3.4) is live.

The gate implements no OAuth server. The pattern is the usual one for an MCP server behind Entra:

- The gate serves `/.well-known/oauth-protected-resource` (RFC 9728) pointing to the tenant's Entra issuer, and answers an unauthenticated MCP request with `401` and `WWW-Authenticate: Bearer resource_metadata="…", scope="…"`.
- The MCP client runs the authorization-code flow with PKCE directly against Entra, using a **manually entered client ID** (no dynamic client registration).
- The gate validates the access token statelessly: signature and issuer from the tenant's metadata, `aud` = the gate application's ID, `scp` contains the MCP scope, then `oid` and `roles`.
- The RFC 8707 `resource` parameter the client sends is satisfied by registration: the public MCP URL is an identifier URI of the gate's app registration (which requires the URL's domain to be verified in the tenant).

Entra side (documented in the deployment guide when G1 lands):

| Registration | Settings |
|---|---|
| **gate** (resource + UI sign-in) | identifier URI = public MCP URL; delegated scope `mcp`; access tokens v2; the app roles of §3.2; assignment required; UI sign-in as a public client (PKCE, no client secret): redirect URI `<url>/admin/callback` under *Mobile and desktop applications*; the Claude client pre-authorized |
| **Claude client** (public, no secret) | redirect URIs `https://claude.ai/api/mcp/auth_callback`, `https://claude.com/api/mcp/auth_callback`, `http://localhost:<port>/callback`; `openid`, `offline_access` |

To verify during implementation rather than up front: the flow against a workforce tenant; anything that does not behave as described is fixed as it shows.

Network: the gate is primarily used inside a private network. It serves everything on **one address and port** under one public base URL (`[server] url`, e.g. `https://agent-gate.example.com`): the MCP endpoint at `<url>/mcp` (= the public MCP URL above), the UI at `<url>/admin`. Two lists of allowed source ranges are **optional and empty by default**: `mcp_allowed_sources` for `/mcp` and the metadata (e.g. Anthropic's published ranges), `ui_allowed_sources` for `/admin` (set to the people's internal ranges whenever the address is exposed). *(Decided 2026-12-05; replaces the earlier two listeners.)*

Consequences:

- The private CA, `agent-gate ca`, `agent-gate token` and the profile env file disappear. The gate uses one publicly trusted certificate (Let's Encrypt via DNS challenge, as already planned for the UI).
- A connection gets everything the person's roles allow; there is no narrowing per connection.
- A stolen MCP sign-in is worth nothing while its owner has no live activation, and never more than `ro` plus the ability to queue writes.

### 3.6 Approval

- A write request belongs to the person whose agent submitted it. **Only that person approves it**, and only while their activation for the target is live. `agent-gate-admin` sees all requests and may reject, not approve.
- **Passkey at approval is configurable**: globally (`[approval] passkey = "off" | "required"`) and per target (`approval_passkey`), where the target's value wins in both directions. With `required`, approving needs a WebAuthn assertion with user verification, bound to the request hash. For a batch touching several targets the strictest applies. Implemented in G2 (design.md §6): enforced in the gate at approval; registering a passkey requires a fresh interactive Entra sign-in (step-up), because whoever registers one can approve as that person.
- Why it exists: an agent that can drive the approver's browser on a machine where they are signed in to the gate UI could otherwise approve its own request. With the passkey off, the rule is operational – no browser-controlling agents in a browser profile signed in to the gate.

### 3.7 What a role may do on a target

- `ro` or `rw` per role and target (§3.3). The `ro` *mode* is a property of the target (I2) and cannot be loosened by a role.
- **`rw_filter`** on an assignment narrows what may be *submitted*: for HTTP a list of `METHOD /path/glob`, for SSH an argv allowlist (shell-free, the existing engine). A regex over raw shell text is deliberately not offered – it cannot be made sound. A filter never replaces approval. Named filters are defined in the config; an assignment only refers to one by name. Implemented in G2 (design.md §6).
- Writes without approval are not introduced.

### 3.8 Executors: SSH and HTTP only

No CLI tools are run by the gate. Azure and GitHub are ordinary HTTP targets:

| Service | Target | Read | Write |
|---|---|---|---|
| Azure Resource Manager, Microsoft Graph | `https://management.azure.com`, `https://graph.microsoft.com` | service principal with a read-only role (`Reader`) → guaranteed by the target | a second service principal with write rights, after approval |
| GitHub REST API | `https://api.github.com` | GitHub App of the organization, token requested with read permissions only → guaranteed by the target | the same App, token with write permissions, after approval |

- New in the executor: **minted credentials**. The long-lived secret (the service principal's certificate with its private key, the GitHub App key) is in Passbolt; the gate exchanges it for a short-lived access token and caches that in memory until it expires. One solution per service: Azure only with a certificate (no client secrets), GitHub only through a GitHub App (§8).
- Reads that are `POST` (Azure Resource Graph, Log Analytics queries) are listed as explicit read routes (`extra_routes`, exists).
- GitHub GraphQL is not offered at first (a `POST` whose body decides read vs. write); `git clone` / `push` are not the gate's business – an agent works with repositories in its own workspace.
- Acting under the approving person's own Azure identity was analysed (including Conditional Access behaviour) and **dropped** in favour of one uniform model: system accounts towards targets, people in the gate's audit.

### 3.9 Hosting and process layout

- A dedicated VM with vTPM-sealed credentials, no other services, no swap. Its own network segment with outbound traffic limited to the targets, Passbolt and Entra. One gate instance per trust domain.
- The gate always runs as **one process**, one address, one port: `/mcp` for agents, `/admin` for people.
- **MCP from the internet, the UI only from inside** is done with `ui_allowed_sources` (the internal ranges) – everything under `/admin` is refused for any other source address, while `/mcp` stays reachable. Two things to get right in such a deployment: the port-forward must not rewrite the client's source address (a router that masquerades forwarded connections makes every outside client look internal – then exclude the router's address or fix the NAT rule), and the approval links the gate hands out point to `<url>/admin/…`, so the people need the name to resolve to the gate from inside (split DNS) or a VPN.
- A deployment **exposed to the internet** puts a ready-made reverse proxy in front instead of splitting the gate itself (decided 2026-12-06): Azure Front Door, or nginx / Caddy / HAProxy. That gives what a home-grown "front" process would have given – TLS and HTTP/2 handling in mature code outside the process that holds the secrets – and, with a managed service, absorption of volumetric floods, which the gate cannot do. Only `/mcp` and `/.well-known/oauth-protected-resource*` are routed through it; `/admin` is not.
  - Cost, accepted for such deployments: the proxy terminates TLS and therefore sees tokens, OTPs and the content of requests and results. This reverses the earlier rule "TLS terminates only on the gate" for exposed deployments; inside a private network TLS still ends on the gate.
  - **Not built yet, needed for the first exposed deployment:** a *trusted proxy* setting – connections from the configured proxy ranges take the client address from the proxy's header (today the gate deliberately trusts no forwarding header, so per-source limits and `mcp_allowed_sources` would see only the proxy) – and an optional required header value identifying *our* proxy instance (e.g. Front Door's instance id), plus a chapter in the deploy guide. The origin port is then restricted to the proxy's address ranges.
- The audit log is additionally forwarded to a remote append-only sink before any multi-user or exposed use (`[audit] forward`, syslog over TLS – implemented in G2, design.md §10).

## 4. Residual risks

| Risk | Status |
|---|---|
| Separation between people rests on the gate's authorization only (§3.4) | Accepted. One decision function, exhaustive tests, every entry point through it. |
| Gate host compromised while secrets are loaded → all loaded secrets | Inherent to a broker. Bounded by activation times, outbound allowlist, one gate per trust domain. |
| System accounts: target systems cannot attribute an action to a person | Accepted by design; the gate's audit log is the record, hence its forwarding (§3.9). |
| The gate holds standing write credentials (service principal, GitHub App) | Accepted; usable only through an approved request while somebody's activation is live. |
| The shared TOTP secret is known to everybody it was shared with; un-sharing does not un-know it | Rotate the TOTP of the gate account when somebody leaves. |
| Stolen claude.ai / MCP sign-in → `ro` during its owner's activation | Accepted; bounded by activation, roles, token lifetime. Never reaches `rw` without the UI. |
| A browser-driving agent approves its own write | Closed where the passkey is required; otherwise an operational rule (§3.6). |
| Prompt injection + an agent with internet access exfiltrates what `ro` returns | Unchanged. Masking covers secrets, not configuration data. |
| Masking as an oracle: on a target that echoes input, the `«masked»` replacement in `ro` output tells the caller that a string they sent is a stored secret – of any target | Not fixed in code. **Strongly recommended: every secret the gate uses is generated, long and random** – never a password chosen by a person or reused elsewhere. Random secrets cannot be guessed; human-chosen ones can be tested from a dictionary. |
| Approver deceived or fatigued | Unchanged non-goal; `rw_filter` reduces it. |

## 5. Configuration after the change (sketch)

Authoritative schema: `internal/config` once G1 lands. No compatibility with the v1 file – it was never deployed.

```toml
version = 2

[server]
listen       = "0.0.0.0:443"                         # one address for MCP and UI
url          = "https://gate.example.com"            # MCP = <url>/mcp (identifier URI in Entra), UI = <url>/admin
tls_cert     = "/etc/agent-gate/tls/fullchain.pem"
tls_key      = "/etc/agent-gate/tls/privkey.pem"
state_dir    = "/var/lib/agent-gate"                 # assignments.json, later passkeys
audit_dir    = "/var/log/agent-gate"
mcp_allowed_sources = []                             # optional CIDRs for /mcp
ui_allowed_sources  = []                             # optional CIDRs for /admin

[entra]
tenant_id = "…"
client_id = "…"                                      # the gate's app registration
mcp_scope = "mcp"
mcp_client_ids = ["…"]                               # required: the MCP client app(s), e.g. the Claude client

[passbolt]
url        = "https://passbolt.example.com"
credential = "passbolt-gate"                         # sealed key of the gate's one account
folder_id  = "…"

[unlock]
default_ttl = "8h"
max_ttl     = "12h"

[approval]
passkey = "off"                                      # off | required

[targets.router]
kind = "ssh"
host = "192.168.1.1"
host_key = "ssh-ed25519 AAAA…"
unlock_ttl = "1h"                                    # optional, overrides [unlock]
approval_passkey = "required"                        # optional, overrides [approval]
ro = { mode = "ssh-allowlist", user = "root", credential = "router", allowlist = "openwrt-read" }
rw = { user = "root", credential = "router" }

[targets.azure-arm]                                  # G3
kind = "http"
base_url = "https://management.azure.com"
ro = { mode = "http-trusted", why = "service principal has only the Reader role", auth = "entra-client-credentials", credential = "azure-reader", tenant_id = "…", client_id = "…", scope = "https://management.azure.com/.default" }
rw = { auth = "entra-client-credentials", credential = "azure-writer", tenant_id = "…", client_id = "…", scope = "https://management.azure.com/.default" }   # another principal, its own key

[targets.github]                                     # G3
kind = "http"
base_url = "https://api.github.com"
ro = { mode = "http-trusted", why = "token minted with read-only permissions, verified", auth = "github-app", credential = "github-app-key", app_id = "123456", installation_id = "7890", permissions = { contents = "read", metadata = "read" } }
rw = { auth = "github-app", credential = "github-app-key", app_id = "123456", installation_id = "7890", permissions = { contents = "write", metadata = "read" } }
```

`assignments.json` (managed by the gate, edited in the UI):

```json
{ "roles": { "agent-gate-scope-site":       { "router": "rw", "ha-site-api": "ro" },
             "agent-gate-scope-azure-read": { "azure-arm": "ro" } } }
```

## 6. Impact on the existing code (M1 + M2)

The `ro` / `rw` mechanics, the allowlist engine, the executors, the approval state machine and masking stay. What changes is everything that said *profile*.

| Package | Change |
|---|---|
| `policy`, `exec/sshexec`, `exec/httpexec` | unchanged (HTTP gains minted credentials in G3) |
| `access` (new) | roles → targets → `ro`/`rw`; assignments store; the one decision function |
| `entra` (new) | validation of Entra tokens (UI sign-in and MCP access tokens) into a principal; protected-resource metadata; `401` challenge |
| `config` | schema v2 (§5); `profiles`, `token_sha256`, `ui_allowed_emails`, private-CA paths removed |
| `vault` | one source account; per-person activations with per-target expiry instead of per-profile unlock |
| `gate` | every operation takes a principal and asks `access`; requests carry the requester's `oid` |
| `approval` | requester identity on the request; only the requester approves |
| `mcpserver` | Entra bearer authentication, metadata endpoint, `401` instead of `403` |
| `ui` | sign-in via `entra`; *my requests*; activation instead of profile unlock; admin page for assignments (G2) |
| `audit` | `principal` (oid + name) replaces `profile` |
| `token`, `pki` (CA part), `cmd … ca`, `cmd … token` | removed; certificate reload stays |

## 7. Plan

Nothing is deployed until G1 and G2 are done and the specification has settled.

### G1 – people, roles, one vault, MCP sign-in

Result: a person signs in with Entra to the UI and from Claude, activates with the OTP, reads and writes exactly the targets their roles allow; profiles and static tokens are gone.

| # | Work package | Depends on |
|---|---|---|
| 1 | `internal/access`: model, assignments store (atomic file, validation against known targets), decision function, exhaustive tests | – |
| 2 | `internal/entra`: token verifier → principal (`oid`, name, roles), UI authorization-code flow, protected-resource metadata, `WWW-Authenticate` challenge; tests against a fake issuer | – |
| 3 | `internal/config` v2 | – |
| 4 | `internal/vault`: single account, activations per person, per-target expiry, wipe when the last ends | 3 |
| 5 | `internal/gate`, `internal/approval`: principal everywhere, authorization through `access`, requests owned by a person | 1, 3, 4 |
| 6 | `internal/mcpserver`: Entra authentication, metadata, `401` | 2, 5 |
| 7 | `internal/ui`: Entra sign-in with role check, activation page, *my requests*, read-only view of targets and assignments | 2, 5 |
| 8 | `internal/audit`, `cmd/agent-gate`: principal in records; remove `ca`, `token`, private CA; `assignments` CLI to seed the file before the admin UI exists | 5 |
| 9 | `examples/`, `design.md`, `deploy.md` (incl. the Entra registrations and adding the connector in Claude) | all |

### G2 – administration and stronger approval ✓ (done 2026-12-06)

- ✓ **G2a – admin UI for assignments, with audit of every change** (done 2026-12-05). `agent-gate-admin` edits permission role → target → `ro` | `rw` | none at `/admin/targets`; target definitions stay read-only from the config. Optimistic concurrency (a change states the value it saw; a differing current value is a conflict, nothing changes), one `assignment` audit record per change, refusals `denied`. The running gate also picks up changes made by the `assignments` CLI (re-read on the admin page, before every change, within 30 s on the decision path); a file that does not load keeps the last good state, is audited once and blocks UI changes until fixed. The CLI no longer needs a restart and remains for bootstrap and scripting.
- ✓ **`rw_filter`** (done 2026-12-05): config-defined filters (`[rw_filters.<name>]`: `http` routes and/or `ssh_allowlist`), referenced from assignments (`assignments.json` version 2, `{"right": "rw", "filter": "<name>"}`; version 1 still read and written while no filter is used), set by `agent-gate-admin` in the UI or with `agent-gate assignments set … rw --filter <name>`. Effective rule in `internal/access`: any unfiltered `rw` wins, otherwise the union of the filters; an unknown or inapplicable filter grants only `ro`. Checked at submission, approval and before every step; SSH steps are stored re-quoted, HTTP paths in the executor's form. `list_targets` shows `"rw": "filtered"` with the filters' descriptions. Details: [design.md §6](../design.md#6-rw-channel).
- ✓ **Passkey at approval** (done 2026-12-06): `[approval] passkey` and per-target `approval_passkey` (the target wins in both directions; a request touching several targets needs one if any does), enforced in `Gate.Approve` – the gate verifies a user-verified WebAuthn assertion bound to the stored request's id and content hash and the approving person before the request leaves pending; ceremony state only in the server-side UI session, one-time use also enforced by the gate. Registration per person on `/admin/passkeys` after a fresh Entra sign-in (step-up: `prompt=login`, `auth_time` ≤ 5 min, same `oid`; fail closed without `auth_time`); removal by the owner, or of all a person's passkeys by an administrator; audited. Related: `ssh_prefix` on rw filters (prefix fixed by policy, stored and hashed with the request). Tested end to end with a software authenticator; a real browser and authenticator and the real Entra step-up behaviour are verified at deployment. Details: [design.md §6](../design.md#6-rw-channel), [§9](../design.md#9-ui), [deploy.md §13](../deploy.md#13-passkey-at-approval).
- ✓ **Audit forwarding** (done 2026-12-05): `[audit] forward = "syslog+tls|tcp|udp://host:port"` (+ `forward_ca`): every record also as an RFC 5424 message (octet counting over TCP/TLS), bounded non-blocking queue, reconnect with backoff, oldest dropped and counted, one `audit_forward_lost` / `audit_forward_recovered` pair per incident, state on the dashboard (administrators, *View all*), flush on shutdown. Protects history up to a compromise, not after. Details: [design.md §10](../design.md#10-audit).

### G3 – cloud APIs ✓ (done 2026-12-05)

- ✓ Minted credentials: Entra client credentials with a certificate (Azure ARM, Graph, Log Analytics), GitHub App installation tokens with a read or write permission set (`internal/mint`, wired into the lease path of `internal/gate`; config `auth = "entra-client-credentials" | "github-app"`, vault kind `key:<name>`). `ro` and `rw` always mint through different minters (validated); a GitHub `ro` set may only request `read`, and a wider grant is discarded and audited (`mint_escalated_grant`). Tokens are memory-only, wiped with the vault, masked in output and covered by the approval-time secret check. Details: [design.md §5.4](../design.md#54-minted-credentials).
- ✓ Example targets and read routes for ARM, Resource Graph, Log Analytics, Graph, GitHub REST (`examples/agent-gate.toml`, deploy.md §11). GitHub GraphQL is refused in `ro` on GitHub App targets.
- Tested against fake token providers and targets only; verification against the live services happens at deployment.

### The gate documents itself to agents ✓ (done 2026-12-06)

Missing from the original plan, needed before other people use the gate: an agent that has never seen it must be able to work with it from what the MCP server says, without an out-of-band skill file.

- ✓ Server instructions (`initialize`, ≤ 1 500 characters, nothing deployment-specific), tool descriptions written for an agent with examples and their errors, tool annotations (read-only hints; `rw_request` destructive, only queues).
- ✓ `gate_help`: index, topics (`overview`, `reading`, `writing`, `rw-filters`, `errors`, `limits`, `cloud`, `security`; also MCP resources `agent-gate://help/<topic>`), and per target a sheet generated from the config and the person's rights – allowlisted programs with their argument rules in words, read routes, rw filters, passkey, activation time, current state, a worked example that passes the gate's own checks; compact form in `list_targets`. New target field `agent_notes` (operator notes for agents, validated, framed as context).
- ✓ Error codes in one table (`internal/gate/codes.go`) from which the `errors` topic is generated; messages say what to do next and point to the help.
- ✓ No leak (target-specific text only through the authorization path; identical `not_found`; no hosts, accounts, credential names, prefixes or secrets – tested against all generated text) and no drift (limits, codes, lists generated from what the enforcement uses – tested).

Details: [design.md §8.1](../design.md#81-the-gate-documents-itself), [deploy.md §5](../deploy.md#5-configuration).

### G4 – exposed deployments (dropped as planned; replaced)

- The front / core split is **not built** (§3.9, §8). An exposed deployment uses a reverse proxy in front.
- To do when the first exposed deployment is wanted: trusted-proxy setting, optional proxy-instance header check, deploy-guide chapter (§3.9).

### Still planned from design.md, independent of the above

- ✓ M4: `put_file` (done 2026-12-06) – a write step whose file content the gate fetches itself from a git commit (sources `[sources.*]`, per target `[targets.<name>.put]`, rw filter rule `put`), approved as a diff against the file on the target, written atomically and only if that file is still what was shown (`target_changed` otherwise). Tested against a fake GitHub API and an in-process sshd (and real `sh` / `dash` locally), not yet against the real GitHub API or BusyBox targets. Details: [design.md §6.1](../design.md#61-put_file--file-content-from-git-approved-as-a-diff-m4), [deploy.md §14](../deploy.md#14-deploying-files-from-git-put_file). Notifications about pending requests were dropped (not needed).
- ✓ M3 leftover: live log in the UI (done 2026-12-06) – an open page shows new write requests, decisions, step results, audit records and activation changes without a reload: notifications over Server-Sent Events, the regions fetched again as fragments through the normal page routes; new pending cards are appended below the existing ones, never moved. Details: [design.md §9](../design.md#9-ui) (live updates).

## 8. Considered and dropped

| Idea | Why dropped |
|---|---|
| Adopting an existing product (Teleport, Boundary, hoop.dev, an MCP gateway) | They approve access for a time, not individual verbatim commands, or cover HTTP only (ADR-0006, re-checked). |
| Multi-tenant platform with database-backed policy | Target definitions editable at runtime violate I4; only assignments moved to the UI. |
| Several identity providers; Google | §3.1. |
| Users and roles listed in the gate config; mapping Entra groups | App roles do the same with less to maintain. |
| A dedicated Passbolt account per user | §3.4. |
| The gate as its own OAuth authorization server with a consent screen per connection | Not needed: with a manually entered client ID, Entra is the authorization server and the gate only validates its tokens (§3.5). Removed the largest piece of new security code and the store of refresh tokens. |
| Static tokens for headless agents | MCP clients keep an Entra sign-in; one authentication path instead of two. |
| Four-eyes approval | Approval by the requesting person is enough. |
| Azure writes under the approver's own identity (just-in-time delegated token) | Uniform system accounts instead (§3.8). Analysis showed it is feasible but blocked outright by Token Protection policies and needs claims-challenge handling. |
| Running `az` / `gh` in a sandbox | HTTPS APIs cover the need; `az` has no supported way to accept a pre-issued token. |
| Splitting the gate into a network-facing *front* and a *core* holding the secrets (two run modes of one binary) | The front would have been a hand-written reverse proxy inside a security tool. A ready-made proxy (Azure Front Door, nginx, …) isolates TLS/HTTP handling just as well, and a managed one also absorbs floods. The split would not have protected the parsing of MCP messages and forms, which stays next to the vault either way. |
| A separate port / listener for the UI | One address and port; "UI only from inside" is `ui_allowed_sources`, and behind a proxy only `/mcp` is routed. |
| Notifications about pending write requests (ntfy) | Not needed. |
| Azure service principal authenticating with a client secret | A secret expires within two years at most and travels to the token endpoint on every request; a certificate (only a signed short-lived assertion leaves the gate, validity chosen by the operator) was chosen – one solution per service. |
| GitHub personal access tokens | Tied to a person and expiring (fine-grained ones at least yearly); a GitHub App (organization-owned, permission set chosen per token and verified) was chosen. |
