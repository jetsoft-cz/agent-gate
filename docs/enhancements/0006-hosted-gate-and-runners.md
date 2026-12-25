# 0006 – The gate as a hosted service: no VM, no TPM, everything in the UI, runners for private networks

**Kind:** enhancement – a planned development of the tool, with the choices made along the way
**Status:** implemented (branch `feature/0006-hosted-gate`, merged by pull request); first deployed on Azure App Service on 2026-12-18 and verified there up to the first unlock (container, Entra sign-in and step-up, passkey registration with PRF, creating the store, unlocking – [deploy.md §16](../deploy.md#16-what-has-not-been-verified) lists what is still open); agreed 2026-12-17 (decisions in §11); what was built is in §12–§14
**Builds on:** [design.md](../design.md) §2, §4, §12; [0001](0001-generalization.md) (invariants I1–I4, **amends I4**);
[0002](0002-targets-in-ui.md) (UI targets, credential binding); [0004](0004-local-secret-store.md) (passkey store, **amends** its key hierarchy)
**Decided by the owner (2026-12-17):** a runner is a tunnel only; a runner keeps its own list of allowed destinations;
one instance serves one company; the VM / TPM variant is dropped, not kept beside this one; policy seal, gate identity
key in the store and offline recovery (§11, 1–3); no passphrase, pending writes not persisted, Passbolt built now,
no multiplexer for now (§11, 4–7).

## 1. Why

Today the gate needs its own VM with a vTPM, a configuration file edited on that VM, a CLI run on that VM, and a
network position from which it reaches every target (VPN, routes). That is the expensive part of running it, and
the reason a second company cannot simply start one.

The goal: **one container, started anywhere** (Azure App Service, or `docker run`), configured entirely from the
browser, with small **runners** that connect out from private networks so the gate needs no VPN.

What must not change: the agent never holds a secret (I1), a read is guaranteed by the target or the gate (I2), a
write runs only what a human approved, once (I3), and a human sees and approves. What we knowingly give up is the
isolated VM and the key sealed to its TPM.

## 2. The idea in one paragraph

The gate becomes a stateless-looking web service with one persistent directory. Its only start-up settings are four
environment variables (public URL, Entra tenant, the gate's client id, the allowed MCP client ids). Everything else –
targets, allowlists, rw filters, assignments, runners, secrets – is entered in the UI by an administrator and stored
in that directory. Secrets are encrypted to the store key of 0004, which now opens with **a person's passkey alone**
(no gate key). Every unlock needs the passkey; every change of policy needs a passkey gesture bound to that change.
A target names the way to reach it: `via = "internal"` (the gate dials it itself) or `via = "<runner>"`. A runner is
a small program in a private network that keeps one outbound connection to the gate and, on request, opens TCP
connections to destinations on its own local list. SSH and TLS still end in the gate, so no secret reaches a runner.

## 3. What goes away, what replaces it

| Today | In 0006 |
|---|---|
| VM with vTPM, `systemd-creds` | a container; no sealed credential of any kind |
| gate key sealed to the TPM, mixed into every KEK (0004 §3) | removed; `KEK = HKDF(PRF output)` |
| `agent-gate.toml` on the VM | four required environment variables (URL, tenant, client id, MCP client ids) and a few optional ones; the rest in the UI (a bootstrap file is still possible, and a whole policy file can be imported) |
| CLI on the VM (`secrets`, `assignments`, `enroll`) | UI pages; the CLI keeps `serve`, `runner`, an offline `recover` and `check-config` (validates a file as an import); the removed commands only print that they are gone |
| first access through `gate-key.pub` (0004 §9) | the store is created when the first administrator enrols a passkey (§5.2) |
| Passbolt account key sealed to the TPM | an ordinary record in the store, opened by the passkey (§5.5) |
| gate inside the network, VPN to sites | gate on the internet, runners connect out (§7) |
| TLS certificate files, own listener | plain HTTP behind the platform's TLS; own TLS stays possible for plain Docker |
| `mlock`, no swap | kept, best effort (Linux: where the host allows it); on a platform service it is not guaranteed – stated in the threat model |

Entra stays as it is: sign-in to the UI, bearer tokens for MCP, roles. Who is an administrator and who holds which
scope role is still decided in Entra, outside the UI (P1 of 0005).

## 4. Hosting

- **One instance, always on.** Activations, the opened store and pending requests live in memory. Two instances
  would each see half. App Service: one instance, *Always On*, no scale-out, no scale-to-zero plans (Container Apps
  with zero replicas would drop runner connections and activations).
- **Restarts are more frequent than on a VM.** The platform restarts containers for its own maintenance. Every
  restart ends every activation; people unlock again with a passkey. Pending, not yet approved writes are lost (§11).
- **One persistent directory.** App Service `/home` (Azure Files) or a Docker volume. Today's files (JSON, written
  by atomic rename) work on it; no database is needed. The audit log goes to that directory (daily
  JSONL files; as built, **not** to stdout) and, as today, to a syslog receiver.
- **Behind a proxy.** The platform ends TLS and forwards plain HTTP. Today the gate trusts no forwarded header
  (design §2). It needs one new setting: trust `X-Forwarded-For` from the platform, and only then. Without it the
  per-source limiter and `*_allowed_sources` see one address for everybody.
- **Passkeys are bound to the host name** (RP ID). Use a custom domain from the first day; moving from
  `*.azurewebsites.net` to a custom domain later invalidates every passkey and with it every grant of the store.

## 5. Secrets without the TPM

### 5.1 Key hierarchy

As 0004 §3 with one line removed: the passkey's PRF output goes through HKDF to the KEK, the KEK opens the person's
key P, P opens the store key S, S opens records. Nothing on the server takes part. **This is the main loss (§9, H1,
H2):** a copy of the directory plus one person's passkey now opens everything; before, the VM was also needed.

**TOTP cannot replace the passkey here.** A TOTP code proves knowledge of a seed to a server that holds the seed; it
yields no key material. It worked with Passbolt only because Passbolt holds the secrets and checks the code. In this
design the only things that can open the store are a passkey with PRF or a secret a person types.

**A typed passphrase is not offered** (decided 2026-12-17). It can be guessed offline against a copy of the directory, and
people choose weak ones. The recovery key (§5.4) covers the case of a lost passkey.

### 5.2 Creating the store

There is no `secrets init`. The first person with the `agent-gate-admin` role who enrols a passkey creates the
store in that step: the gate generates S and the recovery key pair, grants S to that passkey and shows the recovery
key **once**, for the person to store offline. As built: the confirmation is a UI step and an
audit record; the gate does not block on it (a closed tab would lock a gate whose key cannot be shown again). Further
people are granted by an activated administrator, as in 0004.

### 5.3 Entering secrets

- **Write-only form.** An administrator types name, kind, secret, username, where it may be used (URI) and the
  read-only mark. The gate seals it to the store's public key at once and never shows it again. The store need not
  be open to add a record.
- **Binding is part of the record.** URI, username and the read-only mark (0002 §2) are fed into the encryption as
  associated data. Changing them in the file makes the record undecryptable; changing them in the UI means entering
  the secret again. This keeps I5 of design §4.5 without Passbolt.
- **Passkey gesture** bound to the record's name and binding, as for target changes today.
- **Prefer keys that never exist outside the gate.** For SSH: "Generate key" creates the pair in the gate and shows
  the public half to paste into `authorized_keys`. The private key is never typed, pasted or seen by a browser.
  The same for a service principal's certificate (the gate creates the key, the person uploads the public
  certificate to Entra). Typed secrets remain for tokens and passwords that a system issues.


*As built 2026-12-17 (§13):* all of the above, with these differences. The store need not be **open** to add a
record (records are sealed to the store's public key), but the confirming passkey must be one that **holds** the store;
the person need not be activated. The binding covers name, kind, username, URI, description (with the read-only and
pin lines), the public half and who added it when. The gesture is bound to the change's hash, which covers the binding
and a digest of the sealed record, not of the plain secret.
### 5.4 Recovery

The recovery key opens S when every passkey is lost. `agent-gate recover` run **offline** on an
administrator's machine against a downloaded copy of `secrets.json`; it adds a grant for a newly enrolled passkey and
the file is uploaded back. Pasting the recovery key into the hosted UI would be simpler but sends the one key that
opens everything through the service it protects.

### 5.5 Passbolt as an extra

Passbolt stays possible, as a **source of records behind the passkey**: the Passbolt account's key and passphrase
are one record of the store. Activation is then passkey first, OTP second; the gate logs in to Passbolt and loads the
folder as today. One unlock path for everybody (the passkey), Passbolt only adds where records come from. The
`vault.backend` switch of 0004 goes away.

## 6. Everything in the UI

Moves from the file to pages under `/admin/settings`: allowlists, rw filters, sources, targets of every kind
(including those with minted credentials), unlock times, audit forwarding, source restrictions, the Passbolt connection
and the role → target assignments. The approval policy does not move: it is gone (approval always needs a passkey).
An **import** reads an `agent-gate.toml` – on the first set-up, and again whenever wanted (it replaces the whole
policy, as one change); an **export** gives the policy back in the same form.

This ends I4 as written ("deployed by humans; nothing reachable by an agent can change it"). The replacement:

> **I4′** Policy – what a target is, how its read is guaranteed, where a credential may go, who gets what – changes
> only by an administrator's passkey gesture bound to that exact change. A UI session alone, an MCP token, or write
> access to the stored files cannot change it.

Three mechanisms carry it:

1. **Passkey per change**, always. `[approval] passkey = "off"` no longer exists; an administrator without a
   passkey can change nothing.
2. **Policy seal.** All policy files are covered by one MAC keyed from S. A change needs the
   administrator's activation (S is open) and rewrites the MAC. At every unlock the gate verifies it; on a mismatch
   it refuses every agent call (with a neutral message), keeps the UI reachable for the repair and says so there
   (§12). Without this, anybody who can write the storage account – a far larger circle than
   the gate's administrators – can loosen an allowlist or add an assignment and nobody approves it.
3. **Credential binding in the record** (§5.3), so that even a validly changed target cannot carry a credential to a
   host the credential was not entered for.

The administrator becomes more powerful than today: before, an admin could map roles to existing targets; now an
admin can define an allowlist. The checks are Entra's control over who is admin, the passkey per change, and one
audit record per change with old → new. A second administrator's approval for policy changes is possible later; it
is not proposed now (a one-person deployment could not use it).

## 7. Runners

> **As built (step 6, 2026-12-17): see §14.** Where §7 and §14 differ, §14 is what the code does. In short: N standing
> control connections (default 2), not one; refusals are WebSocket close codes after the upgrade (an HTTP 429 only
> for a source with too many failed handshakes), not HTTP 401; the nonces are exchanged in the handshake itself (the
> gate's challenge and the runner's nonce in its hello), and the gate also signs every open; pending runners live in
> memory only.

### 7.1 What a runner is

A small program (`agent-gate runner`, the same binary) in a private network. It has a local file with three things:
the gate's URL, the gate's identity key (copied from the gate's *Runners* page) and **the list of destinations it may open**
(`host:port`, literal). It opens one outbound WebSocket over TLS to the gate and waits. It listens on nothing.

On a request `open <host:port>` it checks its list, dials, and copies bytes both ways on a WebSocket of its own (§7.5). That
is all it does. It runs no commands, holds no credentials and parses no protocol.

**SSH and TLS end in the gate.** The gate verifies the target's host key or certificate through the tunnel exactly
as it does on a direct connection. A runner – or whoever took it over – sees addresses and ciphertext, can drop or
delay, cannot read or alter.

**Consequence: plain `http://` targets are refused through a runner.** There the runner would see the token and
could change the request. Such a target needs TLS, or stays `internal` on a gate that is itself in that network.

### 7.2 Registration and authentication

The flow is JetHub's (§7.5), with a key pair instead of a bearer key:

1. On first start the runner generates an Ed25519 key pair and stores it beside its configuration. Its **id** is the
   first 16 hex characters of the SHA-256 of the public key; the runner prints it and shows it in its status.
2. It connects. Each connection carries the public key, a signature over a fresh challenge and a small description
   (machine name, version, its destination list) – for the person who approves, proving nothing.
3. An unknown key is stored as **pending** and refused (`401 pending`); the runner retries once a minute.
4. An administrator opens *Runners*, sees the pending entry, compares the id with the one the runner printed, gives
   it a name and approves with a passkey. The runner's public key becomes part of the sealed policy. The next
   attempt connects. *Disable* and *Remove* close the runner's connections at once (`401 disabled`).

The gate must prove itself too. The runner's local file holds the **gate's identity public key**, copied from the
*Runners* page when the runner is installed (the file is edited there anyway, for the destination list). After
connecting, the runner sends a nonce and the gate signs it. **The gate's identity private key is a record of the
store**, so the gate can sign only while somebody is activated. Until then the connection is up but idle
(`waitingForGate`), and the runner opens nothing. So somebody who takes the host name, the platform's certificate or
the idle container cannot drive runners. This is the "sealed certificate" of the brief, done with a key instead of a
pinned TLS certificate (the platform rotates its certificates; pinning them would break every few months).

Nothing secret crosses the connection in either direction: the gate stores public keys of runners, a runner stores
the public key of the gate. A bearer key as in JetHub would be handed to whoever answers at the gate's address.

One id is one runner: a second connection set with the same key replaces the first and is audited.

### 7.3 In a target

`via = "internal"` (default) or `via = "<runner name>"`. It is part of the target's definition: changed with a
passkey, covered by the policy seal, shown on the target's page and in every audit record of a call. A runner that
is not connected gives `unavailable`. The agent never sees `via`.

The gate also checks the destination against the target's own host before asking, and the runner checks it against
its list. Both must agree. A new target in a site therefore needs one line in that runner's file, by somebody with
access to that machine. That is deliberate (the owner's choice): the people of a site keep the last word on what the
gate may touch there, and a taken-over gate reaches only the listed destinations.

### 7.4 What a runner does not do (now)

No UDP, no listening for connections from the site, no file transfer of its own, no update channel driven by the
gate (a gate that can replace the runner's program owns the site). Runners are updated by the site's people.

### 7.5 Taken from JetHub, and what differs

JetHub (the tunnel of `Common.Service`, repo `jetsoft-cz/JetHub`) already runs the same shape in production: a
service behind a firewall opens WebSockets out on 443 and the hub uses them. Known here from the owner's summary of
2026-12-17; the code has not been read.

**Taken as it is:**

- outbound WebSocket on 443 only, nothing changes on the site's firewall;
- pending → approved by a person → connected within about a minute; disable closes at once; id = hash prefix of the key;
- **several connections per runner** (default 2) so that one dropped connection does not interrupt work;
- **admission:** until the gate has accepted one connection (and after 401 / 429) only the first slot tries; the
  others wait, then join 250 ms apart;
- **reconnect:** exponential 1 s → 60 s with jitter, reset only after a connection that lasted ≥ 30 s; gate never
  reached yet → every 60 s for ever; `pending` / `invalid` → 60 s, `disabled` → 5 min, `429` → at least 60 s and the
  `Retry-After` (cap 1 h);
- WebSocket keep-alive every 30 s (also what keeps an App Service connection from idling out – to verify);
- a status with the same states (`off`, `starting`, `connected`, `connecting`, `pendingApproval`, `disabled`,
  `rejected`, `rateLimited`, `stopped`, plus our `waitingForGate`), shown by `agent-gate runner status` and on the
  *Runners* page; errors are logged on state changes only;
- forwarded headers are believed only where the platform puts them (§4), the lesson of
  `JetHubForwardedHeadersMiddleware`.

**Different, on purpose:**

| JetHub | Runner of the gate | Why |
|---|---|---|
| the hub forwards **HTTP requests** down; the service is the HTTP/2 server inside the tunnel | the gate opens **raw TCP streams** to `host:port` | SSH and TLS must end in the gate, the runner may see only ciphertext (§7.1) |
| the tunnelled service authenticates the request itself | nothing behind the runner is trusted with a secret; the gate holds the credentials | I1 |
| bearer key (32 B), the hub stores its hash | key pair, a signature per connection | nothing reusable is sent to whoever answers at the gate's address |
| the hub's address is a constant, trusted through the web PKI | the gate also proves an identity key that is locked in the store | a taken-over host name or idle container must not reach into sites |
| the service decides nothing about what the hub may ask | the runner has its own destination list | the owner's choice (§7.3) |

Multiplexing: JetHub runs HTTP/2 inside the WebSocket because its traffic is HTTP. Here there is **no multiplexer for
now** (decided 2026-12-17): the standing connections carry only control messages, and for each `open` the runner
dials one more WebSocket to the gate that carries that one TCP stream and closes with it. No new dependency; the
cost is one TLS handshake per stream. A stream multiplexer (yamux) can replace it later without changing anything
outside the tunnel code.

## 8. What stays exactly as it is

Roles and assignments, activation per person with per-target times, the `ro` modes and allowlists, `rw` requests and
approval with a passkey bound to the request, `put_file`, masking, the MCP interface and its help, the audit
records. Executors change in one place: they take a dialer (`internal` or a runner's stream) instead of dialing.

## 9. Holes and what we accept

| # | Hole | Assessment |
|---|---|---|
| H1 | **Whoever controls the deployment owns the next unlock.** A subscription Contributor, a CI pipeline that pushes the image, the registry, the Kudu / SSH console, the Docker host's root: any of them can replace the program or read its memory, and receive PRF outputs and S when the next person unlocks. | The same was true for root on the VM, but that was one machine with one or two administrators; a cloud subscription usually has many, plus automation. **Not closable in this design.** Reduce: a resource group of its own with the fewest possible owners, the image pinned by digest, the SCM site and basic-auth publishing disabled, an alert on every change of the app's configuration. State it in the README as the price of this variant. |
| H2 | **Copy of the directory + one passkey = all secrets.** The gate key used to make a copy useless elsewhere. A synced passkey is as safe as the Google / Apple / Microsoft account behind it. | Accepted by the brief. The storage account key and backups become secrets of the same value as a person's passkey provider account. |
| H3 | **TOTP and passphrase as the encryption factor.** TOTP gives no key; a passphrase can be guessed offline. | Not offered (§5.1). If a passphrase is ever wanted: Argon2id and a generated, not chosen, phrase. |
| H4 | **Policy editable at runtime** – a stolen admin session, a browser-driving agent in an admin's browser, or write access to storage could loosen an allowlist. | I4′: passkey per change, policy seal, binding inside the record (§6). Residual: a malicious administrator; audit and Entra are the checks. |
| H5 | **The gate becomes a hub into every site.** Taken over (H1), it can use every runner. | Runner-side destination lists (decided) bound the damage to the listed `host:port`s, where the attacker would also hold the credentials. A runner logs every connection locally, where the gate cannot erase it. |
| H6 | **Plain HTTP through a runner** exposes the token to the runner. | Refused (§7.1). |
| H7 | **Public exposure.** The UI and MCP are on the internet; today's advice was `ui_allowed_sources` on internal ranges. | Entra sign-in and the passkey carry it. The platform's access restrictions can still narrow `/admin`. The rate limiter needs the trusted-proxy setting (§4), otherwise one attacker locks everybody out or nobody is limited. |
| H8 | **Shared outbound addresses.** App Service's outbound IPs are shared with other customers, so "the target accepts the account only from the gate's address" (design §12) weakens for `internal` targets. | For targets where that matters: a runner next to the target, or a NAT gateway with its own address (costs money). |
| H9 | **Secrets typed into a browser** pass through the administrator's machine, where an agent may be running. | Generated keys where possible (§5.3); typed secrets are entered once, write-only. Residual: the moment of typing. |
| H10 | **No `mlock`, memory may be swapped or dumped by the platform.** | Accepted; covered by H1. |
| H11 | **Audit lives beside the data.** Whoever can write the directory can rewrite the log. | Forwarding becomes part of the standard set-up, not an option "strongly recommended". |
| H12 | **PRF support.** Tested: Chrome with Google Password Manager, Edge with a phone (0004 §7). Not tested: Windows Hello, Firefox, Safari, hardware keys. With the passkey mandatory, a person without a PRF-capable authenticator cannot use the gate at all. | Test before promising; the enrol page already detects and says so. |
| H13 | **Restart at an unlucky moment** loses approved-but-running writes' state. | As today on a VM restart, only more often. Accepted: pending requests are not persisted (§11). |

Not a hole, but worth saying: the agent's position does not change at all. It still has an Entra token that is worth
nothing without its owner's activation, never sees a secret, an address or a runner, and cannot approve.

## 10. Order of work

1. **Store without the gate key.** KEK from PRF alone; store created at the first administrator's enrolment;
   recovery key shown once; offline `recover`; remove `systemd-creds`, `gate-key.pub`, `secrets init/grant`.
2. **Hosting.** Plain-HTTP listener, trusted-proxy setting, environment variables instead of `[server]` / `[entra]`,
   Dockerfile, health endpoint, deploy notes for App Service and plain Docker. After this step today's feature set
   runs as a container (targets still from an imported file).
3. **Policy in the UI.** Pages for allowlists, rw filters, sources, all target kinds; import of a TOML; policy seal;
   passkey always required; secret entry and "generate key" in the UI; binding as associated data.
   *(As built 2026-12-17: the policy in §12; secret entry, "generate key" and binding as associated data in §13, with the
   `secrets` CLI removed.)*
4. **Runners** *(as built: §14)*. Dialer interface in the executors, tunnel protocol, registration and approval, gate identity key, `via`, runner page,
   local destination list and log.
5. **Passbolt behind the passkey** (§5.5) *(built with step 3: `passbolt:account` is a record of the store; see credentials.md)*.
6. **Remove the VM variant**: TPM code, the file configuration, `deploy.md` rewritten *(done in the clean-up: `docs/installation/` and `scripts/install/` removed, `deploy.md` is the one guide, `hosting.md` absorbed into it; migrating the running gate is not done – nothing migrates by itself)*.

Steps 1–2 give "runs anywhere" quickly; 3 gives "nothing from a file"; 4 gives "no VPN".

## 11. Decisions

1. Policy seal (§6, item 2) – **decided 2026-12-17: yes.** It costs: policy changes only while the administrator is activated.
2. Gate identity key held in the store (§7.2) – **decided 2026-12-17: yes.** It costs: runners are usable only while somebody is
   activated, which is when they are needed anyway.
3. Recovery offline with the CLI (§5.4), not in the hosted UI – **decided 2026-12-17: yes.**
4. Passphrase as an alternative to the passkey – **decided 2026-12-17: no.**
5. Pending writes across a restart – **decided 2026-12-17: not persisted.** A restart loses them, as today.
6. Passbolt (§5.5) – **decided 2026-12-17: built now**, as part of this work, not left for later.
7. Stream multiplexer for the tunnel (§7.5) – **decided 2026-12-17: none for now.** One WebSocket per TCP stream.

Unverified: WebSocket lifetime and idle timeouts on App Service; file locking and latency on `/home` under load (atomic rename worked in the first deployment); how often
the platform restarts a single always-on instance; the forwarded-address header's exact form there.

## 12. As built: policy in the UI (step 3, 2026-12-17)

Code: `internal/gate/policy.go` (state, changes, rails), `internal/gate/seal.go` (seal, journal, files),
`internal/config/policy.go` (items, import / export, bootstrap), `internal/config/binding.go` (credential binding),
`internal/ui/settings.go` (pages). Tests: `internal/gate/policy_test.go`, `internal/ui/stored_test.go`,
`internal/ui/assignments_test.go`, `cmd/agent-gate/bootstrap_test.go`.

### 12.1 Bootstrap and policy

The **bootstrap** is `[server]` (URL, listen, TLS, directories, trusted proxy hops) and `[entra]`, from the
`AGENT_GATE_*` variables and an optional file. Everything else is **policy**. A bootstrap file that contains a policy
section (`targets`, `allowlists`, `rw_filters`, `sources`, `unlock`, `audit`, `passbolt`, `assignments`, `approval`,
`server.mcp_allowed_sources` / `ui_allowed_sources`) is **refused at start**, with the list of sections and the advice to
import it – silently ignoring it would leave an operator believing a file policy is in effect. `agent-gate check-config
<file>` checks a file as an import (bootstrap sections are reported as notes). An old `targets.json` is ignored with a
warning in the start log; `assignments.json` of an earlier version is read as the stored assignments. A gate whose store
was created before this step has no `policy.seal`: its first unlock reports a mismatch, and an administrator imports
the policy (or reviews and re-seals what is there).

Removed: `[approval]` (`passkey = "off" | "required"`), per-target `approval_passkey`, `[server] ui_targets`,
`targets.json`, the `agent-gate assignments` command, `Gate.Approve`. The configuration refuses the removed keys with a
message saying what replaced them. There is no minimum of one target: a new gate starts with an empty policy.

### 12.2 Stored form

Three files in the state directory, all written atomically (temporary file, fsync, rename, directory fsync), mode 0600:

- `policy.json` – `{"version": 1, "items": {kind: {name: {"definition", "changed_at", "changed_by", "changed_by_oid"}}}}`.
  Kinds: `settings` (one item, name `""`: `[server]` source restrictions, `[unlock]`, `[audit]`), `passbolt` (one
  item), `allowlists`, `rw_filters`, `sources`, `targets`. A definition is the TOML body of the item's table, exactly
  as the administrator wrote it; the whole set is validated together by the configuration's rules
  (`config.WithItems`) against the bootstrap.
- `assignments.json` – the role → target → right / rw filter map, the same format as before.
- `policy.seal` – `{"version": 1, "revision": n, "mac": hex}`.

### 12.3 A change

Every change – one item (create, update, delete), one assignment, an import, a re-seal, a restore – is **prepared**:
validated as part of the whole proposed policy, kept 15 minutes for the administrator who prepared it (at most 10 per
person), shown on a page with a diff, and **confirmed** with a passkey. The gate checks on confirmation, not the UI:

1. the person holds `agent-gate-admin`;
2. the person has a live activation, and the gate holds the seal key (§12.4);
3. a user-verified passkey assertion bound to `policy:<change id>` and the change's hash – SHA-256 over the complete
   proposed `policy.json` and `assignments.json` (for a re-seal: over the files found on disk) – by the code of write
   approvals; one use, the ceremony lives only in the server-side session;
4. the policy revision is still the one the change was prepared against (otherwise `conflict`); the editor also carries
   the hash of the item it showed;
5. the rails, again: the policy as a whole is valid; nothing still referenced is removed (an allowlist used by a target
   or an rw filter, an rw filter named by an assignment, a source used by a target's `put`, a target with assignments
   or named by a source) – the refusal lists the references; `ui_allowed_sources` must still admit the administrator's
   own address (otherwise the change would lock them out).

Then the files and the seal are written (§12.4), the new configuration takes effect at once (an atomic pointer, the
decider's catalogue, minters, Passbolt), pending writes on every target whose definition or anything it relies on
(allowlist, put sources, rw filters) changed are rejected, and the revisions of those targets go up so an approved
write never runs against another definition. One `policy` audit record per change: operation, item, old → new,
revision, the passkey used. Refusals of a non-administrator, without an activation, or of the passkey are `denied`
records (`policy_prepare`, `policy_apply`).

An administrator without any target may unlock on a gate with a stored policy (with `default_ttl`), since a new gate has
nothing assigned to anybody and every change needs an activation.

### 12.4 Seal construction and write order

    key = HKDF-SHA256(S, salt = none, info = "agent-gate policy seal v1")        (local.PolicySealKey)
    mac = HMAC-SHA256(key, "agent-gate policy seal v1\n" || uint64be(revision)
                           || for name in [assignments.json, policy.json]:
                                uint32be(len(name)) || name
                                || 0x00                                  (file missing)
                                 | 0x01 || uint64be(len(bytes)) || bytes (file present))

S exists only while the store is open: at its creation and inside an unlock. The gate derives the key there and keeps
it in memory while anybody's activation is live (it is dropped when the last activation ends). Writing the files
without a passkey therefore cannot produce a valid seal.

Write order of a change: (1) `policy.journal` – the full new content of both files (base64), the new revision and its
MAC, one atomic write; (2) each policy file, atomically (or removed); (3) `policy.seal`; (4) the journal is removed. At
the next verification a journal whose MAC verifies is completed (steps 2–4) and logged as a warning; one that does not
verify is ignored and reported. A crash therefore never leaves a pair that looks like tampering. Creating the store
seals the empty policy at revision 0.

### 12.5 Verification and the mismatch state

States: **unverified** (after start, nobody has unlocked yet), **ok** (verified at an unlock, or written by the gate
since), **mismatch**. The seal is verified inside every unlock, before the activation takes effect. Mismatch reasons:
the seal is missing, the MAC does not verify (a byte changed, a file added or removed, the revision changed), or the
revision is older than the one this process already had in effect.

On a mismatch: every target call of an agent is refused with `unavailable` and a neutral message (nothing about the
seal); approving a write is refused; the unlock itself succeeds (it opens only the store's records; Passbolt is not
logged into); one `error` / `policy_seal` record is written per mismatch (not per unlock); the settings page and the
seal page show a banner. The seal page shows a diff of the last verified policy (if this process still has it)
against the files on disk, and offers: **re-seal** the files on disk (the change is bound to their content hash; the
files are re-read at confirmation and must still be the same), **restore** the last verified policy, or **import**.
Each is a change with the passkey, audited (`reseal` records say so loudly). Ordinary changes are refused while
mismatched. The `Status` of a person (the dashboard) is not refused.

### 12.6 What acts before the seal is verified

Nothing is served to agents before an unlock. But three settings act from the start, read from the unverified files:
`ui_allowed_sources`, `mcp_allowed_sources` and audit forwarding. A mismatch at the first unlock reverts them: the UI
is open to every source (an administrator must reach it to repair; Entra and the passkey still guard it), MCP keeps
its restriction and is refused by the gate anyway, forwarding stops. A mismatch after this process verified the policy
reverts nothing: the verified restrictions and forwarding stay (§15). Passbolt is used only after verification. The
operator's free text of a target (description, agent notes) is not shown to agents until the policy is verified.

### 12.7 The former rules of UI targets

0002 had rules for targets defined in the UI only, because file targets were "deployed by a human". With every target
in the UI, the decisions are:

- **Credential binding applies to every target** (`config.CheckBinding`): the record's URI must name the target's
  address (http: scheme, host, port of `base_url`, and with `tls_server_name` also that name; ssh: `ssh://host[:port]`), an ssh
  record's username must be the access's user. That much stays: a credential goes only to the address and account it
  was stored for.
- **`tls_fingerprint` is allowed.** Before, it was refused for UI targets, since it disables the CA check for whatever
  host the target names. The pin in the target verifies the server's certificate.
- **The record does not repeat the policy (since 1.2.2, 2026-12-20).** Until then trusted reads, `extra_routes` and an
  `ro.prefix` other than sourcing a file under `/etc` needed an `agent-gate:read-only` line in the record's description,
  and a target with `tls_fingerprint` needed the same pin in it (`agent-gate:tls-fingerprint <sha256 hex>`). That came
  from 0002, where whoever stored a credential in Passbolt and whoever defined a target could be different people, and
  the record was the storer's say over what the target did with it. With 0006 every target is sealed policy, each
  change confirmed with an administrator's passkey and audited old → new. The lines were a second, manual copy of a
  decision the same administrators had already made, with nothing to stop them writing both. In practice they only
  caused `credential_binding` failures after a correct target was set up. So `config.CheckBinding` checks the URI (and,
  for a GitHub App, the host of `api_base`) and the ssh username only. This applies to both sources. A record in the
  gate's own store is sealed with a passkey just like the policy. A Passbolt record can be changed outside the gate,
  so asking it for more than the store would be backwards. Existing lines are harmless: they are labels the Secrets
  page and the audit show. What is given up: a person who can store credentials but cannot change the policy no longer
  vetoes a trusted read with their record. In a gate whose administrators also hold the secrets (the usual and the
  only supported setup, §13.3: an administrator confirms both), that veto never separated anybody. Where the account
  matters, give a trusted read an account that cannot write; that is the guarantee, the label never was.
- **Minted credentials are allowed**; a GitHub App's `api_base` host must match the record's URI host.
- **`approval_passkey`** is gone (approval always needs a passkey).
- An ro access still may not name an allowlist that an rw filter uses as its `ssh_allowlist`.
- Consequence: one record cannot serve two targets with different addresses or users; create one record each.

### 12.8 Residuals and open points

- **Rollback.** Whoever can write the directory can put back an *older* validly sealed state (files and seal, or a
  journal, of an earlier revision). Within one process the gate notices the lower revision; after a restart nothing
  remembers the latest revision, so it is accepted. Closing it needs a monotonic counter outside the directory (e.g.
  the revision in the store's own sealed data, or an external append-only log); not done. The audit record of every
  change (with its revision) is the check – another reason for forwarding (H11).
- **`passkeys.json` is outside the seal.** Somebody who can write the directory can add a passkey for an
  administrator's `oid`. Since the review (§15) such a passkey confirms nothing: every gesture must open the secret
  store. It can still be listed on the page and sign nothing; removing it is the person's own (no gesture needed for a
  passkey that holds no store).
- **Comments are not kept** across export / import (each definition is stored as written in the editor, but an
  import takes the tables, not the comments between them).
- **A stored policy that does not validate** any more (e.g. after an upgrade with a stricter rule) is not put into
  effect: the gate runs with the bootstrap only and the settings page names the problem; an import or a change repairs it.
- **Not built in this step:** entering secrets in the UI, "generate key", binding as associated data of the record
  (§5.3; built in §13); runners and `via` (§7); removing the VM documents (§10 step 6). The UI-side `Gate.SetAssignment` remains for a
  gate without a stored policy (tests) and is refused on one with a stored policy.

## 13. As built: secrets in the UI (step 3, continued, 2026-12-17)

Code: `internal/vault/local/store.go` and `crypto.go` (record format, binding), `internal/gate/secrets.go` (view,
changes, generation), `internal/vault/accountkey.go` (Passbolt account key check), `internal/ui/secrets.go` (pages).
Tests: `internal/vault/local/store_test.go`, `internal/gate/secrets_test.go`, `internal/ui/secrets_test.go`.

### 13.1 Record format and binding (file version 3; 4 since §15)

Each record is sealed on its own with HPKE (DHKEM X25519, HKDF-SHA256, ChaCha20-Poly1305) to the store's public
key, `info = "agent-gate local v3 record\x00"`, with associated data

```
"agent-gate record binding v3\x00" ‖ for each of
    kind, name, username, uri, description, public, added_by, added_by_oid, added_at (UTC, RFC 3339 nano):
    uint32 big-endian length ‖ bytes
```

`kind` is the name's prefix; the description carries the `agent-gate:read-only` and `agent-gate:tls-fingerprint`
lines, so both are bound (since 1.2.2 they are labels only, §12.7); `public` is the public half of a generated key (authorized_keys line, certificate PEM).
Length prefixes make the encoding unambiguous. The plaintext is the secret alone. The file's `version` is 3;
versions 1 and 2 are refused with a message naming the version – no migration (the secrets are entered again on
the Secrets page; nothing was in production).

### 13.2 A record that does not open

Unlock **continues**: a record whose AEAD check fails (binding, secret or name changed in the file, a record moved
under another name) is left out of the activation and returned to the gate, which writes an `error` audit record
`vault_record_broken` per record and shows it on the Secrets page (“does not open”) until it is entered again or
removed. A failing record never silently vanishes: it is named in the audit log and on the page, and a target using
it fails at use with "no such credential". Refusing the whole unlock instead would let anybody able to write one byte
of `secrets.json` take every credential away (a denial of service), without protecting anything more: the changed
record is never used either way. Store-level failures (the person's grant, the store key, the file's structure)
still refuse the unlock.

### 13.3 A change and its gesture

Add, replace, generate, the Passbolt account key and remove go through the same steps as a policy change (§12.3):
prepare → review page → passkey ceremony → apply, one attempt per ceremony, a prepared change kept 15 minutes, at
most 10 per person, only for the person who prepared it.

- **Prepare** checks the form (kind, binding, a key that parses, a passphrase that opens the Passbolt key, a
  certificate that matches its key), seals the record at once and wipes the plaintext. The prepared change holds the
  binding and the sealed record only; the plain secret exists in the gate only during that request.
- **Hash** = SHA-256 over length-prefixed fields: `"agent-gate secret change v1"`, operation, name, kind, username,
  URI, description, public half, added by (name, oid), added at, the digest of the record it replaces or removes, and
  the digest of the new sealed record (SHA-256 of its associated data and ciphertext). The hash is the passkey
  challenge's content hash (request id `secret:<id>`). It binds the randomized ciphertext, not a hash of the plain
  secret, so the hash shown on the page reveals nothing about a weak password.
- **Who confirms:** an administrator, with a passkey that **holds the store** (the ceremony offers only such passkeys,
  and the gate checks again after verification). A person whose passkey was never granted cannot write records.
- **Activation is not required.** Records are sealed to the store's public key; adding one needs no open store, and
  they are not part of the policy seal. The gesture already defeats a stolen session or a browser-driving agent
  (H4, H9). Requiring an activation would also deadlock a gate with Passbolt: it cannot be unlocked while the
  Passbolt account key is missing, and that key is entered here.
- **Apply** writes only if the record is still what the change was prepared against (digest), so two
  administrators cannot overwrite each other silently. A removal is refused (and re-checked at apply) while a target
  or the Passbolt connection uses the record; the refusal lists the users.
- **Audit** (`vault` records `record_added`, `record_replaced`, `record_generated`, `record_removed`): name, kind,
  username, URI, read-only, pins, public fingerprint (SSH SHA256, certificate SHA-256, OpenPGP fingerprint) and the
  change's hash; never the secret.

### 13.4 Generated keys

- **SSH:** Ed25519; the private key in OpenSSH format, unencrypted, sealed at once; the public line
  `ssh-ed25519 AAAA… agent-gate:<name>` is part of the record (and its binding) and stays visible and downloadable.
- **Service principal:** RSA 3072, a self-signed certificate (CN `agent-gate <name>`, client authentication, one
  year); the record's secret is the key (PKCS#8) and the certificate as one PEM bundle, as minting expects; the
  certificate is the public half, downloadable as PEM or CER. The existing expiry warning of minted credentials
  applies.
- **GitHub App:** not generated (GitHub creates the key); the form says to paste it.

### 13.5 Removed

- The `secrets` CLI (`add`, `seal`, `import`, `remove`, `list`, `revoke`, `passbolt-key`), the sealed bundle format
  and the CLI's own audit file. The binary keeps `serve`, `check-config` and the offline `recover`.
- `revoke` (taking the store from a person) exists in the UI already: the passkeys page's "Remove" in the list of
  people who hold the store. It now refuses to remove the **last** person who holds the store unless the
  administrator confirms that the recovery key is at hand (offline recovery is then the only way back); since 2026-12-18 the UI asks this as a question when *Remove* or *Remove all* is clicked for the last holder, not as a checkbox in the row.

### 13.6 Residuals

- The secret passes through the administrator's browser and the HTTP form parser (H9). Go strings cannot be wiped:
  the parser's copy lives until the garbage collector frees it; the gate's own copies are wiped.
- Records from Passbolt are not under this binding (their metadata is checked as before, 0002 §2).
- Who may write `secrets.json` can still **delete** records or roll the file back to an older valid state; the
  first is visible (missing record, audit of the failing target), the second is the rollback residual of §12.8.
- ~~Removing a person from the store has no passkey gesture.~~ Changed in §15: it needs a gesture with a passkey that
  holds the store, bound to the person and the recovery confirmation.
- A secret is entered with a passkey that holds the store; since §15 the gate also checks that the store it is sealed
  to is the store that passkey opens.

## 14. As built: runners (step 6, 2026-12-17)

Operator documentation: [docs/runner.md](../runner.md); the gate side behind a proxy: [deploy.md](../deploy.md) §3.1.

### 14.1 Packages

- `internal/tunnel/proto` – the wire: messages, signed transcripts, close codes, limits, key and destination
  formats. A leaf (the configuration imports it to parse runner keys).
- `internal/tunnel` – the gate's hub: the two endpoints, approved runners (from the policy), pending runners, the
  identity key while somebody is activated, `Dial(ctx, runner, host, port)` → `net.Conn`.
- `internal/runner` – the runner: file, key file, pure retry policy (`NextRetry`, table-tested), connection slots,
  status file, local log. `cmd/agent-gate/runner.go` is the CLI.
- `internal/exec`: `Dialer`; `sshexec.Spec.Dial` and `httpexec.Spec.Dial` (nil = the gate's own `net.Dialer`). Every
  executor call of the gate (ro ssh / http, rw ssh / http, put_file's source fetch and its ssh commands) gets the
  lease's dialer: nil for `via = "internal"`, else a dialer that only dials the target's own `host:port` and asks the
  hub. Minting (Entra, GitHub), audit forwarding and Passbolt stay direct.
- One new dependency: `github.com/coder/websocket` (no transitive dependencies; `NetConn` gives a stream as a
  `net.Conn`).

### 14.2 Wire protocol

WebSocket, subprotocol `agent-gate.runner.v1`, paths `/runner/control` and `/runner/stream`, no cookies (removed by
the router), no source restriction. Control messages are JSON text frames (≤ 64 KiB); stream data are binary frames
(≤ 1 MiB read limit, 32 KiB writes). Both sides ping every 30 s (20 s to answer).

Handshake, the same on both paths:

1. gate → `challenge {v, nonce_g}` (32 random bytes);
2. runner → `hello {v, purpose, key, instance, nonce_r, gate_url, open_id, info, sig}`; `sig` is the runner key's
   Ed25519 signature over `"agent-gate runner hello v1"` ‖ purpose ‖ nonce_g ‖ nonce_r ‖ key ‖ instance ‖ open_id ‖
   gate_url ‖ SHA-256(info) (each field length-prefixed). `gate_url` must be the gate's configured URL; `info`
   (machine, version, connections, destination list) is for the approving person and proves nothing;
3. the gate verifies the signature, then: unknown key → pending, close 4001; dismissed / removed → 4004; disabled →
   4003; too many new keys → 4029 `retry-after=N`; a forged hello → 4002 (and a failure counted against the source);
4. control: `welcome {runner_id, name, ready}`, then – while the gate holds its identity key – `proof {sig}` with the
   gate key's signature over `"agent-gate gate proof v1"` ‖ purpose ‖ runner id ‖ runner key ‖ nonce_g ‖ nonce_r ‖
   open_id ‖ gate_url. Without the key the connection stays up idle (`waitingForGate`); the proof follows at the next
   unlock. `gate {ready}` tells the runner when the key goes and comes back (display only);
5. stream: the gate matches `open_id` (random 128 bits, single use, 15 s, only for the runner it was sent to), answers
   with the same kind of proof bound to `open_id`, and the connection becomes the `net.Conn` handed to the executor.

An open: gate → `open {id, host, port, sig}` on one proven control connection (round robin), `sig` by the gate key
over `"agent-gate open v1"` ‖ runner key ‖ that connection's nonce_g ‖ nonce_r ‖ id ‖ host ‖ port. The runner checks:
the connection is proven, the signature, the id not seen before on that connection, the destination on its list
(literal; host case-insensitive), its stream limit; then dials (10 s), opens the stream connection, verifies the
gate's proof on it, and copies. Any failure → `refused {id, reason}` with a class: `not_proven`, `bad_signature`,
`not_allowed`, `dial_failed`, `timeout`, `busy`, `stream_failed`.

Nothing in the protocol depends on clocks (nonces, not timestamps). A recorded open is useless on another
connection (other nonces) and refused on its own (id seen); a recorded proof or hello is bound to nonces that never
repeat.

### 14.3 What the agent and the audit see

A failed open is a `*tunnel.OpenError`: its `Error()` is a neutral sentence (no runner, no address, no reason), and
the gate maps it to `unavailable` with a neutral message (ro calls, put_file's source fetch) or that sentence in a
step's result (rw, put). The audit gets an `error` / `runner_open` record with the runner, destination and reason
(`offline`, `waiting_for_gate`, `gate_locked`, `gate_busy`, `open_timeout`, `cancelled`, `connection_lost`,
`stream_refused`, or the runner's class). Every audit record about a call (`ro`, `rw_request`, `rw_result`, `error`,
`denied`) on a target with a runner carries `via`. `list_targets`, the help sheets and the agent's errors never contain
`via`. Runner events (`pending`, `connected`, `disconnected`, `replaced`, `dismissed`) are audit records of type
`runner`; approving, disabling and removing are `policy` records like any other item.

### 14.4 Policy

A new kind `runners` (`[runners.<name>]`: `public_key`, `disabled`, `description`), sealed and changed with the
passkey like every item; exported and imported. Rules: a name like a target's, not `internal`; one key is one runner;
a target's `via` must name an approved runner (or `internal`); `http://` with a runner is refused (H6); a runner still
named by a target cannot be removed (the existing reference rail). The Runners page approves with a new item
(`public_key` as the runner presented it) and disables / enables by rewriting the item; the change page and the
passkey are the usual ones. The page "Targets in effect" shows where each target is reached.

### 14.5 The gate's identity key

Record `gate:identity` of the store (reserved like `passbolt:account`): the Ed25519 seed as the secret, the public key
as the public half, and in the description `agent-gate:identity-mac <hex>` – HMAC-SHA-256 of the public key under
HKDF(seal key, "agent-gate gate identity mac v1"). Generated at store creation; a store created before this step gets
one at its next unlock (written with "no record yet" as the expected state, so two unlocks at once cannot both
write). At every unlock the record is taken out before the credentials are loaded (it never reaches the vault, the
Secrets page, the masks or a secret change), its MAC is checked, and only then is the key handed to the hub. Anybody
can seal a record to the store's public key; only an opened store can produce the MAC, so a substituted record is
refused (audited; the Runners page says so; runners stay `waitingForGate`).

**Lock.** When the last activation ends (a new `vault.OnEnd` hook – `OnWipe` also fires on every re-activation), the
hub drops the key, closes every stream and tells the control connections; proofs already given stay valid for their
connection, but nothing can be opened without the key. **Consequence:** a long rw step or put through a runner is cut
off when the last activation ends during it (the same moment its credentials are wiped).

### 14.6 Limits

Gate: 16 live streams plus waiting opens per runner, 16 waiting opens per runner and 256 in total (`gate_busy`), 15 s
per open, 64 control messages queued per connection (a connection that does not read them is closed), 16 control
connections per runner, 32 pending runners (the least recently seen goes), pending forgotten after an hour, 10 new
pending per 10 minutes, 30 failed handshakes per source (IPv4 address / IPv6 /64) per 5 minutes → HTTP 429 before the
upgrade, a dismissed key refused for 24 h. Runner: `max_streams` (16), `idle_timeout` (10 min), 256 destinations.
Stream data go through fixed buffers (32 KiB per direction) with TCP / WebSocket backpressure: nothing is queued
without bound.

### 14.7 One key, one runner

A hello carries a random `instance` per runner process. A control connection with another instance than the set in
use replaces that set: the old connections are closed with 4005 and their streams with them, audited as `replaced`.
The old process treats 4005 as `rejected` (60 s): two processes with one key take turns, visibly in the audit log.

### 14.8 Not done, and holes

- **No passkey for dismissing** a pending runner (nothing of it is policy; it only refuses the key for a day).
- **No UI to replace the identity key**; the procedure is manual (remove the record from `secrets.json`, unlock,
  update every runner), docs/runner.md §5. A deleted record is regenerated at the next unlock (audited as
  `gate_identity`): a writer of `secrets.json` can force a new key – a denial of service for runners, not a takeover,
  since runners keep the old `gate_key`.
- **The destination list on the page is what the runner reports.** The runner alone enforces its file; a taken-over
  runner can report anything (and can drop or delay its streams, never read or alter them – I1 holds).
- **A target's host must be written as the runner's list has it** (`10.0.0.5` and `nas.lan` are different strings even
  if one resolves to the other); deliberate (no resolution in the comparison).
- **A runner is not pinned to a source address**; the key is the identity. A stolen runner key can connect as that
  runner from anywhere (and replace the real one, audited) – it then sees ciphertext and can drop streams.
- **No multiplexer**: one WebSocket (one TLS handshake) per stream, as decided.
- The gate's proof is per connection and per open; it is not repeated during a long stream.
- The race detector could not be run on the development machine (no C toolchain for cgo); the tests were run
  repeatedly instead.

## 15. Review of the whole (2026-12-17)

An adversarial review of the whole branch, against: the agent with an MCP token (a), an agent driving a signed-in
administrator's browser without a passkey gesture (b), write access to the state directory without a passkey (c), a
member (d), an unauthenticated client (e), a rogue runner (f), an imposter gate (g), a client bypassing the trusted
proxy (h). The trade-offs of §9 (H1–H13) were not counted as findings.

### 15.1 Findings and fixes

| # | Severity | Finding | Fix | Test |
|---|---|---|---|---|
| 1 | High | A passkey written into `passkeys.json` (c) could confirm policy changes and secret changes and approve writes in a session driven by (b): only its registration was checked | every gesture that confirms something is a *holder gesture*: the ceremony asks for the PRF output, which must open the person's entry of the store (`gate/holder.go`); approving, policy and secret changes, removals | `gate/review_test.go` `TestPlantedPasskeyCannot*` |
| 2 | High | (c) could replace the store's key pair in `secrets.json` (new public key, every person's store-key box re-sealed to it): the next unlock opened the attacker's store, its key keyed the policy seal (a forged policy then verified) and new secrets were sealed to the attacker | file version 4: the person key's AAD binds the store's public key, and the opened person key must match its public key; a gesture compares the store key it opens with the one in memory (`vault_substituted`); a secret is written only when sealed to the store the passkey opened | `vault/local/store_test.go` `store substituted with every grant`, `person public key replaced`, `TestEnrollKeyProvesThePublicKey` |
| 3 | High | A grant sealed the store to the waiting entry's public key as read from the file: (c) could put a key of their own there and receive the store at the administrator's next grant | a grant seals only to an entry this process saw enrolled with its passkey (`localVault.confirmed`, `Store.GrantTrusted`); otherwise the person enrols again (`ErrUnconfirmed`, refused before the gesture) | `TestGrantOnlyToConfirmedEnrolment`, store tests |
| 4 | High | Lock-order inversion: `verifyPolicy` took `pol.mu` then `defMu`, a write request's checks `defMu` (read) then `pol.mu`: an unlock during agent traffic could deadlock the gate | `verifyPolicy` takes `defMu` first | `TestVerifyPolicyLockOrder` (fails within 60 s with the old order) |
| 5 | Medium | (b) could take the store from people (`RemoveVaultPerson`), remove all of a person's passkeys (which also removed their store entries without the last-holder check) and remove a passkey that holds the store, without a gesture | holder gesture bound to the action, the person and the recovery confirmation; the last-holder check on every removal path | `TestLocalVaultGrantAndRemove`, `TestLocalVaultRemoveLastHolder`, `TestPasskeyManagement`, UI tests |
| 6 | Medium | An unlock that finished after a lock installed the seal key and the gate's identity key with nobody activated | dropped again when the vault is not loaded after the unlock | – (race window; reviewed) |
| 7 | Medium | A seal mismatch lifted the UI source restriction and stopped audit forwarding even when this process had verified the policy: (c) could open the UI and silence forwarding by changing a byte | only a policy never verified since the start is reverted; the `policy_seal` record says which | `TestMismatchAfterVerificationKeepsSources` |
| 8 | Medium | Target descriptions and agent notes (unverified operator text) were served to agents before the seal was verified or while it mismatched | `Gate.operatorText`: left out unless the seal is ok (or there is no stored policy) | `TestMismatchAfterVerificationKeepsSources` |
| 9 | Medium | The runner hub refused every connection from a source over the failure limit before the hello: junk from a shared address kept approved runners out | the limit is decided after the hello: approved keys are served, others refused | `TestHubFailuresPerSource` |
| 10 | Low | Runners were matched by their 64-bit id only, never the whole key; a pending entry could be taken over by another key with the same id | whole-key comparison for control, stream and pending | `TestHubComparesTheWholeKey` |
| 11 | Low | An older journal could be replayed after a verification and rewritten | a journal older than the verified revision is ignored (noted) | reviewed |
| 12 | Low | `put_file` errors used `err.Error()` and could show a runner's details to the agent | `stepError` as in other steps | reviewed |
| 13 | Low | An identity record that does not open gave "storing … failed: conflict" | names the record and the repair | reviewed |
| 14 | Low | `Hub.Close` could race a closer's `WaitGroup.Go` | closers started after `Close` run untracked | `go test -count=3` |
| 15 | Low | Settings example `tcp+tls://` (not a valid scheme); dead `shortHash` | `syslog+tls://`; removed | – |

Existing `secrets.json` files of version 3 are refused (no migration; nothing in production): the store is created
again and the secrets entered again. Every gesture now needs a passkey enrolled for the store (PRF); a person who
registered a passkey but does not hold the store cannot approve.

### 15.2 Residuals that remain open

| Severity | Residual |
|---|---|
| Medium | Rollback to an older validly sealed state across a restart (§12.8) – unchanged |
| Medium | The offline `recover` command grants to the waiting entry of the file it is given without the enrolment check: run it on a fresh copy, after checking who waits |
| Low | Social engineering of a grant: an administrator grants to whoever is waiting under a person's name; the page shows the passkey's label and date only |
| Low | A passkey written into `passkeys.json` is listed on the person's page (it confirms nothing) |
| Low | Runner side: one goroutine per open before the checks (`runner.go`), the hello names the destination list before the gate has proven itself, the Runners page shows the key the runner reported |
| Low | Pending runner registrations can be churned by many keys (bounded, rate-limited; an approved runner is unaffected) |
| Low | `trusted_proxy_hops ≥ 1` with the gate also directly reachable lets a client choose its source address; only documented (deploy.md) |
| Low | `SameDest` compares host names with Unicode case folding |
| Low | Lock, lock-all, rejecting a write, dismissing a pending runner, confirming the recovery key and exporting the policy need no gesture (none grants anything) |

To verify by hand: a real browser with a real passkey (registration, creating the store and unlocking were done in the first deployment, 2026-12-18; still to do: PRF on every other gesture – approve, policy change, secret change,
removals), the gate on App Service behind its proxy (it runs there; WebSockets not yet tried), and a real runner (approval, an imposter gate, a shared address).

## 16. As built: services and releases (2026-12-17)

`agent-gate service install|uninstall|start|stop|status --mode gate|runner` runs the gate (`serve`) or a runner as one mechanism on both
OSes: a Windows service (the binary speaks the SCM protocol itself, `golang.org/x/sys/windows/svc`; account `NT SERVICE\<name>`, data directory
closed to Administrators, SYSTEM and that account and read back; logs in a size-capped file and the Event Log; recovery actions restart it) and a hardened
systemd unit generated from one template (copies in `packaging/systemd/`, kept equal by a test). `serve` and `runner` now end on a context
(`serveRun`, `runnerRun`), which the service handler cancels on Stop and Shutdown; a server that stops by itself now exits 1 (it exited 0 before, which
`Restart=on-failure` would not restart). `.github/workflows/release.yml` builds four static binaries and `SHA256SUMS` from a tag `v*`
(`agent-gate version`); `ci.yml` vets, tests and cross-builds. Operator text: [deploy.md §4.4](../deploy.md), [runner.md §7](../runner.md).
**Not run:** the Windows service and the systemd unit on real machines, and the workflow on GitHub – unit tests and local cross-builds only.

**Hosting: options recorded; the first deployment (2026-12-18) uses (1); the others stay open.** (1) App Service / a container behind
the platform's TLS; (2) an own server reachable on 443 – a certificate from an external ACME client, or issuance built into the gate
(`tls = "acme"`, `autocert` with TLS-ALPN-01, host of `server.url` only, cache in `state_dir/acme`; **built, never run against a real CA**, cannot do DNS-01); (3) an own server not reachable from the internet – Let's Encrypt
DNS-01 through an external client (win-acme, certbot, lego) writing `tls_cert`/`tls_key`, or a company CA. A cloud MCP connector needs (1) or (2);
a self-signed certificate works in none (WebAuthn); runners need the gate's URL outbound on 443. Comparison: [deploy.md §4.5](../deploy.md).
