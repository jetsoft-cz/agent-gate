# 0006 – The gate as a hosted service: no VM, no TPM, everything in the UI, runners for private networks

**Kind:** enhancement – a planned development of the tool, with the choices made along the way
**Status:** agreed 2026-12-17 (decisions in §11); nothing implemented, nothing verified on a real App Service (§11)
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
| `agent-gate.toml` on the VM | four environment variables; the rest in the UI |
| CLI on the VM (`secrets`, `assignments`, `enroll`) | UI pages; the CLI keeps `serve`, `runner` and an offline `recover` |
| first access through `gate-key.pub` (0004 §9) | the store is created when the first administrator enrols a passkey (§5.2) |
| Passbolt account key sealed to the TPM | an ordinary record in the store, opened by the passkey (§5.5) |
| gate inside the network, VPN to sites | gate on the internet, runners connect out (§7) |
| TLS certificate files, own listener | plain HTTP behind the platform's TLS; own TLS stays possible for plain Docker |
| `mlock`, no swap | not controllable on a platform service – dropped, stated in the threat model |

Entra stays as it is: sign-in to the UI, bearer tokens for MCP, roles. Who is an administrator and who holds which
scope role is still decided in Entra, outside the UI (P1 of 0005).

## 4. Hosting

- **One instance, always on.** Activations, the opened store and pending requests live in memory. Two instances
  would each see half. App Service: one instance, *Always On*, no scale-out, no scale-to-zero plans (Container Apps
  with zero replicas would drop runner connections and activations).
- **Restarts are more frequent than on a VM.** The platform restarts containers for its own maintenance. Every
  restart ends every activation; people unlock again with a passkey. Pending, not yet approved writes are lost (§11).
- **One persistent directory.** App Service `/home` (Azure Files) or a Docker volume. Today's files (JSON, written
  by atomic rename) work on it; no database is needed. The audit log goes to that directory, to stdout (the
  platform's log stream) and, as today, to a syslog receiver.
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
key **once**, for the person to store offline. Until that page is confirmed the gate serves nothing else. Further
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
(including those with minted credentials), unlock times, the approval policy, audit forwarding, source restrictions.
A one-off **import** reads an existing `agent-gate.toml` on the first set-up.

This ends I4 as written ("deployed by humans; nothing reachable by an agent can change it"). The replacement:

> **I4′** Policy – what a target is, how its read is guaranteed, where a credential may go, who gets what – changes
> only by an administrator's passkey gesture bound to that exact change. A UI session alone, an MCP token, or write
> access to the stored files cannot change it.

Three mechanisms carry it:

1. **Passkey per change**, always. `[approval] passkey = "off"` no longer exists; an administrator without a
   passkey can change nothing.
2. **Policy seal.** All policy files are covered by one MAC keyed from S. A change needs the
   administrator's activation (S is open) and rewrites the MAC. At every unlock the gate verifies it; on a mismatch
   it serves nothing and says so. Without this, anybody who can write the storage account – a far larger circle than
   the gate's administrators – can loosen an allowlist or add an assignment and nobody approves it.
3. **Credential binding in the record** (§5.3), so that even a validly changed target cannot carry a credential to a
   host the credential was not entered for.

The administrator becomes more powerful than today: before, an admin could map roles to existing targets; now an
admin can define an allowlist. The checks are Entra's control over who is admin, the passkey per change, and one
audit record per change with old → new. A second administrator's approval for policy changes is possible later; it
is not proposed now (a one-person deployment could not use it).

## 7. Runners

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
4. **Runners.** Dialer interface in the executors, tunnel protocol, registration and approval, gate identity key, `via`, runner page,
   local destination list and log.
5. **Passbolt behind the passkey** (§5.5).
6. **Remove the VM variant**: TPM code, the file configuration, `deploy.md` rewritten; migrate the running gate.

Steps 1–2 give "runs anywhere" quickly; 3 gives "nothing from a file"; 4 gives "no VPN".

## 11. Decisions

1. Policy seal (§6.2) – **decided 2026-12-17: yes.** It costs: policy changes only while the administrator is activated.
2. Gate identity key held in the store (§7.2) – **decided 2026-12-17: yes.** It costs: runners are usable only while somebody is
   activated, which is when they are needed anyway.
3. Recovery offline with the CLI (§5.4), not in the hosted UI – **decided 2026-12-17: yes.**
4. Passphrase as an alternative to the passkey – **decided 2026-12-17: no.**
5. Pending writes across a restart – **decided 2026-12-17: not persisted.** A restart loses them, as today.
6. Passbolt (§5.5) – **decided 2026-12-17: built now**, as part of this work, not left for later.
7. Stream multiplexer for the tunnel (§7.5) – **decided 2026-12-17: none for now.** One WebSocket per TCP stream.

Unverified: WebSocket lifetime and idle timeouts on App Service; atomic rename and file locking on `/home`; how often
the platform restarts a single always-on instance; the forwarded-address header's exact form there.
