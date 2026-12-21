# 0008 – Single-user gate: no identity provider, the owner's passkey only

**Kind:** enhancement – a planned development of the tool, with the choices made along the way
**Status:** built (1.3) – §4 describes it as built
**Builds on:** [design.md](../design.md) §3 (people and identity), §9 (UI), §12 (threat model); [0004](0004-local-secret-store.md) (the store and its passkeys); [0006](0006-hosted-gate-and-runners.md) §15 (gestures with a passkey that holds the store)

## 1. Problem

Every gate so far needs a Microsoft Entra tenant: two app registrations, app roles, a tenant to sign in to. For one
person running the gate for their own agents in a home or lab network that is most of the setup work, and signing in
to Microsoft before unlocking with the passkey adds nothing the passkey does not already prove: the person is the
same, the device is the same.

## 2. What it is

A configuration value, nothing else:

```toml
[server]
auth = "single-user"      # default "entra"; env AGENT_GATE_AUTH
```

With it the gate has **no identity provider**. It has one person – the **owner** – who is the administrator, and
who signs in to the UI with a passkey. The MCP endpoint takes no token: whoever reaches `/mcp` acts as the owner.
Everything else – targets, roles and assignments, the secret store, UNLOCK, approval of writes, gestures, the audit
log – works exactly as on an Entra gate.

Meant for: one person, on an **internal network**, who accepts that the network is the boundary of `/mcp`
(§5 (a)). Not meant for the internet, nor for a team (use Entra).

## 3. Why the MCP endpoint takes no token

A locked gate does nothing and shows nothing: every tool – `list_targets`, `ro_exec`, `ro_http`, `rw_request`,
`rw_status`, and `gate_help` for a target – answers "locked" before it looks at the policy, whether the target exists
or not; the `gate_help` index lists the topics but no target. Only the generic help (tools, topics, the operational
limits of the configuration) is served. No target is reached, no credential is loaded. An unlocked
gate reads through the owner's `ro` targets and accepts **requests** for writes, which run only after the owner
approves each one in the UI (with the passkey where the target says so). An OAuth flow in front of `/mcp` would need
either an authorization server inside the gate (consent page signed with the passkey, tokens, refresh) or a static
token copied into every agent – both are future work (§7). The owner chose: no token, and the network plus
`mcp_allowed_sources` as the boundary.

## 4. Design as built

### 4.1 Configuration

- `[server] auth` = `"entra"` (also when empty – unchanged behaviour) or `"single-user"`; `AGENT_GATE_AUTH`
  overrides it. Any other value is a bootstrap error.
- With `single-user`, any Entra setting – `[entra] tenant_id`, `client_id`, `mcp_scope`, `mcp_client_ids` or
  `AGENT_GATE_ENTRA_*` / `AGENT_GATE_MCP_CLIENT_IDS` – is a bootstrap error (a half-configured gate never starts).
- `server.auth` is a bootstrap key: an imported policy ignores it.
- At start nothing of Entra is created (no discovery, no verifier, no authenticator); the gate does not talk to
  Microsoft at all.

### 4.2 The owner

`access.Owner()`: OID `00000000-0000-0000-0000-000000000000`, name `owner`, roles `agent-gate-admin` and
`agent-gate-scope-owner`. The decision logic of `internal/access` is unchanged – the owner gets what the
assignments of `agent-gate-scope-owner` give. The settings page says so and fills in that role in the "new role"
form; at start the gate warns about every assignment on another role (it never applies).

### 4.3 Signing in to the UI

- The sign-in page offers **Sign in with passkey**. `POST /admin/login/begin` (same origin, rate limited – below)
  starts an assertion of the owner of its own kind (`login`, its own challenge label – it never finishes as an
  approval, a vault ceremony, a gesture or the step-up, nor they as a sign-in; user verification required).
- The pending ceremony stays **on the server**, in a table keyed by a random token that the browser gets in the
  `__Host-agate-login` cookie. Nothing of the ceremony reaches the browser in clear (the credential IDs of up to ten
  passkeys do not fit a cookie anyway). The table is bounded: expired entries go first; one exact address has at most
  64 sign-ins in flight (a further start from it is refused with 429 – nobody else's entry is evicted); only at the
  global bound (4096) is the oldest entry replaced.
- **Rate limits** (begin, finish and setup start count, per minute): a browser that signed in before carries a device
  cookie (`__Host-agate-device`, a random id with an HMAC under a key of this process, one year): it counts against
  its own budget of 20, which nobody else can spend. Otherwise the exact address counts – 30 per IPv4 address or IPv6
  /128 – and for IPv6 additionally 300 per /64, so that one host of a /64 cannot lock out the others while a whole /64
  still cannot flood. What remains is §5 (h).
- The anonymous sign-in page reads the setup state at most every 2 seconds and shows only *whether* setup is open
  (virgin, or a permit waits). A problem deciding it is shown as "Setup is not available" – the detail goes to the
  server log, once per distinct problem; the permit's expiry is never shown.
- `POST /admin/login/finish` (same origin, rate limited) takes the entry out of the table first, then the
  gate verifies the assertion once (the ceremony's one-use set). Success starts a session (§4.5) and writes a
  `ui_login` record with the passkey and the source address; failures are audited within the gate's budget for
  unauthenticated requests (then one `audit_suppressed`).
- Registering another passkey needs a **step-up**: a fresh assertion of a registered passkey, its own purpose
  (`POST /admin/passkeys/step-up/begin`, `POST /admin/passkeys/step-up`), whatever the session's age. It sets the same
  one-time "may register" mark as Entra's fresh sign-in.

### 4.4 First setup, and the way back

**Virgin** = no passkey of anybody **and** no secret store (`secrets.json`). Any error reading either is "not
virgin" (the sign-in page says setup is not available; the server log says why).

- While the gate is virgin the sign-in page offers **Set up this gate: register the first passkey**. `POST
  /admin/setup` (same origin, rate limited) creates a **setup session** – its own cookie `__Host-agate-setup`, at most
  10 minutes, its own form token – that can do one thing: register a passkey for the owner (`GET /admin/setup`,
  `POST /admin/setup/register/begin`, `POST /admin/setup/register`). No other route knows setup sessions.
- The gate decides "open" again on every step and once more under a lock at the finish: of setups running
  concurrently exactly one registers; the others are refused. The winner's setup session ends and an owner session
  starts; next comes the secret store (My passkeys → enrol), as on any gate.
- **Lost passkeys.** On the gate's host: `agent-gate allow-passkey [--ttl 15m]` writes a one-time **permit**
  (`state_dir/passkey-permit.json`, at most 1 hour) and prints a one-time **code** (12 characters, Crockford base32,
  shown as `XXXX-XXXX-XXXX`; about 60 bits). The file holds only a salted SHA-256 of the code; the code is printed
  once and never logged. While the permit is valid the sign-in page offers **Register a new passkey** with a field for
  the code; `POST /admin/setup` opens the setup path only with the right code (constant-time comparison). Wrong codes
  are counted per permit: after 5 the permit is **void** – removed, audited (`permit_void`), and never honoured again
  by this process; every attempt also counts against the rate limits of §4.3. The first registration consumes the
  permit. A grant holds only for the permit it was given for (a replaced permit voids it).
- The file is written atomically: a temporary file in `state_dir` is given to the owner of `state_dir` **through its
  open descriptor** (`fchown`, when run as root) before it is renamed into place – nothing path-based after that. The
  gate honours a permit only if it is a regular file (`lstat`: no symlink, no directory) that it opened as the same
  file, and on Unix only with mode 0600 or narrower; anything else keeps the setup closed (the reason to the log). An
  expired permit is removed when found; a malformed one, or one further ahead than 1 hour, is refused. If a used,
  void or expired permit cannot be removed, the gate remembers it as void for as long as it runs, logs a warning and
  writes an audit record.
- **What the permit leaves behind.** The passkey registered with it **stays**: it signs in like any other passkey of
  the owner. Its registration **ends every other UI session** (a stolen cookie included). It does not hold the secret
  store. To give it the store: enrol it (My passkeys), then
  `agent-gate recover <copy of secrets.json> 00000000-0000-0000-0000-000000000000` – it lists the owner's passkeys
  waiting for the store (credential id, label from `passkeys.json`, time of enrolment) and grants **only those the
  operator chooses**: by number at a terminal, or `--credential <id prefix>` (repeatable) / `--all` when not at a
  terminal; with no choice nothing is granted. Then enter the **recovery key** and put the copy back. Without the
  recovery key the store is lost – delete `secrets.json` and set the secrets up again (the targets and the policy
  stay).
- **The last passkey cannot be removed** (nor all of the owner's passkeys at once from the people list): without one
  nobody can sign in, and removing passkeys must never make a gate "virgin" again without the host's gesture. Remove
  passkeys one by one while another stays.
- **Every removal of a passkey is confirmed with a passkey** of the owner (one that holds the store when the removed
  one does, as on every gate; any registered one otherwise), and a removal **ends every other UI session**.

### 4.5 Sessions

- The owner's UI session lasts **30 days** (server-side expiry and the cookie's `Max-Age`); an Entra session stays 12
  hours. The value is per mode (`ui.Server.sessionTTL`). Sessions stay in process memory: a restart ends them.
- The cookie keeps its attributes: `__Host-`, `Secure`, `HttpOnly`, `SameSite=Strict`.
- A setup session is 10 minutes and becomes an owner session only by registering the passkey.

### 4.6 MCP

- Every request is the owner. No protected-resource metadata (`/.well-known/oauth-protected-resource*` → 404), no
  `WWW-Authenticate`.
- The cap on sessions (20, the oldest closed) is per **exact client address** (IPv4 address or IPv6 /128) instead
  of per person: a client cannot close the sessions of another address. Clients behind one shared address (NAT, a
  proxy without `trusted_proxy_hops`) share the cap.
- Every audit record from the MCP side carries the source address (resolved by the router, `trusted_proxy_hops`
  applies); a client's own header carrying a source is removed. A write request keeps its source; the request page
  shows it ("Submitted from").

### 4.7 Browser attacks

`/mcp` without a token is reachable from any web page a browser on the internal network opens. Two checks, single-user
mode only:

- **Host**: `/mcp`, the metadata paths and `/admin` answer only when `Host` is the host (and port) of `server.url`;
  anything else is 421. This defeats DNS rebinding (a page of `attacker.example` whose name now resolves to the
  gate). **A reverse proxy must pass the public Host header** (most do; nginx: `proxy_set_header Host $host;`).
- **Origin** on `/mcp`: any `Origin` header other than the gate's own origin – `null` included – is 403. No CORS
  header is ever sent. A browser always sends `Origin` on a cross-origin `POST` and on `fetch`, so a page elsewhere
  cannot drive the MCP endpoint, not even "blind". A request a browser marks `Sec-Fetch-Site` other than `same-origin`
  or `none` is refused too (403), with or without `Origin`; agents send neither header.
- The UI keeps its own checks (same origin on every `POST` – `Origin` and `Sec-Fetch-Site` – plus the session's
  CSRF token) and applies the same-origin check to its new unauthenticated routes (sign-in, setup).

### 4.8 What the operator sees at start

- that the gate runs without an identity provider, and that `/mcp` is unauthenticated (whoever reaches it acts as the
  owner when unlocked);
- `warning:` when the policy in effect has no `mcp_allowed_sources` – at start and whenever the policy changes to
  that;
- `warning:` while the gate is virgin (setup is open to whoever reaches `/admin` first) or a permit is pending;
- `warning:` for assignments on roles other than `agent-gate-scope-owner`.

## 5. Threat model – honestly

(a) **An unlocked gate serves whoever reaches `/mcp`.** Any process or person on a network that can reach `/mcp`
(within `mcp_allowed_sources`) reads through every `ro` target the owner has, for as long as the gate is unlocked, and
can **submit** writes. Writes still run only after the owner approves exactly what will run – so look at "Submitted
from" and at the content before approving anything you did not ask for. Restrict `mcp_allowed_sources` to the agents'
addresses, keep unlocks short and read-only when writing is not needed.

(b) **First setup is trust on first use.** Until the first passkey is registered, whoever reaches `/admin` first
becomes the owner. Set the gate up right after the first start, before it is reachable by others; the start log warns
while the gate is open.

(c) **Root on the host (or the state directory's owner) can enrol a passkey** with `allow-passkey` (they see the
code; anybody else must get it from them, and has 5 tries) – and read
`state_dir` anyway. It cannot open the secret store without a passkey that holds it or the recovery key. This is the
same H1 as on every gate: whoever controls the deployment controls the gate's code.

(d) **Per-person limits are shared.** Pending requests, OTP lockouts, unlock levels and the session cap of the MCP side
all belong to the one owner (the MCP session cap per source address). One noisy agent can fill the owner's pending
requests and so block the others.

(e) **Host and Origin checks** (§4.7) stop web pages in a browser on the network – including DNS rebinding – from
using `/mcp` or the UI. They do nothing against non-browser clients on the network: those are exactly what `/mcp`
serves, and the network is the boundary (a). A proxy that rewrites `Host` breaks the gate (421) until it passes the
public Host.

(f) **Not for the internet.** No token on `/mcp` means a gate on a public address serves anybody who finds it while it
is unlocked. Use an Entra gate there.

(g) **A stolen browser profile or session cookie gives UI access for up to 30 days** – until a restart, until that
browser signs out, or until the owner removes a passkey or registers one with a permit (both end every other
session). With it somebody **can**: see everything the UI shows (targets, policy, assignments, requests with their
content, the audit log – never a secret value); approve or reject writes of targets that do not ask for a passkey at
approval; while the gate is unlocked, open or close targets within the unlock, drop it to read-only or lock it (which
can also be used to disturb the owner); prepare policy changes. It **cannot**: unlock the gate; approve a write of a
target with `approval_passkey = true`; register another passkey (step-up with a passkey); remove any passkey (every
removal asks for a passkey); enrol a passkey for unlocking or grant the store; and – once the secret store exists –
apply a policy change or change a secret (each asks for a passkey that holds the store). Targets whose writes matter
should keep `approval_passkey = true`.

(h) **Rate limits before sign-in are per address.** Nothing is authenticated before the sign-in, so the limits of
§4.3 key on what a client shows. A browser with a device cookie has its own budget. Without one – a new browser, a
cleared profile, or any browser after a restart (the device key lives in memory) – a neighbour **behind the same
IPv4 address** (NAT, a shared proxy without `trusted_proxy_hops`) who keeps above 30 starts a minute keeps the owner
at 429 for as long as they keep it up; on IPv6 that takes the same /128, or the whole /64 (300 a minute). The audit
records the refusals within its budget. On an internal network such a neighbour is identifiable; there is no
defence in the gate beyond this.

## 6. What did not change

The Entra mode: the same routes, the same sign-in, the same 12-hour session, the same metadata and token checks, the
same CSP. The tests of the Entra mode are unchanged.

## 7. Future work

- An optional OAuth for `/mcp`: an authorization server in the gate whose consent page is signed with the owner's
  passkey, issuing short-lived tokens to agents (RFC 9728 metadata pointing at the gate itself).
- A static bearer token per agent, set up in the UI (simpler, no OAuth client needed; a leaked token is a leaked
  token).
