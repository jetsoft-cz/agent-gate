# 0005 – Choosing the identity provider: Microsoft Entra ID (default) or Google

**Kind:** enhancement – a proposal, with the choices to make
**Status:** draft 2026-12-16, for the owner's decision; nothing implemented, several assumptions unverified (§8)
**Builds on:** [design.md](../design.md) §3, §12; [0001](0001-generalization.md) §3.1, §3.5, §8 (**amends** them); [0004](0004-local-secret-store.md) (passkeys, `secrets grant`)
**Precedent:** `[vault] backend` (0004 §8.1) – a string choice in the configuration, the old value as the default, the other branch's keys refused

> **Note (2026-12-17):** this draft predates [0006](0006-hosted-gate-and-runners.md) and was written for the VM / `[vault] backend` / `secrets grant` model, which no longer exists (secrets, grants and policy are now managed in the browser). If it is taken up, it needs to be revisited against 0006 and [design.md](../design.md).

## 1. Why

Today, only a person with an account in one Entra tenant can use the gate. Two kinds of deployment are left out:

- **a company on Google Workspace** with no Entra tenant, and
- **one person with a personal Google account** (gmail.com) who wants the gate for their own infrastructure.

0001 §3.1 dropped Google for four reasons. This proposal answers each of them (§3) and adds Google as a second provider chosen in the configuration. Entra stays the default, and its path through the code stays as it is.

The invariants I1–I4 (0001 §1) do not change. Three properties of today's design must also hold under Google:

- **P1** Who may use the gate, and with which roles, is decided **outside the UI**. Today Entra decides; a UI administrator edits only role → target.
- **P2** A stolen MCP sign-in is worth nothing without its owner's live activation, and never more than `ro` plus queuing writes.
- **P3** Registering a passkey needs a proof stronger than an existing UI session.

## 2. The idea in one paragraph

`[identity] provider = "google"` replaces the Entra tenant with one Google OAuth client. Google has no roles and cannot issue tokens to third-party resource servers, so with Google the gate becomes **its own minimal OAuth authorization server for MCP**. Clients run authorization code + PKCE against the gate. The gate sends the person on to Google, verifies Google's ID token (`sub`, plus `hd` or the pinned account), shows its own consent page and issues its own short-lived opaque access tokens and rotating refresh tokens, bound to the gate's MCP URL. Roles come from a **people file** in the state directory (`people.json`), managed on the gate VM with the CLI, as Entra role assignments are managed outside the UI today. Role → target mapping (`assignments.json`) is unchanged. The Entra path keeps being a pure resource server and is not touched.

## 3. Answers to 0001's objections

| 0001 §3.1 / §8 | Answer in 0005 |
|---|---|
| "No app roles in tokens" | Roles come from `people.json`, keyed by the Google `sub` and managed by the CLI on the gate VM (§4.2). The role vocabulary and `internal/access` stay as they are. |
| "Cannot issue a token addressed to the gate" | True, so Google tokens are never accepted on `/mcp`. The gate verifies Google's **ID token** (audience = its own client) only at sign-in, then issues its own token (§4.5). |
| "A second way of assigning roles" | Accepted, but kept narrow. Both providers produce the same `access.Principal{OID, Name, Roles}` at the one conversion point (`gate.Principal`). Everything after that is one path, and the role source is tested by its own suite (§4.9). |
| "Could not serve MCP sign-in" | The gate becomes the authorization server, **for Google only** (§4.5). |
| §8 "The gate as its own OAuth authorization server … dropped" | Re-opened for Google only. Cost: about 1 000–1 500 lines of security-relevant code, a consent page and a small store of refresh-token hashes. Kept small by a narrow profile (§4.5) and an external review before release (§8). |

## 4. Design

### 4.1 Configuration

Follows the vault precedent. The schema **stays `version = 2`**: all additions are optional, and a file without `[identity]` means what it meant before.

```toml
[identity]
provider = "google"                 # "entra" (default) | "google"

[google]
mode          = "workspace"         # "workspace" | "personal" – explicit, no default
client_id     = "1234-abc.apps.googleusercontent.com"
client_secret = "google-client-secret"   # systemd-creds name of the sealed secret (Web client)
hosted_domains = ["example.com", "example.cz"]   # workspace: required, exact match of the hd claim
# account = "someone@gmail.com"     # personal: pinned to its sub at the first sign-in
# subject = "1034…"                 # personal: alternative to account, pinned from the start

[oauth]                             # the gate's own authorization server (provider google only)
access_ttl   = "15m"
refresh_idle = "72h"                # unused for longer → sign in again
refresh_max  = "168h"               # absolute: back through Google at least weekly

[[oauth.clients]]                   # pre-registered MCP clients, the analogue of entra.mcp_client_ids
id   = "claude"                     # entered in Claude as the OAuth client ID
name = "Claude"
redirect_uris = ["https://claude.ai/api/mcp/auth_callback", "https://claude.com/api/mcp/auth_callback"]
loopback = true                     # http://127.0.0.1|localhost:<any port>/callback (RFC 8252), for Claude Code
```

- `config.Identity{Provider}`, constants `IdentityEntra = "entra"` and `IdentityGoogle = "google"`, predicate `(*Config).GoogleIdentity() bool`. An empty value becomes `entra` in `Validate()`.
- `Validate()` switches on the provider:
  - `entra`: today's checks. `[google]` and `[oauth]` present → error ("the gate would not use it").
  - `google`: `[entra]` present → error. `[google]` is required. `workspace` needs a non-empty `hosted_domains` (lower-cased, valid DNS names) and refuses `account`/`subject`. `personal` needs exactly one of `account`/`subject` and refuses `hosted_domains`. `account` must end in `@gmail.com` or `@googlemail.com`; any other consumer address needs `subject`, because Google is not authoritative for it. At least one `[[oauth.clients]]`; redirect URIs must be https, except the loopback rule.
- **Mode is explicit, not derived from which keys are set.** Rejected: deriving it. Deleting the `hosted_domains` line would then silently turn a company gate into a personal one, or into "any Google account".
- Rejected: a provider list (`providers = [...]`). Two authorization paths at once doubles what has to be tested, which is the objection of 0001.
- `internal/mint` (`auth = "entra-client-credentials"`) is untouched: it uses per-target `tenant_id`/`client_id`, not `[entra]`.
- The redirect URIs in the example are placeholders until PoC (a) (§7) shows what Claude's clients really use.

### 4.2 Roles under Google: `people.json`

**Recommendation:** a local people file, `state_dir/people.json`, written atomically and re-read like `assignments.json` (`internal/access/store.go` is the model: `Refresh`, last-good state kept, a bad file at start stops the gate).

```json
{ "version": 1,
  "people": { "google:103456789012345678901":
                { "label": "alice@example.com", "roles": ["agent-gate-member", "agent-gate-scope-site"],
                  "added": "2026-12-20T10:00:00Z" } },
  "pending": { "bob@example.com": { "roles": ["agent-gate-admin", "agent-gate-member"], "expires": "2026-12-27T10:00:00Z" } } }
```

- **Who edits it:** `agent-gate people list | add | roles | remove | pin` on the gate VM only. The UI shows it **read-only** to administrators (a section of the settings page). This keeps P1: the role-membership boundary moves from "Entra" to "the gate host", and a stolen admin UI session still cannot make anybody a member or an administrator. Every change made by the CLI is audited (`people` records) when the running gate picks it up.
- Roles are validated with `access.ValidateRole` plus the two fixed roles. Unknown roles are refused (stricter than Entra, where unknown roles are ignored).
- **Bootstrap of the first administrator:** `agent-gate people add --email alice@example.com --role agent-gate-admin --role agent-gate-member` before the first sign-in. That creates a `pending` entry (§4.4). No implicit administrator exists.
- **Personal mode:** the same file and the same model, validated to hold **at most one person**, and that person must be the configured `account`/`subject`. The owner gives themselves roles with the CLI like anyone else.
  - Rejected: an implicit "admin + every scope" for the pinned account. It is a second authorization path, and it breaks "`agent-gate-admin` alone grants no target".

Alternatives:

- **Roles in the TOML configuration:** rejected. 0001 §8 dropped "users and roles listed in the gate config", and a change would need a restart, which wipes every activation.
- **Google groups through the Admin SDK or Cloud Identity Groups API:** a later, optional phase. It needs a service account (and domain-wide delegation or a Groups Reader role), and checking nested membership needs premium editions. It would fill the `roles` of people from groups, still read by the gate, never changed by the UI.
- **Editable in the admin UI:** an open decision (§10). If taken: only with a passkey assertion bound to the change, as for UI targets (design §4.5).

### 4.3 The person key

**Recommendation:** `"google:" + sub`. Entra keys stay as they are (the lower-case `oid` GUID, no prefix), so existing `passkeys.json`, `secrets.json` and audit logs are unchanged.

- No collision with an Entra GUID is possible, and the key says where it came from in the audit log, `passkeys.json` and `secrets.json`.
- Length: 7 + `sub`. In practice that is 28 bytes, within both 64-byte limits (`passkey.MaxOIDLen`, which is the WebAuthn user-handle limit, and `local.maxOIDLen`). Google allows a `sub` of up to 255 characters, so a key over 64 bytes, or a `sub` that is not printable ASCII, is **refused at sign-in** with a clear message (fail closed).
  - Rejected: hashing the `sub` to fit. It makes `secrets grant <key>` and support awkward, for a case that does not occur.
- The field stays `access.Principal.OID`, documented as "the person key". A rename is pure churn and can be a separate mechanical commit.
- **Switching the provider of an existing gate is a fresh start for everything keyed by person:**
  - Passkeys: everybody registers again.
  - The local store (0004): with the recovery key, `agent-gate secrets grant google:<sub>`; the records survive.
  - Approvals: in memory, gone at the restart anyway.
  - `assignments.json`: keyed by role, **survives unchanged**.

  The gate logs a warning at start if `passkeys.json` or `secrets.json` holds keys of the other provider. It does not convert them: there is no trustworthy mapping from `oid` to `sub`.

### 4.4 Pinning: email bootstrap → sub

- **Workspace:** a `pending` entry by email becomes a `people` entry at that person's first successful sign-in, but only if `email_verified` is true and `hd` is one of `hosted_domains`. The `sub` is written, the pending entry is removed (audited `person_pinned`), and from then on the email is only a label. A later account with the same address but another `sub` (a recycled address, a re-registered domain) is refused. Pending entries expire after 7 days. Alternative: `people add --sub` directly. A person who signs in without an entry sees a refusal page that shows their key, to hand to the operator.
- **Personal:** `account` works like a pending entry pinned at the first sign-in. Only `@gmail.com` and `@googlemail.com` addresses are accepted, because only for those is Google authoritative. `subject` pins from the start.
- **Where the pin is stored:** `people.json` only. The configuration is not rewritten by the gate (I4).
- Rejected: matching people by email at every sign-in. Email is not an identifier at Google, and the address can be reassigned.

### 4.5 MCP sign-in under Google: the gate as an authorization server

**Scope (the narrowest profile the MCP authorization spec allows):**

| Endpoint | Path group (router) | What it does |
|---|---|---|
| `/.well-known/oauth-protected-resource[/mcp]` | MCP | as today, but `authorization_servers = ["<url>"]` |
| `/.well-known/oauth-authorization-server` | MCP | RFC 8414: issuer `<url>`, `response_types_supported = ["code"]`, `grant_types_supported = ["authorization_code","refresh_token"]`, `code_challenge_methods_supported = ["S256"]`, `token_endpoint_auth_methods_supported = ["none"]`, `authorization_response_iss_parameter_supported = true`, `client_id_metadata_document_supported` only once CIMD is enabled |
| `GET /oauth/authorize` | **UI** (browser, cookies) | Requires a known `client_id` and an **exact** `redirect_uri` (the loopback rule ignores only the port), `response_type=code`, `code_challenge_method=S256`, and `resource` equal to the MCP URL; `scope` empty or `mcp`. An invalid client or redirect URI gives an error page, **never a redirect**. The request is sealed into a Lax cookie (the UI's `sealLogin` mechanism), then the browser goes to Google. |
| `GET /oauth/callback` | UI | Google's code → ID token verified (§4.6) → person resolved from `people.json` → `access.MaySignIn`, otherwise a refusal page. |
| `POST /oauth/consent` | UI | The gate's own consent page: "*Claude* (redirect to `claude.ai`) will act as you on agent-gate", with CSRF and the sealed request. Shown at every authorization: the gate uses one Google client for all MCP clients, so Google's consent cannot stand in for it (confused deputy). Then a one-time code: 60 s, in memory, bound to client, redirect URI, challenge, resource and person. Redirect with `code`, `state` and `iss` (RFC 9207). |
| `POST /oauth/token` | MCP | `authorization_code` (PKCE verified, code single-use, a reused code revokes what it issued) and `refresh_token` (rotation; a reused refresh token revokes the whole grant). Public clients only (`none`). |
| `POST /oauth/revoke` | MCP | RFC 7009, small. |

No `/register` (DCR is optional in the spec and on its way out).

**Tokens: opaque, not JWT.** The authorization server and the resource server are one process, so a signed token buys nothing and adds a signing key to protect.

- Access token: 32 random bytes. Only its SHA-256 is kept, in memory, mapping to the grant. Lifetime `access_ttl` (15 min).
- Refresh token: 32 random bytes. Its hash is kept in `state_dir/oauth-grants.json` (0600, atomic, bounded: 20 grants per person, as the MCP session cap), with grant id, person key, client id, created, last used and the token family.
- **After a restart:** access tokens are gone. The client gets `401` and refreshes; refresh tokens survive. Headless agents (cloud sessions) therefore keep their sign-in across restarts, which they need: today they keep an Entra refresh token. They still need their human to activate again, as today.
- Rejected:
  - JWT signed with a key sealed with systemd-creds: a forgery key whose theft impersonates anybody.
  - JWT with a key made at start: every restart forces every client back through the browser.
  - Refresh tokens in memory only: same problem.

**Each request on `/mcp`:** the token hash is looked up and the grant checked; then the person is looked up in `people.json`. **Roles are read at every request**, so a role removed with the CLI takes effect at once, sooner than with Entra (next token refresh). The resulting `identity.Principal` goes through the unchanged `authenticate()` → `gate.Principal` → `access.MaySignIn`.

**Client registration:**

- **Phase 1:** pre-registered clients in `[[oauth.clients]]`, the direct analogue of `mcp_client_ids`. The person types the client ID into Claude as today.
- **CIMD:** later, and only with an **exact-URL allow-list** in the configuration. The document is fetched only **after** the Google sign-in, with a size limit, a timeout and https only. Otherwise an unauthenticated request could make the gate call out (design §12 forbids that) and opens server-side request forgery.
- Whether Claude's clients work with pre-registered IDs against a non-Entra server, and send `resource`, is the first PoC (§7, §8).

**Rate limits:** the UI's per-source limits apply to `/oauth/authorize` and `/oauth/callback` (20/min/source, the same `internal/ratelimit`). `/oauth/token` failures count in the MCP rejected-request limiter and the unauthenticated audit budget. There are caps on pending codes (bounded map) and on grants per person.

**Library or in-house: in-house, in `internal/oauthas`.**

- Rejected:
  - ory/fosite: storage abstractions, OIDC provider features we do not want, and a large module in the binary that holds secrets. 0004 chose stdlib HPKE over age for the same reason.
  - zitadel/oidc `op`: an OpenID provider, much larger than needed.
  - go-oauth2/oauth2: weakly maintained.
- Reused:
  - go-oidc and x/oauth2 for the Google side, as in `entra`.
  - `oauthex.AuthServerMeta` and `oauthex.ProtectedResourceMetadata` from the go-sdk for the metadata types.
  - The UI's sealed-cookie, CSRF and rate-limit helpers.
  - The go-sdk's `auth.AuthorizationCodeHandler` **as the client in end-to-end tests**.
- Review burden: about a dozen checks have to be right: exact redirect match, PKCE S256 only, code single use and binding, `resource` and audience binding, refresh rotation with reuse detection, no open redirect, CSRF on consent, `iss` in the response, constant-time comparisons, token hashes only at rest, no token in logs. Each is a named test (§4.9). An external review before the first Google deployment is recommended (§7).

**Rejected: the gate as its own authorization server for both providers, with Entra as just an upstream login.**

- It would replace a working, deployed resource-server path, and Entra's control over refresh (Conditional Access, disabled users, sign-in risk) with the gate's own.
- It would make the larger security surface mandatory for every deployment.
- It remains possible later: `internal/oauthas` takes an upstream "sign-in" interface, so Entra could be plugged in if the owner ever wants one path.

**Does Google for the UI alone have value?** As a release, no: MCP is the product, and a UI without agents only lets people activate and approve nothing. As an **internal milestone** (Phase 3) yes: the Google sign-in, `people.json`, pinning and the step-up are the same code the authorization server's `/oauth/callback` uses, and they can be tested and reviewed on their own first. It is not documented as usable.

### 4.6 The Google sign-in itself (`internal/google`)

- Discovery at `https://accounts.google.com`. RS256 only. go-oidc accepts the issuer with or without the scheme.
- Web client: authorization code + PKCE + **client secret**. This reverses the "no secret" rule of the Entra UI sign-in, for Google only. The secret is sealed with `systemd-creds` like the Passbolt key and loaded from `CREDENTIALS_DIRECTORY`. Google client secrets do not expire, so the reason Entra avoided one does not apply. The PoC checks whether Google accepts PKCE alone for a Web client (§7).
- Scopes `openid email profile`; `nonce`; `hd=<first domain>` only as a hint.
- **Checks:**
  - `aud` = client id, `azp` = client id when present;
  - `email_verified`;
  - workspace: `hd` ∈ `hosted_domains` (server-side, exact; a missing `hd` is refused);
  - personal: `sub` = pinned or the email matches the pending account, and `hd` absent;
  - person key ≤ 64 bytes.
- Redirect URIs registered at Google: `<url>/admin/callback` (UI) and `<url>/oauth/callback` (MCP authorization). Google requires https and a public-suffix host, both already true for a gate with a publicly trusted certificate. A raw-IP or `.lan` gate cannot use Google: documented.

### 4.7 Step-up before registering a passkey

Google documents `prompt` values `none`, `consent` and `select_account`, not `login`. `auth_time` is returned only when asked for through the `claims` parameter, and it is not guaranteed. Whether `max_age` is honoured is unverified. **Recommendation, in order:**

1. **A person with a passkey adds another with a passkey assertion** (user-verified, bound to "register for <key>"). This is stronger than a password sign-in, and it works for both providers. Recommended for Entra as well, later.
2. **First passkey:** a fresh Google sign-in, if the PoC (§7) shows that `max_age=0` with an essential `auth_time` claim (or `prompt=consent select_account` plus `auth_time`) reliably forces a new authentication and reports it. It uses the same checks as today (`stepUpMaxAge` 5 min, not before the step-up began, same person).
3. **Fallback if (2) does not hold:** a one-time **enrolment code**. It is printed by `agent-gate people enrol <key>` on the gate VM, valid 15 min, single use, and entered on *My passkeys*. It is audited. An agent in the person's browser has no access to the VM.

   Rejected: registering a passkey without any step-up when `auth_time` is missing. That breaks P3.

The UI's refusal texts (`passkeys.go:161,165`) become provider-specific.

### 4.8 Revocation and lifetimes

| Event | Entra today | Google with 0005 |
|---|---|---|
| Person removed from `people.json` / a role taken away | — | effective on the **next MCP request** (roles read per request); UI session: roles also re-read per request for Google (for Entra they are frozen for at most 12 h as today); all grants of a removed person are revoked |
| Person leaves the Workspace / account suspended | Entra refuses the next refresh | Google is asked **only at a new sign-in**: at the latest after `refresh_max` (7 days), immediately once the operator removes the person. The offboarding step "remove from `people.json`" is documented. Optional later: `access_type=offline`, keeping a Google refresh token per grant and refreshing it at each refresh of the gate's grant (owner decision, §10) |
| Grant unused | Entra policy | `refresh_idle` (72 h) |
| Refresh token reused | Entra | the whole grant is revoked and audited (`oauth_refresh_reuse`) |
| Person wants to cut all agents off | revoke sessions in Entra | *My connections* in the UI: a list of their grants with *revoke*; an administrator can revoke all of a person's grants |

Google has no back-channel logout, and RISC events do not cover Workspace users. The gate does not depend on either.

### 4.9 The seam in the code

**Recommendation: a small provider-neutral package with two interfaces**, not if/else in `serve.go`. The vault precedent could use if/else because only `serve.go` and `gate` knew the backend. Identity has three consumers that today hold concrete Entra types: `mcpserver.Options.Verifier *entra.Verifier`, the `ui.Authenticator` interface using `entra.Principal`/`entra.AuthOption`, and `gate.Principal(entra.Principal)`.

`internal/identity` (new, no other internal imports):

- `Principal{OID, Name, Username, Roles, ClientID, AuthTime}`, moved from `entra/principal.go`, with `type Principal = identity.Principal` kept in `entra` so its tests stay unchanged.
- `NewContext` / `FromContext`, `BearerToken` and `WellKnownPath` (moved from `entra/http.go`).
- `ErrNoToken`, `ErrInvalidToken`, `ErrNotAcceptable`.
- `type ResourceServer interface { VerifyAccessToken(ctx, raw) (Principal, error); Challenge(w, invalid bool); Register(mux *http.ServeMux); MCPURL() string }`. Implemented by `*entra.Verifier` and `*oauthas.Server`.
- `type SignIn interface { AuthCodeURL(state, nonce, verifier string, opts ...AuthOption) string; Exchange(ctx, code, nonce, verifier string) (Principal, error); Name() string }` (`Name()` gives "Microsoft" or "Google" for the UI text), plus `AuthOption`/`FreshLogin`. Implemented by `*entra.Authenticator` and `*google.Authenticator`.

**Files to change:**

| File | Change |
|---|---|
| `internal/entra/*` | adapts to `identity` (aliases, `Register` = today's `RegisterMetadata`, `MCPURL()`); **its behaviour is unchanged**. `jwks.go` stays here. |
| `internal/mcpserver/mcpserver.go` | `Options.Verifier identity.ResourceServer`; `entra.FromContext/NewContext/BearerToken/ErrNoToken` → `identity`. |
| `internal/ui/ui.go`, `passkeys.go`, `pages.go`, `passkeys_page.go`, `targets_page.go` | `Authenticator` → `identity.SignIn`; provider-specific texts; Google role re-read per request; step-up variants (§4.7); read-only people section; *My connections*. |
| `internal/gate/gate.go` | `Principal(identity.Principal)`. |
| `internal/router/router.go` | `identity.WellKnownPath`; with Google, add `/.well-known/oauth-authorization-server` and `/oauth/token|revoke` to the MCP group, and `/oauth/authorize|callback|consent` to the UI group (they inherit `ui_allowed_sources`). |
| `internal/config/config.go` | `[identity]`, `[google]`, `[oauth]`, validation, `GoogleConfig()`, `OAuthConfig()`. |
| `cmd/agent-gate/serve.go` | `if cfg.GoogleIdentity() {…} else {…}` building a `ResourceServer` and a `SignIn`; loads the Google client secret. |
| `cmd/agent-gate/people.go` (new) | `people list|add|roles|remove|pin|enrol`. |
| `internal/mcpserver/help.go:426` | provider-neutral text ("signs in as your human through OAuth"). |
| new: `internal/google`, `internal/people`, `internal/oauthas` | §4.2, §4.5, §4.6. |

**Tests:**

- `internal/google/googletest`: a fake Google with discovery, JWKS, authorize, and a token endpoint requiring the secret and PKCE. It signs ID tokens with `sub`, `email`, `email_verified`, `hd`, and `auth_time` only when asked through `claims`. The issuer base is configurable, like `entra.Config.AuthorityBase`.
- `internal/oauthas`: a test per check in §4.5, plus end-to-end with the go-sdk `auth.AuthorizationCodeHandler` as a real MCP client (pre-registered, later CIMD).
- `cmd/agent-gate/deps_test.go`: add `/googletest` (and any `oauthastest`) to the forbidden list.
- **Must pass against both providers:** `internal/router/fullstack_test.go`, the `authenticate` tests in `internal/mcpserver/mcpserver_test.go`, and `internal/ui` `login_test.go`, `passkeys_test.go`, `ui_test.go`, `vault_test.go`. Do this with a table of provider fixtures (a small helper next to `gatetest` that returns a `ResourceServer`, a `SignIn` and "make user X with roles R"). The existing Entra assertions stay byte-for-byte.
- Config tests: cross-rejection both ways, a missing `[identity]` = Entra, every mode error.

## 5. What it changes for security

| | Entra (today, unchanged) | Google (0005) |
|---|---|---|
| Who issues MCP tokens | Entra; the gate only verifies | **the gate** – its authorization-server code is in the trusted base |
| Forging a token | needs Entra's signing key | opaque tokens: needs the in-memory table or a refresh token; no signing key exists |
| Who decides membership and roles | Entra admins, outside the VM | **whoever can write `people.json`** (gate host operator); the UI cannot. Same class as `assignments.json` / `passkeys.json` |
| Root on the gate VM | can edit `assignments.json`, not Entra roles | can also make anybody a member or administrator – but still cannot activate: Passbolt needs the shared OTP, the local store a granted passkey (0004 S1/S2) |
| Removing a person | next token refresh | next request (roles per request); a leaver from the Workspace only at the next Google sign-in or when removed (≤ `refresh_max`) |
| Who may sign in at all | tenant + *assignment required* | `hd` ∈ list (workspace) or the pinned `sub` (personal), **and** an entry in `people.json` |
| Step-up for passkeys | `prompt=login` + `auth_time` | existing passkey, or a fresh Google sign-in if proven, or an enrolment code from the VM |
| Client secret | none | Google Web client secret, sealed; its theft alone gives nothing (Google still authenticates the person; redirect URIs fixed) |
| Confused deputy | n/a (Entra consents per client) | the gate's own consent per authorization; exact redirect URIs |
| Unauthenticated outbound calls | none | none (pre-registered clients); CIMD only allow-listed and after sign-in |

**Residual risks:**

- Bugs in `internal/oauthas`, the largest new security code since 0001. Mitigated by the narrow profile, a named test per rule and an external review.
- Tampering with `people.json` on the VM. File mode, an audit record when the running gate sees a change, and remote audit forwarding.
- Re-registration of a Workspace domain by somebody else. Pinned `sub`s refuse them; only unexpired `pending` email entries are exposed (7 days).
- **Personal mode: Google account recovery (SMS or recovery email) is the weakest link.** Whoever recovers the account can sign in and refresh. Recommended: `[approval] passkey = "required"` and the local store with passkey (0004) in personal mode, so a taken-over Google account still gives only `ro` during an activation it cannot start.
- A stolen refresh token: the same as today (P2), bounded by `refresh_max`, with reuse detection.

## 6. Documentation and scripts

- `docs/deploy.md`: new **§2b "Google: one OAuth client"**:
  - Workspace: project inside the organisation, consent screen *Internal*.
  - Personal: *External*, may stay in *Testing* with the owner as the test user. The 7-day expiry of authorizations in Testing does not apply to scopes limited to `openid email profile`.
  - A Web client with both redirect URIs, the secret sealed with `systemd-creds`, `agent-gate people add`, and `[[oauth.clients]]` with the Claude callback URLs.
  - §9 "Connecting agents" for Google (client ID `claude`); offboarding.
  - Google Cloud has no supported API for creating standard OAuth clients (unverified), so this is a manual checklist and `scripts/entra-setup.ps1` gets no Google twin.
- `docs/design.md` §1 goal 5, §2 diagram, §3 (a Google column), §12 (rows of §5); `README.md` (Entra mentions on lines 29, 59, 74, 79); `docs/installation/*` where Entra is named.
- `0001`: a note at §3.1 and §8 "amended by 0005".
- UI and help texts as listed in §4.9.

## 7. Plan

Entra stays releasable after every phase.

| Phase | Content | Size |
|---|---|---|
| 0 – PoCs (throw-away, `poc/`) | (a) a minimal authorization server on a test host: **claude.ai connector and Claude Code** with a pre-registered client ID, then with CIMD. Do they send `resource`? Which redirect URIs, from which source addresses is `/token` called, does claude.ai insist on DCR? (b) Google: `auth_time` through `claims`, `max_age=0`, behaviour of `prompt`; `hd` for a **secondary and an alias domain**; is the secret needed with PKCE for a Web client; personal account in *Testing* | 2–3 days |
| 1 – Seam | `internal/identity`, Entra adapted, consumers on the interfaces; **no behaviour change**, all existing tests unchanged | 1–2 days |
| 2 – Configuration and people | `[identity]`/`[google]`/`[oauth]` parsed and validated (`provider = "google"` refused at start: "not yet"); `internal/people`; `agent-gate people` CLI | 2 days |
| 3 – Google UI sign-in (internal milestone) | `internal/google`, `googletest`, pinning, per-request roles, step-up variants, provider texts | 3 days |
| 4 – Authorization server | `internal/oauthas`, router paths, consent page, grant store, *My connections*, limits, end-to-end tests with the go-sdk client; Google enabled | 6–8 days |
| 5 – Docs and review | deploy §2b, design/README, external review of `oauthas`, first deployment checklist | 2–3 days |

About 16–21 days in all, plus the review. If PoC (a) shows Claude cannot use a pre-registered client against a non-Entra server, stop before Phase 2 and decide again.

## 8. Things to verify before relying on them

- Claude clients against a gate-hosted authorization server (PoC a). The whole MCP side depends on it.
- Google's step-up behaviour (PoC b); fallback §4.7.3.
- `hd` value for secondary and alias domains, and that `hosted_domains` as a list covers them.
- Whether Google revokes grants of a suspended Workspace user. It matters only if the `access_type=offline` option is chosen.
- That Google has no custom audience/scope for third-party resource servers and no RFC 8707 support: inferred from its documentation and discovery document, not stated by Google.
- Browser reachability: `/oauth/authorize` is in the UI group, so a deployment with `ui_allowed_sources` set can connect a new MCP client **only from inside**. That matches approvals today, but it must be stated in the deploy guide (Entra today never sends the browser to the gate for MCP).

## 9. Not in this proposal

- More than one provider at once, or other providers (Okta and the like). The `identity` seam makes them possible but they are not planned.
- Group-based roles from Google (a later option, §4.2).
- Moving the Entra path onto the gate's authorization server.

## 10. Open decisions for the owner

1. Go ahead at all. The cost is mainly `internal/oauthas` plus its review, and it re-opens a decision of 0001.
2. `people.json` editable in the admin UI (with a passkey), or CLI-only (proposed).
3. Leavers: accept "at the latest after `refresh_max`" plus manual removal (proposed), or keep Google refresh tokens (`access_type=offline`) and re-check at every refresh.
4. Lifetimes: `access_ttl` 15 min, `refresh_idle` 72 h, `refresh_max` 7 days (proposed).
5. Passkey step-up: adopt "existing passkey" (§4.7.1) for Entra too.
6. Personal mode: **require** `[approval] passkey = "required"` and the local store, or only recommend them.
7. CIMD: enable only after the PoC, with an exact allow-list (proposed), or not at all.
8. Provider switch on an existing gate: a warning (proposed), or refuse to start until the operator confirms.
