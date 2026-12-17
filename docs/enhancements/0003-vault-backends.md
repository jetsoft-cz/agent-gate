# 0003 – Vault backends: Passbolt behind an interface, Bitwarden as the second one

**Kind:** enhancement – a planned development of the tool, with the choices made along the way
**Status:** analysis and plan, 2026-12-15 (nothing implemented). **The Bitwarden implementation is postponed** (decided
2026-12-15) – see §0.
**Builds on:** [design.md](../design.md), [0001](0001-generalization.md) §3.4, [0002](0002-targets-in-ui.md), [credentials.md](../credentials.md)

> **Note (2026-12-17):** historical. The `[vault] backend` choice was dropped by [0006](0006-hosted-gate-and-runners.md): the gate's own store is always present and Passbolt is an optional source behind the passkey (`[passbolt]` in the policy). The Bitwarden decision of §0 stands. Section numbers cited from `deploy.md` refer to the VM-era version (see git history).

## 0. Decision: Bitwarden postponed

Implementing the Bitwarden backend is **complex** and is **postponed for now** (decided 2026-12-15). The reasons:

- there is no official Go library for the Bitwarden Password Manager, so the gate would have to implement Bitwarden's
  cryptography itself (KDF, EncString, organization keys). That code is security-relevant and needs its own test
  vectors and a review (§5.4);
- the login API (`/identity`, `/api/sync`) is not a published contract, and several points can only be settled with a
  PoC: the captcha and new-device checks, the error shapes for classifying a rejected OTP, and the plan requirements (§5.4);
- the only official Go SDK covers Secrets Manager, which does not give the same functionality (no server-verified
  OTP, §5.1).

The analysis and the plan below stay as the basis for when it is picked up again. Phase 1 (the interface, Passbolt
only, no behaviour change) does not depend on Bitwarden and can be done on its own when it is useful.

## 1. Why

The gate's secrets live in Passbolt, and Passbolt is wired in directly: the config section, the systemd credential,
`enroll`, the error texts, the UI and the agent's help. Teams that use Bitwarden (cloud or self-hosted, including
Vaultwarden) cannot use the gate without running a Passbolt just for it.

Goal: the gate talks to a **vault backend** through one small interface; Passbolt is one implementation, Bitwarden
the second, with **the same functionality** – the same activation flow, the same record layout
([credentials.md](../credentials.md)), the same guarantees.

## 2. What "the same functionality" means – the contract of a backend

Everything below is what the gate relies on today. A backend that cannot deliver one of these points is not
equivalent and is not offered.

| # | Property | Passbolt today |
|---|---|---|
| B1 | **The OTP is verified by the vault server**, on a **fresh login at every activation**; the gate never holds the second factor | TOTP MFA of the gate's account, `mfa/verify/totp.json`, one submit, no retry |
| B2 | **Three outcomes of a failed activation**, distinguishable: `ErrOTP` (server rejected the code – counted by the OTP guard), `ErrOTPFormat`, `ErrUnavailable` (anything else – not counted). In doubt between the first and the third, `ErrOTP` | `classify()` on the HTTP status of the verify call |
| B3 | **An account without MFA is refused** (otherwise any code would open the vault) – `ErrUnavailable` with a config hint | `errNoMFA` when no challenge came |
| B4 | **One scoped container** of records (only those are loaded) | folder `folder_id` |
| B5 | Every record gives **name, secret, username, URI, description**; names unique in the container | resource fields; duplicate name = error |
| B6 | The people who may activate **read the current TOTP code from their own vault account** (sharing decides who) | TOTP resource shared with personal accounts |
| B7 | The long-lived login material is **sealed to the vTPM** (systemd-creds) and verified once by `agent-gate enroll` | `SealedKey{private_key, passphrase}` |
| B8 | **Nothing on disk, session ended after the fetch**, progress reported (`login`, `list`, `fetch n/m`) | `Logout` (also zeroes the client key) |

## 3. Today's state – where Passbolt leaks out

The core is already backend-neutral: `vault.Vault` (activations, TTL per target, wipe, generations, `Get`/`Meta`)
takes a `vault.Source` (`Fetch`) and prefers `vault.MetaSource` (`FetchResources`). What is Passbolt-specific:

| Place | What |
|---|---|
| `internal/vault/passbolt.go` | the backend itself, **in the same package** as the core; also `SealedKey`, `CredsDir`, `CheckOTP`, the sentinel errors (texts say "Passbolt"), `Verify` for enroll |
| `internal/vault/vault.go` | comments, `Resource` named after Passbolt, error text `Passbolt resource %q missing`; legacy `Source.Fetch` kept next to `MetaSource` |
| `internal/config/config.go` | `[passbolt]` section (`url`, `credential`, `folder_id`) and its validation; package doc |
| `internal/config/uitargets.go` | "Passbolt resource" in comments and in the error *the Passbolt resource has no URI* |
| `cmd/agent-gate/serve.go`, `main.go` | constructs `vault.Passbolt` directly; `enroll --url --key` is Passbolt-only; usage texts |
| `internal/gate/gate.go`, `codes.go` | messages *rejected by Passbolt*, *Passbolt is unavailable*, *resource … may not be used*; code descriptions |
| `internal/mcpserver/help.go` | agent help: *one-time code from their own Passbolt* |
| `internal/ui/pages.go`, `ui.go`, `ui.js`, `targets_*.go` | OTP help, progress texts *Signing in to Passbolt…*, error texts, target pages |
| `internal/gate/gatetest` | fake source called "the fake Passbolt account" (uses the legacy `Fetch`) |
| tests | `passbolt_test.go`, `passbolt_server_test.go`, many asserts on texts containing "Passbolt" |
| docs | design.md §3.4, credentials.md, installation/*, deploy.md, README |

Audit records do not mention the backend – nothing to migrate there.

## 4. Design

### 4.1 Packages

```
internal/vault                 core (unchanged behaviour): Vault, Kind, Meta, Item, Backend, errors, CheckOTP, Progress
internal/vault/sealed          loading a sealed JSON credential from $CREDENTIALS_DIRECTORY (today's CredsDir, generic)
internal/vault/passbolt        today's passbolt.go, moved
internal/vault/bitwarden       new
internal/vault/backends        factory: config → Backend, Enroller by name (the only place that imports all backends)
internal/vault/vaulttest       contract test suite every backend runs (B1–B8) + the fake backend for gate tests
```

### 4.2 Interface

```go
// Backend is a vault that holds the gate's records.
type Backend interface {
    // Name for people: "Passbolt", "Bitwarden" – used in UI, help and error texts.
    Name() string
    // Fetch logs in with otp (a fresh login every call, server-verified – B1),
    // reads every record of the configured container and ends the session.
    // Errors wrap exactly one of ErrOTPFormat, ErrOTP, ErrUnavailable,
    // or are configuration/data errors (duplicate name, unreadable record).
    Fetch(ctx context.Context, otp string) (map[string]Item, error)
}

// Item is one record: the secret and its non-secret fields (B5).
type Item struct {
    Value       []byte
    URI         string
    Username    string
    Description string
}

// Enroller verifies login material once and returns the JSON blob to seal (B7).
type Enroller interface {
    Enroll(ctx context.Context, in EnrollInput, otp string) (account string, sealed []byte, err error)
}
```

- `Source`/`MetaSource` collapse into `Backend` (the legacy `Fetch` without metadata goes away; `gatetest` moves to
  `Item`s). `Resource` is renamed `Item`.
- Sentinel errors get neutral texts (`OTP rejected by the vault`, `vault unavailable`); the backend wraps them with
  its own detail. The gate builds human texts with `Backend.Name()`.
- `Vault.Name()` passes the name through, so `gate`, `ui` and `mcpserver` need no access to the backend.

### 4.3 Configuration

```toml
[vault]
backend    = "passbolt"                 # passbolt | bitwarden
url        = "https://passbolt.example.com"
credential = "vault-gate"               # systemd-creds name of the sealed login material
folder_id  = "…"                        # passbolt: the folder

# bitwarden
# backend         = "bitwarden"
# url             = "https://vault.bitwarden.eu"   # or self-hosted / Vaultwarden
# organization_id = "…"
# collection_id   = "…"                            # the container (B4)
```

- `[passbolt]` stays accepted as an alias for `[vault] backend = "passbolt"` (one release, warning at start and in
  `check-config`); both sections at once is an error.
- Validation per backend (required fields, https, ID formats) lives next to the backend, called from `config`
  through a small registry so `config` does not import the backends' dependencies.

### 4.4 `enroll`

`agent-gate enroll --backend passbolt --url … --key …` (as today; `--backend` defaults to passbolt) and
`agent-gate enroll --backend bitwarden --url … --email …` (asks for the master password, the API key's
`client_secret` if needed, see §5.3, and an OTP). Same rules as today: refuses a terminal on stdout, verifies a login,
prints the blob for `systemd-creds encrypt`.

### 4.5 Texts

UI, help and error texts use the backend's name: *"The 6–8 digit code from your own Bitwarden"*,
*"Signing in to Bitwarden…"*. Agent help says *"their own password manager (Bitwarden)"*. Docs: credentials.md gets
a column per backend for field mapping; installation gets a Bitwarden chapter.

## 5. Bitwarden backend

### 5.1 Which Bitwarden product

| Option | B1 server-verified OTP | B5 URI/username | Verdict |
|---|---|---|---|
| **Password Manager** (user account in an organization, records in a collection) | yes – the account's authenticator-app 2FA, `twoFactorToken` on the password login | yes – login item fields | **chosen** |
| Secrets Manager (machine account + access token, official `sdk-go`) | **no** – access tokens have no 2FA; the OTP would have to be checked by the gate itself (TOTP seed sealed next to the token) | no – only key, value, note | not equivalent; possible later as a weaker variant, explicitly documented |
| `bw` CLI as a subprocess | yes | yes | rejected: Node.js runtime on the hardened VM, secrets cross a process boundary and stdout, session key in env |
| Password Manager with the personal API key (client_credentials) | **no** – API-key login skips 2FA | yes | rejected for the login itself (see §5.3 for its use as captcha bypass only) |

### 5.2 Mapping to the contract

| Contract | Bitwarden |
|---|---|
| gate account (B1, B3) | a dedicated Bitwarden user, member of the organization, **2FA: authenticator app** required; no other 2FA methods (email 2FA would let the server accept a code the gate never got) |
| OTP shared to people (B6) | a login item in a collection shared with the people who may activate, with the gate account's TOTP seed in its *Authenticator key* field – they read the code in their own Bitwarden (needs Premium or an organization plan that includes TOTP; to verify per plan) |
| container (B4) | `collection_id` of the organization (folders are personal in Bitwarden, not shareable – the collection is the equivalent of the Passbolt folder). The TOTP item lives in **another** collection or is ignored by name prefix as today |
| name (B5) | item name `kind:name` |
| secret | `login.password`; for item type *SSH key* the private key; for a *Secure note* the note (then there is no description). Rule documented in credentials.md |
| username / URI / description | `login.username` / first `login.uris[].uri` / `notes` (the `agent-gate:read-only` line) |
| sealed material (B7) | `{email, master_password, kdf hint, device_id, client_secret?}` – device id stable so the gate is one known device |

### 5.3 Activation flow (Fetch)

1. `CheckOTP`; `POST /identity/accounts/prelogin` → KDF (PBKDF2-SHA256 or Argon2id) and its parameters.
2. Derive master key and master password hash.
3. `POST /identity/connect/token` (password grant) **without** a 2FA token → the server must answer *two-factor
   required* with provider `0` (authenticator). Any other answer, including success, is **B3: refused**
   (`ErrUnavailable`, "enable authenticator 2FA for the gate's account"). Mirrors Passbolt's "no MFA challenge".
4. The same request with `twoFactorToken=<otp>`, `twoFactorProvider=0`, `twoFactorRemember=0` – submitted once.
   Rejected code (400 with the invalid-2FA error) → `ErrOTP`; 429/5xx/network/other → `ErrUnavailable` (B2).
   No `offline_access` scope, so no refresh token is issued.
5. `GET /api/sync?excludeDomains=true` (one request, like today's folder listing with secrets) – report `list`.
6. Decrypt: user key (AES-256-CBC + HMAC-SHA256, EncString type 2) from the master key (HKDF-expanded), the user's
   RSA private key, the organization key (RSA-OAEP, EncString type 4), then every cipher of the collection with the
   organization key – report `fetch n/m`. Duplicate names → error, as today.
7. Wipe derived keys and the access token; the token is short-lived (≈1 h) and never stored. Bitwarden has no
   per-session logout comparable to Passbolt's – accepted, documented (the access token is in memory only and the
   gate VM is the trust boundary anyway).

### 5.4 Risks and points to prove in a PoC

- **Own implementation of Bitwarden's crypto** (KDF, EncString, org keys). No official Go library for Password Manager.
  ~400 lines, security-relevant: needs known-answer test vectors (Bitwarden's published / generated with the `bw` CLI
  on a throw-away account) and a review. Libraries: `golang.org/x/crypto/{pbkdf2,hkdf,argon2}`, stdlib AES/RSA.
- **Captcha / new-device checks on the password grant** of the Bitwarden cloud: the CLI passes the account's API
  `client_secret` as the captcha bypass – to verify; hence the optional `client_secret` in the sealed material.
  New-device e-mail verification does not apply to accounts with 2FA – to verify.
- **Error shapes** for classification (B2): the exact body of a wrong 2FA code vs. a wrong master password vs.
  throttling, on bitwarden.com, bitwarden.eu, self-hosted and Vaultwarden.
- **TOTP reuse:** whether the server rejects a code used a moment ago (Passbolt's behaviour is relied on only through
  the gate's own OTP guard, so this is not blocking).
- **Plan requirements:** organization + collections + TOTP display for the people.
- Undocumented API: the `/identity` and `/api/sync` endpoints are what all clients use, but they are not a published
  contract. Mitigation: the contract test suite against a fake server, a PoC against the cloud and Vaultwarden, and
  a pinned behaviour note in the docs.

## 6. Plan

**Phase 0 – decisions** (§7), commit the current uncommitted changes in config/gate/policy first (phase 1 touches the
same files).

**Phase 1 – the interface, no behaviour change** (one PR, Passbolt only):
1. `vault`: `Backend`, `Item`, neutral errors, `Name()`; drop legacy `Source.Fetch`; neutral comments and texts.
2. Move `passbolt.go` → `internal/vault/passbolt`, `CredsDir`/`SealedKey` loading → `internal/vault/sealed`.
3. `internal/vault/backends`: factory and enroll registry; `serve.go` and `enroll` use it.
4. Config `[vault]` + `[passbolt]` alias, per-backend validation; examples/agent-gate.toml.
5. Texts in gate, codes, mcpserver help, UI (templates get the backend name); tests updated.
6. `vaulttest.Contract` – the B1–B8 suite – run against the Passbolt fake server (`passbolt_server_test.go` becomes
   the first user). `gatetest` fake moves to `Item`.
7. Docs: credentials.md (neutral + Passbolt column), design.md §3.4, installation.
   *Done when:* all tests green, a deployed gate with an unchanged `[passbolt]` config behaves the same.

**Phase 2 – Bitwarden PoC** (throw-away code, not merged): a test account on bitwarden.eu and a Vaultwarden
container; prove §5.3 steps 1–6, record the error bodies of §5.4, generate crypto test vectors.

**Phase 3 – Bitwarden backend** (one PR):
1. `bitwarden/crypto.go` – KDFs, EncString parse/decrypt, org key; known-answer tests.
2. `bitwarden/client.go` – prelogin, two-step login with B3 check, sync; classification (B2).
3. `bitwarden/backend.go` – collection filter, item mapping (§5.2), progress, wipe.
4. Fake Bitwarden server (`httptest`) that encrypts with the same test keys; run `vaulttest.Contract`.
5. `enroll --backend bitwarden`; config validation.
   *Done when:* the contract suite is green for both backends, an end-to-end test (activate → read → write) runs on
   the Bitwarden fake.

**Phase 4 – rollout:** installation chapter for Bitwarden (account, 2FA, organization, collections, sharing the TOTP
item, egress to `identity.`/`api.` hosts of the region), credentials.md Bitwarden column, a staging gate against
the real service; then design.md updated and the status of this document set to implemented.

**Later / optional:** Secrets Manager backend as an explicitly weaker variant (gate-side TOTP); other backends
(1Password Connect, HashiCorp Vault) go through the same contract table first.

Rough size: phase 1 ≈ 1–2 days, PoC ≈ 1 day, phase 3 ≈ 3–4 days including tests, phase 4 ≈ 1 day.

## 7. Open decisions

1. **Config:** new `[vault]` section with `[passbolt]` as an alias (proposed) – or keep `[passbolt]` and add a
   separate `[bitwarden]` section (less churn, one of the two required)?
2. **One backend per gate** (proposed) – or several at once (records from Passbolt and Bitwarden merged)? Several
   would mean several OTPs per activation; not proposed.
3. **Bitwarden target:** cloud (`.com` / `.eu`), self-hosted, Vaultwarden – which must be supported in the first
   version?
4. **Secret field for long values** (`key:` PEM bundles with certificate): `login.password`, a secure note, or a
   hidden custom field?
5. Is the **Secrets Manager** variant (no server-verified OTP) wanted at all?
