# 0004 – Local secret store: no password manager, unlocked with a passkey

**Kind:** enhancement – a proposal, with the choices to make
**Status:** agreed 2026-12-16 as an **alternative to Passbolt** chosen in the configuration (default: Passbolt);
PRF verified by the PoC (§7); **implemented** as described in §9 (what was built, and what of this proposal was not)
**Builds on:** [design.md](../design.md), [0001](0001-generalization.md) §3.4, [0003](0003-vault-backends.md) (the backend interface), `internal/passkey`

> **Superseded in part (2026-12-17) by [0006](0006-hosted-gate-and-runners.md) §5, implemented:** the **gate key** is
> gone – the KEK is derived from the passkey's PRF output alone (store file version 2; a version 1 file is refused),
> with no `[vault] credential`, no systemd credential and no `gate-key.pub`. The **first access** of §9
> (`secrets init`, `store.first_access`, `Claim`) is gone too: the store is created by the first administrator's
> passkey enrolment, which shows the recovery key once, and recovery is `agent-gate recover`, offline on a copy of
> `secrets.json` (`secrets init`, `secrets grant`, `secrets gate-key` and `secrets recovery-key` are removed). The
> rest of this document is kept as it was written.
>
> **Changed again (2026-12-17) by [0006](0006-hosted-gate-and-runners.md) §13:** the rest of the `secrets` CLI
> (`add`, `seal`, `import`, `list`, `remove`, `revoke`, `passbolt-key`) and the sealed bundle are gone too. Secrets
> are entered, generated and removed on *Settings → Secrets*, each change confirmed with a passkey that holds the
> store; a record's binding (name, kind, username, URI, description) is the associated data of its encryption (store
> file version 4 since 0006 §15; older versions are refused). Taking the store from a person is *Remove* on the passkeys page, confirmed with a passkey that holds the store.

## 1. Why

Today the gate needs a password manager (Passbolt) only for two things: to keep the secrets, and to check the OTP of
an activation. [0003](0003-vault-backends.md) showed that a second password manager (Bitwarden) is expensive to add.
The other way round is to need **none**: the gate keeps its secrets itself, encrypted, in its state directory, and a
person opens them with their **passkey**.

What must stay true (0003 §2, in the words that do not depend on a password manager):

- **S1** The gate at rest cannot read its secrets. Root on the gate VM, or a copy of its disk, is not enough.
- **S2** Opening them needs a factor a person holds, proven at every activation, and an agent that drives the
  person's browser cannot produce it.
- **S3** Activation stays personal and time-limited; secrets only in memory, wiped as today.
- **S4** Records keep the layout of [credentials.md](../credentials.md): `kind:name`, secret, username, URI, description.

## 2. The idea in one paragraph

Secrets are in one encrypted file (`secrets.json` in `state_dir`). The key to it is not on the gate: it is derived at
every activation from the person's passkey, with the WebAuthn **PRF** extension (the authenticator computes a secret
from a salt; the same passkey and salt always give the same 32 bytes, and only after user verification – fingerprint,
face, PIN). The UI's activation becomes one passkey gesture instead of typing an OTP. New secrets are added with a
**public** key, so importing needs no secret and can be done offline; the gate can read them only after somebody
activates.

## 3. Which factor – the options

| | Factor at activation | S1 gate at rest cannot read | S2 agent in the browser cannot | Notes |
|---|---|---|---|---|
| **A** | **Passkey with PRF** | yes | yes (user verification) | proposed. Per person, phishing-resistant, nothing to type or share. Needs an authenticator and browser with PRF (§7) |
| B | Personal passphrase (Argon2id) typed in the UI | yes | only while the agent does not know it; can be phished, logged, guessed | works everywhere; possible fallback where PRF is missing |
| C | Key sealed to the vTPM only; the passkey (or an OTP checked by the gate) is just a check in the gate's code | **no** – root on the VM reads everything, a bug in the check opens everything | yes | simplest; weaker than today, where Passbolt's server refuses without the OTP |
| D | A key file / hardware key used by a CLI on the person's workstation (age identity, YubiKey plugin) | yes | yes | no browser flow; every activation from a terminal – awkward |

A passkey **without PRF** only proves presence (that is what `internal/passkey` does at approval today); it gives no
key material, so alone it leads to C. PRF is what turns the passkey into a real key.

## 4. Design (option A)

### 4.1 Keys

```
person's passkey --PRF(salt_i)--> 32 bytes --HKDF(+ gate key)--> KEK_i        (exists only during an activation)
KEK_i   opens   P_i  = the person's private key (X25519)                       (public half stored in clear)
P_i     opens   S    = the store's private key (X25519)                        (public half stored in clear)
S       opens   every record
```

- **Gate key**: a random key sealed to the vTPM (systemd-creds, as the Passbolt key today) and mixed into `KEK_i`.
  Effect: the PRF output alone, stolen from a browser, opens nothing without the gate VM; the gate VM alone opens
  nothing without a passkey (S1).
- **Why two levels of key pairs**: with `S_pub` in clear anybody can add a record without any secret (§4.3). With
  `P_i_pub` in clear the store key can be rotated and re-wrapped for all remaining people without them being present.
- Formats (as built, §9): **HPKE** (RFC 9180: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305) from the Go
  standard library (`crypto/hpke`) for everything that is encrypted to a public key; AES-256-GCM / HKDF-SHA256 from
  the standard library for `KEK_i`. No new dependency. (The proposal named [age](https://age-encryption.org); the
  standard library's HPKE does the same job without adding a module to a binary that holds secrets.)

### 4.2 The file

`state_dir/secrets.json`, mode 0600, written atomically like `targets.json`:

- `store`: `S_pub`, version, creation time
- `people[oid][]`: credential id, PRF salt, `P_pub`, `P_priv` wrapped by `KEK`, and `S_priv` encrypted to `P_pub`
- `recovery[]`: `S_priv` encrypted to an offline recovery key (§4.6)
- `records[name]`: **in clear** username, URI, description (they are not secret – `vault.Meta` – and the UI can list
  and validate targets while locked); **encrypted to `S_pub`** the secret

It holds no key that opens anything by itself. It is integrity-relevant like `passkeys.json`: who can write it can
replace a record (not read one).

### 4.3 Adding and changing secrets – the import

No secret is needed to add a record, only `S_pub`:

- **`agent-gate secrets seal`** (on the administrator's workstation, or the gate VM): reads a plain TOML/JSON file or
  prompts for one record, encrypts each secret to `S_pub` (fetched from the gate or given as a string) and writes an
  **import file**. The plain file never reaches the gate.
- The import file gets to the gate by **upload on the settings page** (administrator role, fresh sign-in, a passkey
  gesture, audit record with names only) or by `agent-gate secrets import <file>` on the VM.
- Plain `age -r <S_pub>` produces a valid secret too, so no special tool is strictly needed.
- A UI form "new secret" can come later; it is not required. It would be the only place where a plain secret passes
  through the browser.
- Removal and renaming: settings page or CLI; no key needed (S1 is about reading).
- Records become usable at the next activation (or immediately for people who are active, if `S` is kept for the
  time of the activation – a choice, §8).

### 4.4 Activation

1. UI: *Unlock* → the gate sends a WebAuthn request for the person's credentials with `prf.eval = salt_i`, user
   verification required, bound to a server-side pending blob (as approvals today).
2. Browser → gate (TLS): the assertion and the PRF output.
3. Gate: verifies the assertion (go-webauthn, already used), derives `KEK_i`, opens `P_i`, `S`, decrypts the
   records into the existing `vault.Vault`, wipes `KEK_i`, `P_i`, `S` and the PRF output.
4. From here everything is as today: personal activation, TTL per target, wipe when the last one ends.

No OTP, no shared TOTP, no login to another server (activation takes milliseconds, and cannot fail because a
password manager is down). The OTP guard is not needed: there is nothing to guess; failed assertions are rate-limited
and audited.

The existing approval passkey (`[approval] passkey`) stays what it is; the same credential can serve both when it
was registered with PRF.

### 4.5 People

- **First person** (empty store): an administrator registers a passkey with PRF; the gate creates `S`, the gate key
  must already be sealed (`agent-gate secrets init` prints it for `systemd-creds encrypt`, like `enroll`).
- **Adding a person**: they register a passkey with PRF (fresh Entra sign-in, as today) – that creates `P_i`. Then
  an **active administrator grants** them the store with their own passkey gesture (`S` is opened for a moment and
  encrypted to the new `P_i_pub`). Until granted, the new passkey can approve but not unlock.
- **Removing a person**: delete their entries – effective immediately on the gate. Real revocation (they might have
  kept a copy of the file *and* had access to the gate key) = *rotate*: new `S`, records re-encrypted, wrapped for the
  remaining `P_pub`s – done during somebody's activation, nobody else needed.
- Who may unlock is now managed in the gate (roles + granted passkeys), not by sharing a TOTP in a password manager.

### 4.6 Loss and backup

Without a password manager **the gate is the only place the secrets exist**. Therefore:

- **Recovery key**, mandatory at `init`: an age key pair generated offline, private half printed / kept in a safe;
  `S` is also encrypted to it. It is the way back when all passkeys are lost, and when the VM (vTPM) is replaced –
  the gate key dies with the VM, the recovery key does not depend on it.
- At least **two passkeys per person** recommended (as for any passkey-only login).
- `secrets.json` can be backed up as it is; a copy is useless without a passkey + gate key, or the recovery key.

### 4.7 Fit with 0003

The local store is a third backend behind the interface of 0003, with one change to that interface: the activation
factor is not always an OTP. `Backend.Fetch(ctx, factor)` takes an opaque factor and the backend says which one it
wants (`otp` – Passbolt; `passkey-prf` – local). The UI shows the OTP field or the passkey button accordingly.
`[vault] backend = "local"` needs no URL, only the name of the sealed gate key.

## 5. What it changes for security

| | Passbolt today | Local store + passkey PRF |
|---|---|---|
| Root on the gate VM, nobody active | sealed key yes, but Passbolt refuses without OTP → nothing | file + gate key, but no passkey → nothing |
| Root on the gate VM, somebody active | reads memory | reads memory (same) |
| Agent drives the person's browser | needs the OTP (the person's password manager may be open in the same browser) | needs a user-verified gesture → **better** |
| Phishing of the factor | OTP can be phished and replayed for ~30 s | passkey is bound to the gate's origin → **better** |
| Stolen factor | shared TOTP seed = everybody's factor | PRF output of one person, useless without the gate VM |
| Who verifies | an independent server (Passbolt) | cryptography: without the PRF output the keys do not exist. A bug in the gate's WebAuthn check does not open the store |
| Availability | Passbolt must be reachable | nothing external |
| Editing secrets, history, sharing with humans | the password manager's UI | CLI / import; **no history, no UI for people** – the gate is a store for the gate only |
| Loss | secrets live on in Passbolt | recovery key and backups are the operator's duty (§4.6) |

New risks: the PRF output is long-lived and passes through the browser's JavaScript and TLS to the gate (an XSS in
the gate UI could capture it – mitigated by the gate key, the strict CSP the UI already has, and wiping); the gate's
own crypto code (kept small by using age and go-webauthn).

## 6. Plan

1. **PoC of PRF** (½–1 day): a test page on the gate's origin; the matrix of §7; that registration with PRF and the
   existing approval ceremony coexist in go-webauthn v0.18.
2. **0003 phase 1** – the backend interface with a generic factor (Passbolt unchanged).
3. **`internal/vault/local`**: file format, key hierarchy, age, known-answer tests, the contract suite
   (S1–S4 as tests: no plaintext on disk, wrong PRF output opens nothing, tampered file refused).
4. **`internal/passkey`**: PRF at registration and a new *unlock* ceremony; UI activation with the passkey button.
5. **CLI**: `secrets init | seal | import | list | remove | rotate | recovery`.
6. **UI**: settings – people who may unlock (grant / remove), import upload, list of records (names and metadata).
7. **Migration** from Passbolt: while active, `agent-gate secrets export-from-vault`-style one-off – the loaded
   records are encrypted to `S_pub`; then switch `[vault] backend`.
8. Docs: credentials.md (local column), installation, operations (backup, recovery, rotation).

Rough size: PoC 1 day, steps 2–6 about 6–8 days, migration and docs 1–2 days.

## 7. PoC results (2026-12-16)

`poc/prf` – a page on `http://localhost:8787` with a go-webauthn server that derives a key from the PRF output and a
"gate key", seals a demo secret at the first unlock and opens it at the second.

| Browser | Authenticator | PRF enabled at registration | PRF output at registration | PRF at unlock, stable, store opened | Assertion without PRF |
|---|---|---|---|---|---|
| Chrome 159, Windows | platform, synced passkey (backup eligible; transports hybrid, internal) | yes | yes | yes | valid |
| Edge 159, Windows | phone over QR (cross-platform, hybrid), passkey in Google Password Manager, synced | yes | yes | yes | valid |

Findings:

- **go-webauthn v0.18.2** (already used by the gate) models PRF: `WithExtensionPRF`, `Credential.Extensions.PRFEnabled`.
  No new WebAuthn library; the approval ceremony without PRF keeps working with the same credential.
- The PRF output comes **already at registration** with both authenticators, so enrolling a person needs no second
  gesture there. The implementation still handles an authenticator that answers only at an assertion.
- A phone as the authenticator works over the hybrid transport, also for `localhost`.
- Both passkeys are **synced** (backup eligible): the PRF secret is synced with them, so the factor is as strong as
  the account that holds the passkey. **Accepted** (2026-12-16): a passkey in Google Password Manager is good enough;
  the gate key sealed to the vTPM still means a PRF output alone opens nothing.

Not tested: Firefox, Safari / iCloud Keychain, Windows Hello, hardware security keys. Both tested combinations are
Chromium; nothing follows from them for the other engines.

## 8. Decisions

1. **Alternative to Passbolt, chosen in the configuration**: `[vault] backend = "passbolt" | "local"`, default
   `passbolt` – an existing configuration keeps working unchanged (decided 2026-12-16).
2. **Passkey with PRF only** (option A); no passphrase fallback. **Synced passkeys are allowed** (§7).
3. `S` is opened only for the moment of decryption, not kept for the time of an activation (proposed, taken).
4. Import by **CLI** (`secrets add | seal | import`); upload in the UI and a "new secret" form are not built (§9).
5. Metadata (username, URI, description) in clear in `secrets.json` (proposed, taken).

## 9. As built (2026-12-16)

`[vault] backend = "local"` + `credential = "<name of the sealed gate key>"`; without `[vault]` the gate is a Passbolt
gate exactly as before. Operations: [deploy.md](../deploy.md) §3a.

**Code**

| Where | What |
|---|---|
| `internal/vault/local` | `secrets.json`: format, key hierarchy, strict parsing, atomic writes under a lock file; `Unlock`, `Enroll`, `Claim` (first access), `Grant`, `GrantWithRecovery`, `Seal` / `Import`; the gate key file |
| `internal/passkey` | PRF asked for at registration (`SetPRF`); a third ceremony kind, *vault* (`BeginVault` / `FinishVault`), with its own challenge label – an approval ceremony cannot be replayed as an unlock, nor the other way round |
| `internal/gate/localvault.go` | `ActivateWithPasskey`, enrol, grant, people, removal; the OTP path is refused on such a gate |
| `internal/vault` | `Vault.ActivateWith(fetch)` – the activation core (TTL, wipe, lock generations) is shared by both backends |
| `internal/ui/vault.go` | UNLOCK with a passkey on the dashboard; enrol / grant / who-can-unlock on *My passkeys* |
| `cmd/agent-gate/secrets.go` | `agent-gate secrets gate-key | recovery-key | init | add | seal | import | list | remove | grant | revoke` |

**Differences from the proposal above**

- **HPKE from the standard library instead of age** (§4.1).
- **One PRF salt per store**, not per passkey (`store.prf_salt`): the PRF output differs per credential anyway, and
  one salt lets the browser be asked before the gate knows which passkey will answer. `KEK` = HKDF-SHA256 over
  `PRF output || gate key`, salt = the credential id, info = a label and the person's oid; the wrapped `P_priv` is
  bound (AES-GCM additional data) to the person and the credential.
- **Enrolment and grant are two steps** (§4.5 had the passkey registration create `P_i`): a registered passkey is
  *enrolled* for unlocking by a ceremony of its own (the gate needs its PRF output once to create `P_i`); it then
  *waits* until it is granted the store. The grant is given by an administrator with a passkey that already opens the
  store, or by the person themselves with another passkey of theirs that does.
- **The first access is taken in the UI by the first administrator** (§4.5 had the first administrator create `S`).
  `secrets init` creates `S`, the recovery entry and a third copy of `S_priv`, `store.first_access`, encrypted to a
  public key derived from the gate key (HKDF; the gate writes the public half to `<state_dir>/gate-key.pub` when it
  starts, so `init` needs no secret). While nobody holds the store, the enrolment ceremony of an **administrator**
  ends with the gate opening that entry with its gate key and giving `S` to the passkey that just answered
  (`Store.Claim`); the entry is then removed – also by any other first grant – and never comes back. Everybody else
  is granted by a person. Consequences: no recovery key is needed to start; until the first administrator enrols,
  the gate VM alone can open the store (root on the VM in that window – the operator who has just seen the recovery
  key anyway); "first" means the first person with the administrator role who enrols, so the role's membership is
  what decides. `secrets init --no-first-access` keeps the stricter variant: first grant with the recovery key.
- The recovery key is the way back (no passkey opens the store, new VM): `agent-gate secrets grant <oid>` on the VM.
- The recovery key is an X25519 key in a text form (`AGENT-GATE-RECOVERY-1-…`); `secrets init` prints it once, or
  takes the public half of one made elsewhere (`secrets recovery-key`), so that the private half never is on the gate.

**Not built (yet)**

- Upload of an import file in the UI, and listing the records in the UI (the CLI does both).
- `secrets rotate` (new `S` after removing a person). Removal is effective on the gate at once, and an old copy of
  `secrets.json` is useless without the gate key; rotation matters only if the gate key leaked too.
- Migration from Passbolt (§6 step 7): records are entered again with `secrets add` / `seal`.
- A rate limit of failed unlock ceremonies beyond one use per ceremony and the audit record (there is nothing to
  guess: the key is 32 random bytes from the authenticator).
- The interface of 0003 (`Backend.Fetch(ctx, factor)`): the local store is wired next to the Passbolt source, not
  behind a common backend interface. 0003 stays the plan for a third backend.

**Verified / not verified**

- Verified by tests: no plaintext on disk; wrong PRF output, wrong gate key, a tampered file open nothing; ceremonies
  are single-use, bound to the person and the purpose; members cannot grant to others; the first access goes to an
  administrator only, to one passkey, once, and not with another gate key; removal locks the person; the CLI; the UI
  flow with a software authenticator.
- Verified by hand only in the PoC (§7), **not yet with the gate's own pages**: the browser side (`passkey.js`
  `unlock`, the UNLOCK button) against a real authenticator. Do this on the first deployment before relying on it.
