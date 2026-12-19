# 0007 – Scoped unlock: read-only or read + write, only what the person may use, write keys of passkey targets per approval

**Kind:** enhancement – a planned development of the tool, with the choices made along the way
**Status:** built (1.2) – §6 describes it as built
**Builds on:** [design.md](../design.md) §4.1, §4.2, §6, §12; [0006](0006-hosted-gate-and-runners.md) §5 (store, Passbolt behind the passkey), §9 (H1), §15 (gestures with a passkey that holds the store)

## 1. Problem

Until 1.1 one unlock opened **every** record of the gate's store and the **whole** Passbolt folder into one shared map
in memory, for everybody, until the last activation ended. A person who can only read two targets still loaded the
write keys of every target of every colleague, and they stayed in memory as long as anybody was unlocked.

What can read the gate's process memory (a core dump, a debugger on the host, a platform console, a memory-disclosure
bug) therefore got everything at any moment somebody was unlocked.

## 2. What it addresses, and what not

Addressed: the **amount** of plaintext in memory at a given moment, and **for how long**. After 0007 a credential is
in memory only while a live activation of a person who may use it, at the level that person chose, still needs it –
and the write key of a target whose writes are approved with a passkey only while that one approved request runs.

Not addressed:

- **H1 stays.** Whoever controls the deployment (the image, the host, the platform account) replaces the code and gets
  whatever the next unlock or approval loads. 0007 narrows what that is; it does not stop it.
- **Go strings.** The Passbolt client takes and returns strings (the account key, decrypted secrets); those copies
  stay in the heap until garbage collected. The gate wipes every byte slice it owns.
- **Masking** hides only what is loaded (and the request-scoped keys of running requests). A secret that is not
  loaded is not masked in output – it cannot be, the gate does not have it. Accepted: an output that contains a
  credential the gate has not loaded came from the target, not from the gate.
- Memory of the browser and of the person's device is out of scope as before.

## 3. Rules

### 3.1 Unlock level

An activation has a level: **read-only** or **read + write**.

- *UNLOCK – READ ONLY*: the person reads; no `rw` credential is loaded for them and none of their write requests can
  be approved, on any target.
- *UNLOCK – READ + WRITE*: reads, and writes can be approved.
- From read-only to read + write is a **new unlock** (the passkey ceremony, plus the OTP where Passbolt is configured).
  Approving at read-only is refused with its own `locked` message ("your access is unlocked read-only – unlock for
  writing, then approve"), distinct from "not active". The agent may submit at read-only; the result tells it to ask
  its human to unlock for writing before approving.
- *Back to read-only* needs no gesture (dropping keys needs no secret): the level drops and whatever only read + write
  needed is wiped at once.
- *Activate again* (extend) keeps the level unless the other button is used.
- Which targets are **open** (UNLOCK with every target closed, per-target Lock / Unlock) stays a separate choice.

### 3.2 The need set

At an activation of person P at level L the gate computes P's need set from the policy in effect – after the policy
seal is verified (a mismatch loads nothing):

- every target T visible to P: T's `ro` credential;
- at read + write, every T on which P has `rw`: T's `rw` credential – **except** where T requires a passkey at approval
  and accepts no `put_file` (§3.3);
- a credential used by both sides of T is needed as soon as either side needs it.

The need set is a set of (credential, target) pairs with the target's TTL. Then:

- **the store opens only wanted records** – the store key is opened, the policy is verified with the seal key derived
  from it, the need set is computed, and only then are the wanted records decrypted; the others are not touched.
  `gate:identity` and, with Passbolt, `passbolt:account` are wanted by the gate itself for the unlock;
- **Passbolt reads only wanted secrets** – the folder is listed without secrets (names are plain on v4; on v5 the
  metadata is decrypted, never a secret), duplicate names and clashes with the store are refused on names as before,
  and the secret of each wanted resource is fetched and decrypted on its own;
- **the vault holds the union** of the live activations' need sets. An activation installs and refreshes its own names
  and keeps those of others; when an activation ends, is narrowed (back to read-only) or replaced by one with fewer
  rights, every name no live activation needs any more is wiped at once;
- **a credential is served per person**: only to a person whose own need set has it *for that target* – never because
  a colleague's unlock loaded it. A name outside the set is refused with its own message ("not loaded for your
  unlock – rights or policy changed since, or the unlock is read-only: unlock again"), audited as
  `credential_not_loaded`, distinct from `credential_missing`;
- **per-credential lifetime**: a name is wiped when the last (activation, target) pair that needs it ends –
  `start + min(ttl, target TTL)` – not when the whole activation ends.

A policy change while people are unlocked loads nothing new: the person unlocks again.

### 3.3 Write keys of passkey targets: loaded by the approval

For a target with `approval_passkey = "required"` the `rw` credential is never part of a need set. The approval
gesture – which already carries the PRF output and opens the store key (0006 §15) – decrypts exactly that credential,
after every other check, before the request leaves `pending`; it lives in a holder owned by the running request, is
used through the lease like any credential, is part of masking and of the secret-in-request check while it exists, and
is wiped when the request finishes, fails or panics. Nothing is loaded when the approval is refused.

Where the credential is a Passbolt resource, the approval also takes an **OTP** of the gate's Passbolt account: the
same gesture opens `passbolt:account`, the gate logs in once, reads only that resource, logs out; the OTP limits apply
as for an unlock. The gate knows before the gesture which case applies (record names in `secrets.json` are not
secret), so the page asks for the OTP only then.

A lock (mine, all), the end of the activation or *Back to read-only* stops the next step and wipes the holder.
Approving still needs the read + write level.

## 4. Decisions

Where the brief left room, the stricter option was taken:

- **D1 – Need set per (credential, target).** A credential is served for a target only if *that* pair is in the
  person's set; a policy change that points another target at an already loaded credential does not make it usable
  there until the person unlocks again (and the binding check `lease.bound` still applies).
- **D2 – The level lives in the vault's activation**, so it ends, expires and is locked together with it.
- **D3 – A credential used by both `ro` and `rw` of a passkey target** is loaded at activation (the `ro` side needs it);
  the approval then loads nothing extra. JIT applies only to an `rw` credential that is not already the person's.
- **D4 – `put_file` and passkey targets.** `put_file` reads the destination with the `rw` key **at submission**, to
  pin and show the old file; no gesture exists then. A passkey target that accepts `put_file` therefore keeps its `rw`
  key in the need set at read + write (a residual, stated in policy.md). A passkey target without
  `put_file` gets JIT. At read-only a `put_file` submission is refused with "ask your human to unlock for writing,
  then submit again".
- **D5 – Minted tokens.** When any `key:` record is wiped or replaced, the whole token cache is wiped (simple to reason
  about; tokens are re-minted). A request-scoped key mints a token that is never put into the process-wide cache;
  key and token are wiped with the request.
- **D6 – The policy seal key** is dropped when the last activation ends (`OnEnd`), no longer on every wipe: a partial
  wipe (somebody else's lock) must not take it from the people still unlocked.
- **D7 – The Secrets page** shows, per record, when an unlock or approval in this process last opened it, "not
  opened since the start" otherwise, and the broken ones as before. It no longer claims that every record was verified.
- **D8 – The OTP-only test seam** (`Gate.Activate`, a vault `Source`, no store) has no gesture to load a JIT key from:
  it applies the same need set and levels, but there a passkey target's `rw` key is loaded with the activation (no
  served gate is built that way). The JIT path is tested with the store.

## 5. Open points

- `put_file` on passkey targets (D4) could move the destination read to the approval – with a second review of the
  diff. Not done.
- The Passbolt client keeps strings (§2).

## 6. As built

**Vault** (`internal/vault`). `Level`, `Need` (credential → target → TTL) and `Grant` (level, need, records). `ActivateWith`
takes a `Grant`; it keeps only records of the need set, installs or refreshes them, and wipes every name no live
activation needs any more (`collectLocked`) – after an expiry, a lock, `Downgrade` or a narrower unlock – calling
`OnWipe(names)` once. `Get` / `GetWithMeta` take the target: `ErrNotLoaded` for a pair outside the person's own set,
`ErrLocked` past `start + min(ttl, need TTL, target TTL)`. A timer wipes names whose last pair ended, not only whole
activations. `Serves`, `Level`, `Downgrade`, `LoadedNames` are new.

**Store** (`internal/vault/local`). `UnlockScoped` and `HolderOpen` open the store key, hand the seal key to the caller's
`choose`, and decrypt only what it returns; a `choose` error opens nothing. A damaged record that was not wanted is not
reported (it was not opened).

**Passbolt** (`internal/vault/passbolt.go`). The folder is listed without `contain[secret]`; each resource's metadata is
read without its secret; only wanted resources are fetched (`/secrets/resource/<id>.json`) and decrypted. Duplicates and
clashes with the store are refused on names, before any secret is fetched. `passbolttest` serves the per-resource
endpoint and counts what it sent.

**Gate** (`internal/gate/scope.go`). `needSet` from the verified policy; `admit` refuses a write at read-only
(`ErrReadOnly`, code `locked`), so approving, every executed step and `put_file`'s read at submission need read + write.
`ActivateWithPasskey` takes the level; `Activate` (test seam) is read + write, `ActivateLevel` names it. The
request-scoped holder (`reqHolder`) is created by `approveJIT` from the approval gesture (`verifyHolderOpen`: seal key
checked first), registered right after the request is approved (before the execution starts), used by the request's leases
(`lease.jit`), masked (`secretNeedles`, `ownSecretIn`), minted tokens in its own `mint.Cache`; `dropHolder` runs in a
`defer` of the execution goroutine; `Lock`, `LockAll`, `Shutdown`, `Downgrade` and a read-only unlock wipe holders.
`ApprovalNeedsOTP` tells the UI when the approval also needs the Passbolt OTP. `ReadOnlyNote` is added to the `next`
text of `rw_request` / `rw_status`. The seal key is dropped in `OnEnd`; the mint cache is emptied when a `key:` name is
wiped (D5).

**UI**. *UNLOCK – READ ONLY* / *UNLOCK – READ + WRITE* (`data-level`, hidden `level`), the checkbox *start with every
target closed* (`closed=1` → every target closed); a post without `level` unlocks read-only (the narrower). The level
badge on the access line, *Back to read-only* (`POST /read-only`), *UNLOCK – READ + WRITE* next to *Activate again* at
read-only. A request page at read-only shows why it cannot be approved and links to the unlock; the approval form gets
an OTP field only where `ApprovalNeedsOTP`. The Secrets page has an *Opened* column (D7).

**Deviations from the brief, and why**

- A seal mismatch at unlock now opens **no** credential (before: the store's records, without Passbolt). Agents are
  refused in that state anyway; the person restores or reseals and unlocks again.
- On the approval form the OTP is typed **before** the passkey gesture (one form, one post); at unlock the passkey comes
  first. The OTP is still checked only by Passbolt, under the same limits.
- D5 has a visible cost: when a short target's `key:` expires, the other minted targets mint once more.
- The level of a form post without `level` is read-only, not an error.

**Tests**. `internal/vault/scoped_test.go` (need sets, per person, union and wipe, per-credential lifetime, timer,
downgrade, level, lock wins), `internal/vault/local/store_test.go` (`TestUnlockScoped`, `TestHolderOpen`),
`internal/vault/passbolt_server_test.go` (only wanted secrets fetched, clashes on names),
`internal/gate/scope_test.go` (read-only, JIT approval from the store and from Passbolt with an OTP, secret in the
request, failures load nothing, downgrade and locks, need set incl. D4, rights after an unlock),
`internal/gate/putfile_inline_test.go` (`TestPutAtReadOnly`), `internal/mcpserver` (`TestRWNextAtReadOnly`),
`internal/ui/scope_test.go`. Existing tests changed because the behaviour changed on purpose: a credential no target
of the person uses is no longer loaded (vault, secrets and policy tests now unlock again after a policy change, or open
the record with a holder gesture); `TestMintedAuthorization` expects one re-mint (D5); the UI tests expect the new
buttons and flash text.

**Not covered by a test**: a minted (`key:`) write key loaded per approval (the code path – the holder's own mint
cache – is shared with the static-token path that is tested); a lock arriving between two steps of a running JIT
request (the holder is tested directly).
