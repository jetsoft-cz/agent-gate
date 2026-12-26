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
- **The level is chosen before the gesture** and is part of the ceremony's binding (subject `ro` / `rw`): an unlock
  begun for read-only does not finish as read + write. A level changed in the form after the person pressed the button
  (an agent driving the signed-in browser) is refused, never raised.
- *Back to read-only* needs no gesture (dropping keys needs no secret): the level drops and whatever only read + write
  needed is wiped at once – with the minted tokens and the person's request-scoped keys (§3.3). An unlock of the same
  person that was already in flight is discarded when it completes, as for a lock: it cannot bring the write keys back.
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

A policy change while people are unlocked loads nothing new: the person unlocks again. It does take away: when a
target's definition changes, every live activation loses the (credential, target) pairs the new definition no longer
loads with an activation – the target is gone, its credential renamed, or it now requires a passkey at approval (its
`rw` key is then loaded per approval, §3.3) – and a name nobody needs any more is wiped at once. A change of rights
(assignments) alone narrows nothing in memory: the gate refuses at authorization what the person may no longer do, and
the loaded name goes with the activation.

**Exception – one credential on two sides.** A credential name that is target A's `ro` credential and target B's `rw`
credential is loaded at read-only, because A's read side needs it. It is served only for A (the need set is per pair,
D1): it is not usable for B's writes at read-only, but it is in memory. Like the `put_file` exception (D4) this is a
property of the policy – use separate credentials where that matters.

### 3.3 Write keys of passkey targets: loaded by the approval

For a target with `approval_passkey = "required"` the `rw` credential is never part of a need set. The approval
gesture – which already carries the PRF output and opens the store key (0006 §15) – decrypts exactly that credential,
after every other check, before the request leaves `pending`; it lives in a holder owned by the running request, is
used through the lease like any credential, is part of masking and of the secret-in-request check while it exists, and
is wiped when the request finishes, fails or panics. Nothing is loaded when the approval is refused for a reason known
without the key: the rights, the level, the request's state and the hash of what the person saw are checked before the
gesture opens anything (with Passbolt: before the OTP is used and before Passbolt is asked). The gesture and the
loading run without the definitions lock (a Passbolt login, list and fetch must not hold up unlocks and policy
changes); then the policy, the target revisions, the request, its hash and the keys the approval would load are
checked again under the lock, and what was loaded is wiped if anything differs.

Where the credential is a Passbolt resource, the approval also takes an **OTP** of the gate's Passbolt account: the
same gesture opens `passbolt:account`, the gate logs in once, reads only that resource, logs out; the OTP limits apply
as for an unlock. The gate knows before the gesture which case applies (record names in `secrets.json` are not
secret), so the page asks for the OTP only then.

The holder ends with the person's access, whatever ends it: a lock (mine, all), *Back to read-only*, an unlock at
read-only, the activation's expiry, the end of the request's target's own time (`unlock_ttl` shorter than the
activation – the holder has its own timer and checks its end on every use), closing that target, an unlock with every
target closed, or an administrator removing the person's passkeys. Each stops the next step and wipes the holder.
Approving still needs the read + write level.

A token minted for the `rw` side of a passkey target always goes into the request's own cache – also where the
activation serves the key because the `ro` side shares it (D3); such a request gets a holder without keys for it.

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
  about; tokens are re-minted). A `key:` record shared by a target's `ro` and `rw` side (a GitHub App with
  contents:read and contents:write) stays loaded while anybody still reads with it, so a write-scoped token minted
  from it would survive the reach it was minted for: the whole cache is therefore also wiped whenever what any person
  may use shrinks – an activation ends (expiry, Lock, Lock all), goes back to read-only, is replaced by a new unlock or
  narrowed by a policy change, one of its (credential, target) pairs runs out of time, a policy is applied. Closing a
  target wipes the tokens of that target only. What changes nothing wipes nothing: "Back to read-only" by a person
  already read-only with the same need set, and closing a closed target – neither needs a gesture, so neither may
  empty the cache for everybody. A call whose mint was discarded by such a wipe reads its key again and mints again
  (three attempts): the vault refuses the key if the caller's own access ended, so a colleague's lock is not reported
  to the caller as `locked`. The cache is not tracked per person; the cost is more re-minting. A request-scoped key, and the `rw` side
  of every passkey target, mints a token that is never put into the process-wide cache; key and token are wiped with
  the request.
- **D6 – The policy seal key** is dropped when the last activation ends (`OnEnd`), no longer on every wipe: a partial
  wipe (somebody else's lock) must not take it from the people still unlocked.
- **D7 – The Secrets page** shows, per record, when an unlock or approval in this process last opened it, "not
  opened since the start" otherwise, and the broken ones as before. It no longer claims that every record was verified.
- **D8 – The OTP-only test seam** (`Gate.Activate`, a vault `Source`, no store) has no gesture to load a JIT key from:
  it applies the same need set and levels, but there a passkey target's `rw` key is loaded with the activation (no
  served gate is built that way). The JIT path is tested with the store.
- **D9 – The level is bound to the unlock ceremony**, and a mismatch is refused rather than the level derived from the
  ceremony: the finish posts the level too, and a finish that differs from the begin unlocks nothing (the ceremony is
  spent). Refusing makes a tampered form visible to the person instead of silently unlocking at another level than
  the page showed.
- **D10 – A downgrade discards an unlock in flight** instead of capping it to read-only: the vault does not know
  which pairs of the in-flight need set are the read-only ones; the person unlocks again.

## 5. Open points

- `put_file` on passkey targets (D4) could move the destination read to the approval – with a second review of the
  diff. Not done.
- A credential that is one target's `ro` and another's `rw` credential is loaded at read-only (§3.2, exception).
- A change of assignments alone (a person loses `rw` on a target) narrows nothing in memory until the activation ends
  or is replaced; the gate refuses the use at authorization, and the token cache is wiped when a policy is applied.
- The Passbolt client keeps strings (§2).

## 6. As built

**Vault** (`internal/vault`). `Level`, `Need` (credential → target → TTL) and `Grant` (level, need, records). `ActivateWith`
takes a `Grant`; it keeps only records of the need set, installs or refreshes them, and wipes every name no live
activation needs any more (`collectLocked`) – after an expiry, a lock, `Downgrade`, `Drop` or a narrower unlock –
calling `OnWipe(names)` once. `Get` / `GetWithMeta` take the target: `ErrNotLoaded` for a pair outside the person's own
set, `ErrLocked` past `start + min(ttl, need TTL, target TTL)`. A timer wakes at the end of every (credential, target)
pair and of every activation. `OnShrink(oid, writeEnds)` runs whenever a person's reach shrinks, even where no name is
wiped: an activation ends (expiry, `Lock`, `LockAll`), is narrowed (`Downgrade`, `Drop`) or replaced, or one of its
pairs runs out of time; `writeEnds` when the read + write reach ended (end, downgrade, read-only replacing read +
write). `Downgrade` bumps the person's lock generation like `Lock`, so an activation in flight is discarded
(`ErrLockedWhileActivating`). `Drop(func(oid, name, target) bool)` removes pairs from every live activation. `Serves`,
`Level`, `Downgrade`, `Drop`, `OnShrink`, `LoadedNames` are new.

**Store** (`internal/vault/local`). `UnlockScoped` and `HolderOpen` open the store key, hand the seal key to the caller's
`choose`, and decrypt only what it returns; a `choose` error opens nothing. A damaged record that was not wanted is not
reported (it was not opened).

**Passbolt** (`internal/vault/passbolt.go`). The folder is listed without `contain[secret]`; each resource's metadata is
read without its secret; only wanted resources are fetched (`/secrets/resource/<id>.json`) and decrypted. Duplicates and
clashes with the store are refused on names, before any secret is fetched. `passbolttest` serves the per-resource
endpoint, counts what it sent and can hold a fetch (`SetBeforeSecret`).

**Gate** (`internal/gate/scope.go`, `rw.go`, `minted.go`). `needSet` from the verified policy; `admit` refuses a write
at read-only (`ErrReadOnly`, code `locked`), so approving, every executed step and `put_file`'s read at submission need
read + write. `BeginVaultUnlock` and `ActivateWithPasskey` take the level, bound to the ceremony (`unlockBinding`,
subject `ro` / `rw`; since 1.3.3 also whether Passbolt is left out: `ro-store-only` / `rw-store-only`); `Activate` (test seam) is read + write, `ActivateLevel` names it. Approving: `approvable`
(`MayApprove`, state, hash) before any key is loaded; the request-scoped holder (`reqHolder`) is created by
`approveJIT` from the approval gesture (`verifyHolderOpen`: seal key checked first) with `defMu` released, then
`stillApprovable` re-checks policy, revisions, request, hash and `jitNeeds` under it; a request on a passkey target
whose key the activation serves (D3) gets an empty holder for its rw tokens. The holder is registered right after the
request is approved (before the execution starts) and armed (`armHolder`: it ends at the person's access to the
request's targets, timer plus a check on every use; at once if the person is no longer read + write), used by the
request's leases (`lease.jit`), masked (`secretNeedles`, `ownSecretIn`), minted tokens in its own `mint.Cache`;
`dropHolder` runs in a `defer` of the execution goroutine; holders are wiped by `Lock`, `LockAll`, `Shutdown`,
`Downgrade`, a read-only unlock, an unlock with every target closed, closing the target (`SetTargetOpen`), removing a
person (`RemoveVaultPerson`, `RemovePersonPasskeys`) and `OnShrink` with `writeEnds` (`reachShrunk`: the activation's
expiry). `ApprovalNeedsOTP` tells the UI when the approval also needs the Passbolt OTP. `ReadOnlyNote` is added to the
`next` text of `rw_request` / `rw_status`. The seal key is dropped in `OnEnd`; the mint cache is emptied when a `key:`
name is wiped, on every `OnShrink` and when a policy is applied; closing a target wipes that target's tokens (D5). `dropStalePairs` (from
`definitionsChangedLocked`) drops the pairs a changed target no longer loads with an activation.

**UI**. *UNLOCK – READ ONLY* / *UNLOCK – READ + WRITE* (`data-level`, hidden `level`, set before the begin), the
checkbox *start with every target closed* (`closed=1` → every target closed); a post without `level` unlocks read-only
(the narrower), at the begin and at the finish alike; `/activate/begin` keeps the level with the ceremony and
`/activate/passkey` refuses a different one ("the level differs from the one the unlock was started with"). The level
badge on the access line, *Back to read-only* (`POST /read-only`), *UNLOCK – READ + WRITE* next to *Activate again* at
read-only. A request page at read-only shows why it cannot be approved and links to the unlock; the approval form gets
an OTP field only where `ApprovalNeedsOTP`. The Secrets page has an *Opened* column (D7).

**Deviations from the brief, and why**

- A seal mismatch at unlock now opens **no** credential (before: the store's records, without Passbolt). Agents are
  refused in that state anyway; the person restores or reseals and unlocks again.
- On the approval form the OTP is typed **before** the passkey gesture (one form, one post); at unlock the passkey comes
  first. The OTP is still checked only by Passbolt, under the same limits.
- D5 has a visible cost: tokens are minted again after any lock, downgrade, re-unlock, pair end or policy change of
  anybody, and a target's tokens after anybody closes it. A person who opens and closes a target in a loop still
  forces re-mints for that target (each one is in the audit log); calls retry, so they slow down rather than fail.
- The level of a form post without `level` is read-only, not an error.

**Tests**. `internal/vault/scoped_test.go` (need sets, per person, union and wipe, per-credential lifetime, timer,
downgrade, level, lock wins, downgrade wins over an unlock in flight, `OnShrink`, `Drop`),
`internal/vault/local/store_test.go` (`TestUnlockScoped`, `TestHolderOpen`), `internal/vault/passbolt_server_test.go`
(only wanted secrets fetched, clashes on names), `internal/gate/scope_test.go` (read-only, JIT approval from the store
and from Passbolt with an OTP, secret in the request, failures load nothing – a wrong hash opens no record and asks
Passbolt nothing, downgrade and locks, the holder ends with the access – expiry, a target's TTL, closing, the end by
an administrator –, the fetch runs outside `defMu` and a definition changed meanwhile is caught, a target switched to
a passkey loses its write key, need set incl. D4, rights after an unlock), `internal/gate/minted_test.go`
(`TestMintedSharedKeyWriteTokenGoes`), `internal/gate/localvault_test.go` (`TestUnlockLevelBoundToCeremony`),
`internal/gate/putfile_inline_test.go` (`TestPutAtReadOnly`), `internal/mcpserver` (`TestRWNextAtReadOnly`),
`internal/ui/scope_test.go`, `internal/ui/vault_test.go` (`TestVaultUnlockLevelBound`). Existing tests changed because
the behaviour changed on purpose: a credential no target of the person uses is no longer loaded (vault, secrets and
policy tests now unlock again after a policy change, or open the record with a holder gesture);
`TestMintedAuthorization` expects one re-mint and `TestMintedWipe` one more after a colleague's lock (D5);
`TestPasskeyApprovalBypasses` (a stale hash is refused before the ceremony is used); the unlock helpers begin at the
level they finish with; the UI tests expect the new buttons and flash text.

**Not covered by a test**: a minted (`key:`) write key loaded per approval, and the rw token of a passkey target whose
key the activation serves (D3) going into the request's cache (the code path – the holder's own mint cache – is shared
with the static-token path that is tested; the test seam without a store has no holders, D8); a lock arriving between
two steps of a running JIT request (the holder is tested directly); the holder's own timer firing in real time (the
check on use is tested with the fake clock); `ui.js` (the begin carries the level: read, not run in a browser).
