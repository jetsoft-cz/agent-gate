# First setup in the browser

This page is for the person who has just deployed agent-gate and now sets it up for the first time. It starts where
[deploy.md](deploy.md) §1–§4 end: the container (or service) runs, `https://<gate>/healthz` answers `ok`, and the two Entra
registrations of [deploy.md §2](deploy.md#2-entra-id-two-app-registrations) exist. It ends with an agent that reads a target and
a write you approved. The reference for each step is linked; this page only says what to do in which order, what you see, and
how to recognise that something went wrong.

**A single-user gate** (`auth = "single-user"`, no Entra – [enhancements/0008](enhancements/0008-single-user.md)) differs in
steps 1, 2 and 9 only: instead of signing in, the sign-in page offers *Set up this gate: register the first passkey* – do it right
after the first start, whoever does it first becomes the owner – and you are then signed in with that passkey (*Sign in with
passkey* afterwards). *Add a passkey* asks for one of your passkeys again instead of a Microsoft sign-in. The owner's permission
role is `agent-gate-scope-owner`; there are no other people. Agents connect to `https://<gate>/mcp` without signing in.

`<gate>` stands for the host name in `AGENT_GATE_URL`. The screenshots come from the UI with invented example data.

| Step | What | Needed for |
|---|---|---|
| 0 | Before you start | everything |
| 1 | Sign in | everything |
| 2 | Add a passkey | everything |
| 3 | Create the secret store, store the recovery key | everything |
| 4 | UNLOCK | changing the policy |
| 5 | Policy: targets and permissions | agents |
| 6 | Secrets | agents |
| 7 | Runners | only targets in a private network |
| 8 | Connect Claude and test end to end | agents |
| 9 | A second administrator and other people | before you rely on the gate |
| 10 | Troubleshooting | |

## 0. Before you start

- **Roles in Entra** (enterprise application of the gate → *Users and groups*). Assign to your **ordinary work account** – the one
  you will also connect Claude with – `agent-gate-admin`, `agent-gate-member` and the permission roles `agent-gate-scope-<name>` for
  the targets you want to use yourself. Do not create a separate admin account for the gate: the gate gives an agent exactly the
  targets of the person it signs in as, a write is approved only by the person whose agent asked for it, and the passkey that holds
  the secret store belongs to one account. Splitting this over two accounts means two passkeys, two sign-ins and an agent that
  cannot use the administrator's targets. `agent-gate-admin` alone grants no target. A changed role assignment takes effect at
  the next sign-in.
- **The claim `auth_time` on the ID token** of the gate registration (*Token configuration → Add optional claim → ID → auth_time*).
  Entra calls it an *optional claim*, but the gate needs it: adding a passkey requires a fresh sign-in, and without `auth_time` the
  gate cannot tell that the sign-in was fresh and refuses (§10). `scripts/entra-setup.ps1` lists it under *Still to do by hand*.
- **A browser and a passkey provider with the WebAuthn PRF extension.** Known to work: Chrome with Google Password Manager, Edge
  with a phone. Supported in principle: current Windows Hello, iCloud Keychain, most security keys with a PIN. A passkey without
  PRF can be registered but cannot be enrolled for unlocking – the gate says so when you try. A security key needs a PIN or
  fingerprint (user verification).
- **A safe, offline place for the recovery key** – paper in a safe, or a password manager that is not the one holding your passkey.
  It is shown once in step 3, and you need to have the place ready before you click.
- **Two passkeys if you can** (laptop and phone, or a passkey and a security key), so that one lost device does not lock you out.
  You can add the second later (§9).

## 1. Sign in

Open `https://<gate>/admin`. You see the sign-in card; click **Sign in with Microsoft** and sign in with the account of step 0.

![The sign-in card of agent-gate with the button "Sign in with Microsoft"](images/setup-signin.png)
*Click **Sign in with Microsoft**.*

You land on the **Dashboard**. Its *Your access* card says that the secret store does not exist yet and points to *My passkeys*.

What can go wrong:

- `403` after the Microsoft sign-in: the account has neither `agent-gate-member` nor `agent-gate-admin` (or the assignment has not
  arrived yet – sign out and in again).
- **AADSTS7000218**: the redirect URI `https://<gate>/admin/callback` is registered under the platform *Web*; move it to *Mobile and
  desktop applications* ([deploy.md §2](deploy.md#2-entra-id-two-app-registrations)).
- The page does not load at all right after you created the DNS record: see *DNS_PROBE_FINISHED_NXDOMAIN* in §10.

## 2. Add a passkey

Open **My passkeys** in the top bar. On a new gate your table is empty.

![The My passkeys page of an administrator: the table of the person's passkeys, the buttons "Enrol a passkey and create the secret store" and "Add a passkey"](images/setup-add-passkey.png)
*Click **Add a passkey**. (On a new gate the table is empty and the enrol button appears only after the first passkey is registered.)*

1. **Add a passkey** sends you to Microsoft for a **new sign-in**: Microsoft asks for your password (or another method) again even
   though you are signed in. This is intended – registering a passkey needs a sign-in that is at most 5 minutes old.
2. Back on *My passkeys* the page now shows a **Label** field and **Register passkey**. You have about 5 minutes for one registration;
   after that, or after one registration, *Add a passkey* starts again with a fresh sign-in.
3. Type a label and click **Register passkey**. The browser's passkey dialog opens: choose where the passkey is created (this
   device, a phone, a security key, the password manager) and confirm with the PIN, fingerprint or face.

![The passkey table after the fresh sign-in: the Label field with the button "Register passkey"](images/setup-register-label.png)
*After the fresh sign-in: type a **Label**, click **Register passkey**, then confirm in the browser's dialog.*

**The label** is only a name for you and for the audit log ("Work laptop", "Phone"), at most 64 characters; empty becomes
`passkey`. It **cannot be changed later** – to rename a passkey, remove it and add it again (and, if it held the store, have it
enrolled and granted again; do not remove the only passkey that holds the store).

**Synced or device-bound.** The column *Synced / backup* shows what the authenticator reported:

- **synced (backed up)** – the passkey lives in a password manager (Google Password Manager, iCloud Keychain, a third-party
  manager) and is copied to every device of that account. Losing a device does not lose it. But **whoever controls that
  password-manager account holds the passkey**, and with it everything the passkey can do here – unlock and confirm changes. That
  account's password, its second factor and its recovery options become part of the gate's security.
- **bound to one device** – the key never leaves the device or the security key. Nobody can take it from an account, but losing
  the device loses the passkey. **can be synced, not backed up** – the authenticator could sync it but has not.

Either kind works with the gate. A device-bound passkey is the stronger choice for the store's first holder; then register a second
one as a fallback.

What can go wrong: *Add a passkey* does nothing, or Microsoft's page shows an error, or the gate answers *Passkey not added* – see §10.

## 3. Create the secret store (first administrator only)

As long as no secret store exists, an administrator's *My passkeys* shows **Enrol a passkey and create the secret store** and a blue
note *The secret store does not exist yet*. (Members see only a note that an administrator has to create it first.)

![The button "Enrol a passkey and create the secret store" with the note that the store does not exist yet](images/setup-enrol-create-store.png)
*Have the place for the recovery key ready, then click **Enrol a passkey and create the secret store**.*

1. Click the button. The browser's passkey dialog opens; choose the passkey that should **hold the store** – the one you keep. The
   gate creates the store in this one step and gives it to that passkey.
2. The next page is **Recovery key of the secret store** with a yellow box *It is shown only once*. It shows the recovery key, the
   store key fingerprint and the recovery key fingerprint. **Write the key down or print it and keep it offline.** The gate does not
   keep it and cannot show it again – not after a reload, not to anybody. Note the fingerprints too.
3. Tick **I have stored the recovery key offline** and click **Done**. Back on *My passkeys* the message says *secret store created –
   you hold it with this passkey*; the passkey's *Unlocking* column says **unlocks**.

There is no screenshot of the recovery-key page on purpose; it is the one page whose content must never end up in a picture.

**What the recovery key is for.** It opens the store without any passkey. It is the only way back when every passkey that unlocks is
lost, or when the host name of the gate had to change (passkeys are bound to it). It is never pasted into the gate's UI: recovery runs
**offline** on an administrator's machine with `agent-gate recover` on a copy of `state/secrets.json`, which grants the store to a
person's newly enrolled passkey; the file is then put back ([deploy.md §15](deploy.md#15-backup-recovery-upgrading-operating)).
Whoever has the recovery key **and** a copy of `secrets.json` can read every secret – keep the key away from the backups.

If you close the tab without ticking the box, the store exists anyway and your passkey holds it; only the confirmation is missing in
the audit log. If you did not store the key, tell the other administrators: a lost passkey can then not be recovered (create a new store
instead – deploy.md §15).

## 4. UNLOCK

Open the **Dashboard**. The *Your access* card now has the unlock form.

![The "Your access" card with the "Open for" selection and the unlock buttons](images/setup-unlock.png)
*Click **UNLOCK – READ + WRITE** (or **UNLOCK – READ ONLY**) and confirm with your passkey.* (The screenshot still shows the
buttons before 1.2.)

- **Open for** – how long the targets stay open; *each target its own time* uses each target's `unlock_ttl`.
- **UNLOCK – READ ONLY** loads only the keys your agent needs to read: writes can be submitted but you cannot approve them until
  you unlock again with **UNLOCK – READ + WRITE**, which loads the write keys too. *Back to read-only* (on the dashboard while
  active) drops the write keys at once, without a passkey. Where a target requires a passkey at approval, its write key is not
  loaded at all by the unlock: approving a request loads it for that request only (with Passbolt, the approval then also asks for
  the one-time password).
- **start with every target closed** loads the keys with every target closed, and you then open the targets one by one.
- The browser asks for the passkey; a dialog *Unlocking* shows the progress. With a Passbolt connection (step 6) a field for the
  one-time password follows, unless you tick **unlock without Passbolt**: then only the keys kept in the gate are loaded (for when
  Passbolt is down).

An administrator can unlock even without any target – and must: **every change of the policy needs your own live activation**
(read-only is enough). A target you add or a permission you grant takes effect for a person at their next unlock: a policy change
loads no credential.
*Lock mine* ends your activation; *Lock all* (red, administrators) ends everybody's at once.

What can go wrong: *none of your passkeys is enrolled for unlocking* – you used a passkey other than the one of step 3; *this passkey
or browser did not return the key material unlocking needs* – no PRF support in this browser/passkey combination.

## 5. Policy: targets and permissions

Open **Settings** (administrators only). The sub-navigation at the top leads to *Policy*, *Targets*, *Permissions*, *Secrets* and
*Runners*.

![The top of the Settings page: the sub-navigation Policy, Targets, Permissions, Secrets, Runners, and the links "Import an agent-gate.toml" and "Export as TOML"](images/setup-settings-policy.png)
*Under **Policy**: **Import an agent-gate.toml**, or the **Edit** / **New** buttons of each card.*

If the page shows *Changing the policy needs your own activation*, go back to step 4.

**Either import a whole file** – *Import an agent-gate.toml*: choose the file or paste the text, **Review import**. A file from an
earlier version of the gate works, as does [examples/agent-gate.toml](../examples/agent-gate.toml) adapted to your targets.
`[server]` and `[entra]` in it are ignored with a note. Check it beforehand with `agent-gate check-config <file>`.

![The page "Import a policy" with the file selection, the text field and the button "Review import"](images/setup-import.png)
*Choose the file or paste it, then **Review import**.*

**Or write it item by item** on the cards of *Policy*: *Targets → New http target / New ssh target* opens an editor with an example;
you write the keys of one `[targets.<name>]` table without the header line, then **Review change**. What to write:
[policy.md](policy.md) (§4 targets, §1 preparing the accounts on a target).

**Every change is confirmed.** *Review import* and *Review change* lead to a page *Confirm: …* with the diff of what changes. **Confirm
with passkey** puts it into effect at once; *Cancel* drops it. A change that would leave the policy invalid, or remove something still
referenced, is refused with the reason.

![The page "Confirm: change" with the diff of a target and the button "Confirm with passkey"](images/setup-confirm-change.png)
*Read the diff, then **Confirm with passkey**.*

**Permissions** – *Settings → Permissions* says which permission role gets which right on which target. Under **Add a permission role**
type the role exactly as the Entra app role value, e.g. `agent-gate-scope-site` (lower case; the gate cannot check that it exists in
Entra, so a typo silently grants nobody anything), choose a target and the right (`ro`, `rw`, or `rw` narrowed by an rw filter), **Add
role**. Further targets are added in the role's card with **Add target**; a right is changed with **Save**. Each change is confirmed
with the passkey like any other. Who *holds* a role is decided in Entra, not here. An import with an `[assignments]` section sets the
permissions in the same step.

![A permission role card with its targets and rights, and the card "Add a permission role"](images/setup-permissions.png)
*Under **Add a permission role**: the role exactly as in Entra, a target, a right, **Add role**.*

Until a target is assigned to one of your roles, it does not appear under *Your targets* on the Dashboard and your agent does not see it.

## 6. Secrets

*Settings → Secrets*. Every credential a target names (`credential = "<name>"`) is a record here – entered once, never shown again.

![The card "In the store" with the buttons "Add a secret", "Generate an SSH key", "Generate a certificate" and two example records](images/setup-secrets.png)
*Use **Add a secret**, **Generate an SSH key** or **Generate a certificate**; each is confirmed with your passkey.*

- **Generate an SSH key** for ssh targets: the private key is created inside the gate; copy the shown `ssh-ed25519 … agent-gate:<name>`
  line into the target account's `authorized_keys` (it stays downloadable as `.pub`).
- **Generate a certificate** for an Entra service principal (Azure targets); download it (PEM or CER) and upload it to the app
  registration.
- **Add a secret** for what another system issues: API tokens, passwords, a GitHub App's key. Name it `<kind>:<name>` (`ssh:`, `token:`,
  `key:`); fill **URI** with the target's address and, for ssh, **Username** with the account – the gate hands the record out nowhere
  else. The *Read-only account* box is a label only; a trusted read needs no mark on its record.
- **Reserved names**: `passbolt:account` (the Passbolt account key, below) and `gate:identity` (the gate's key for runners, created with
  the store) cannot be used for credentials.

Every addition, replacement and removal is confirmed with a passkey that holds the store; it needs no unlock. A record is used from the
**next** unlock: after adding secrets, *Lock mine* and UNLOCK again. A target whose record is missing or does not match its address gets
no credential (`target_error`; the audit log says why). Details: [credentials.md](credentials.md).

Order: [policy.md](policy.md) recommends creating the records before the targets that name them. With an import first, the targets exist
at once and work as soon as their records are added and you have unlocked again – both orders end in the same state.

**Passbolt (optional – start without it).** A Passbolt connection (*Settings → Policy → Passbolt connection → Edit*) makes the gate also
load the resources of one Passbolt folder at every unlock. It is a **second source**, not a replacement: records in the gate's own store
keep working and you can keep adding them. Two consequences:

- A name may be in **only one** of the two sources; if both hold the same `<kind>:<name>`, every unlock is refused and names the record.
- From the moment the connection is saved, an ordinary unlock is **refused** until the gate's Passbolt account key is in the store (*Settings →
  Secrets → Passbolt → Enter the account key*), and then also asks for a **one-time password** of the gate's Passbolt account. *Unlock
  without Passbolt* needs neither and loads only the gate's own records.

Get the gate working with its own store first; add Passbolt afterwards if you need it ([deploy.md §10](deploy.md#10-passbolt-optional)).

## 7. Runners (optional: targets in a private network)

Skip this unless a target is in a network the gate cannot reach. A runner is the same binary on a machine in that network; it connects
**out** to the gate. Install and configure it as in [runner.md](runner.md): its file needs the gate's URL, the destinations it may open,
and the gate's identity key, which you copy from *Settings → Runners → The gate's identity* (`gate_key`).

At its first start the runner prints its id and appears on *Settings → Runners* under **Waiting for approval**.

![The card "Waiting for approval" with a runner's id, what it reports, the name field and the button "Approve…"](images/setup-runner-approve.png)
*Compare the id with the runner's output, type a name, **Approve…**, then confirm with your passkey.*

Then point the target at it with `via = "<name>"` in the target's definition (a policy change). A plain `http://` target cannot use a
runner. Runners work only while somebody is unlocked; otherwise they show *waiting for the gate*.

## 8. Connect Claude and test end to end

You need: the URL `https://<gate>/mcp` and the **client ID** of the Claude client registration – `scripts/entra-setup.ps1` prints it as
*Client ID to enter in Claude* (it is also the value of `AGENT_GATE_MCP_CLIENT_IDS`).

- **claude.ai / Claude apps:** *Settings → Connectors → Add custom connector*; URL `https://<gate>/mcp`; under the advanced settings the
  **OAuth Client ID** (no secret). Connecting opens the Microsoft sign-in – sign in with the same account as in the gate.
- **Claude Code:** an HTTP MCP server with URL `https://<gate>/mcp` and the same client ID as a pre-registered OAuth client, with the
  callback port of a `http://localhost:<port>/callback` redirect URI of the Claude client (default 8400 in the script); details in
  [deploy.md §13](deploy.md#13-connecting-agents-and-using-the-gate).

**The end-to-end check:**

1. In the gate: UNLOCK (step 4).
2. Ask the agent to list its targets (`list_targets`) – it shows exactly the targets your roles have. `gate_help` explains the tools.
3. **A read:** ask for something harmless on a target with `ro`, e.g. the uptime of an ssh target or a GET on an http target. The result
   comes back at once; nothing needs approval.
4. **A write:** on a target where you have `rw`, ask for a small, harmless change. The agent calls `rw_request` and gives you a link
   `https://<gate>/admin/rw/<id>`; the request also appears on the Dashboard under *Waiting for your approval*. Read exactly what will be
   sent and click **Approve and run** – or **Approve with passkey** where the target requires a passkey (it then asks for a passkey that
   holds the store). The agent picks up the result with `rw_status`.

![Two write requests on the Dashboard: what is sent, the reason, and the buttons "Reject", "Approve and run" and "Approve with passkey"](images/setup-approve-write.png)
*Read what will be sent, then **Approve and run** or **Approve with passkey** – or **Reject**.*

Both steps are in the audit log under your name. If the read works and the write ran after your approval, the gate is set up.

What can go wrong: *Approval required* (AADSTS90095) when connecting – admin consent for the Claude client is missing (run the script
again with `-GrantAdminConsent`); `403` – the account lacks `agent-gate-member`; an empty `list_targets` – no permission role of yours is
assigned to a target (step 5), or the role is not on your account in Entra; *This request cannot be approved now* – your unlock for that
target is not active.

## 9. A second administrator and other people

Do this soon: as long as one passkey of one person holds the store, losing it leaves only the recovery key.

**In Entra:** assign the person `agent-gate-member` (or `agent-gate-admin`) and their permission roles.

**The person**, signed in to `https://<gate>/admin`:

1. *My passkeys* → **Add a passkey** (fresh Microsoft sign-in) → label → **Register passkey**, as in step 2.
2. **Enrol a passkey for unlocking** and choose that passkey in the browser's dialog. The passkey's *Unlocking* column changes to
   **waiting for a grant**. An enrolled passkey opens nothing yet.

**An administrator who can unlock**, on *My passkeys*, card **Secret store – who can unlock**:

3. Check with the person, outside the gate (phone, chat), that the waiting enrolment in their row is theirs.
4. Click **Grant** in their row and confirm with **your own** passkey. Their *Passkeys that unlock* count goes up; their passkey now says
   **unlocks**.

![The card "Secret store – who can unlock": people with the number of passkeys that unlock, the number waiting, and the buttons "Grant" and "Remove"](images/setup-grant.png)
*In the person's row: **Grant**, then confirm with your own passkey.*

**Grant before the gate restarts.** The gate grants only to enrolments it has seen in its current run (it keeps the proof of the
enrolment in memory, so that a public key written into `secrets.json` by somebody else is never granted). After a restart the row still
shows the waiting passkey, but *Grant* answers *the waiting passkey was not enrolled since the gate last started* – the person clicks
**Enrol a passkey for unlocking** again (with the same passkey), then grant.

**A person's own second passkey:** they register it, enrol it, and then grant it themselves with the passkey that already unlocks
(**Grant the store to my waiting passkey** on their *My passkeys*). No administrator is needed.

**The levels of a passkey:**

| State on *My passkeys* | How it got there | What it can do |
|---|---|---|
| registered, *not enrolled* | Add a passkey | nothing on its own; it is the step before enrolling |
| *waiting for a grant* | Enrol a passkey for unlocking | nothing yet |
| *unlocks* | granted (or created the store) | UNLOCK, and every confirmation: approving a write with a passkey, confirming a policy or secret change, granting, removing |

Every confirming gesture needs a passkey that **holds the store**, not merely a registered one – the gate checks it cryptographically
through the passkey's grant.

**Removing.** *Remove* in *Secret store – who can unlock* takes the store away from a person and locks their access at once; *Remove all*
in *Passkeys of all people* removes all passkeys of a person (lost device, person leaving). Both are confirmed with your passkey. If the
person is the **last** holder of the store, a question asks whether you have the recovery key at hand; without it the removal does not
happen. Leaving people: also remove their Entra roles ([deploy.md §8](deploy.md#8-people-roles-and-assignments)).

## 10. Troubleshooting

| What you see | Cause | What to do |
|---|---|---|
| **Add a passkey** does nothing (no redirect to Microsoft; the browser console reports a Content-Security-Policy `form-action` violation) | an older build: Chromium applies `form-action` to the redirect to Microsoft, and the CSP did not allow the Entra authority | fixed in the current build; update the gate |
| *sign-in failed* right after the fresh Microsoft sign-in of *Add a passkey* | an older build: with `max_age=0` Entra issues an ID token whose `exp` equals its `iat`, and the strict check refused it | fixed in the current build (a leeway of 30 s past `exp` for the code-exchange token); update the gate |
| *Passkey not added* … *the ID token has no auth_time claim* | the optional claim `auth_time` is missing on the ID token | add it (step 0), then *Add a passkey* again |
| *Passkey not added* … *This was not a fresh sign-in* | Microsoft reused an existing sign-in | *Add a passkey* again and sign in with the password when asked; do not take more than 5 minutes |
| *adding a passkey needs a fresh sign-in – use "Add a passkey" again* | more than 5 minutes passed since the fresh sign-in, or a passkey was already registered with it | *Add a passkey* again |
| **DNS_PROBE_FINISHED_NXDOMAIN** right after you created the DNS record | your resolver (or the browser) asked before the record existed and cached the negative answer | wait for the negative-cache time (minutes, up to the zone's SOA minimum), or flush: `ipconfig /flushdns` on Windows, *Clear host cache* at `chrome://net-internals/#dns` or `edge://net-internals/#dns`; check with `nslookup <gate> 1.1.1.1` |
| signed out after the gate restarted; *sign-in state mismatch* | UI sessions and sign-ins in progress are kept in memory only; a restart also ends every activation | sign in again and UNLOCK again |
| *none of your passkeys is enrolled for unlocking* | the passkey you used is registered but not enrolled | *Enrol a passkey for unlocking*, then have it granted |
| *this passkey is enrolled but was not granted the secret store yet* | waiting for a grant | an administrator grants it (§9) |
| *the waiting passkey was not enrolled since the gate last started* (on *Grant*) | the gate restarted between enrolment and grant | the person enrols again, then grant (§9) |
| *this passkey or browser did not return the key material unlocking needs* | no WebAuthn PRF in this browser/passkey combination | use another passkey provider or browser (step 0) |
| *this needs a passkey of yours that holds the secret store* | confirming with a passkey that is only registered | use the passkey that unlocks, or have yours granted |
| *Passbolt is unavailable* at UNLOCK | the Passbolt server cannot be reached | tick *unlock without Passbolt*: the keys kept in the gate are loaded, those in Passbolt are not |
| *Unlocking is possible only without Passbolt* | a Passbolt connection is saved but its account key is not in the store | *Settings → Secrets → Passbolt → Enter the account key*, or remove the connection |
| a target is *not opened* after UNLOCK, its calls fail with `target_error` | its record is missing or was not loaded, or its URI / username does not match the target – the dashboard says which | fix the record (step 6), then unlock again (with Passbolt, if the key is kept there) |

**Where the audit log is.** Every step above is recorded, as JSON lines, in the audit directory: `AGENT_GATE_AUDIT_DIR` – `/data/audit`
in the image, `/home/agent-gate/audit` on App Service with App Service storage (deploy.md §4.1), `<data>\audit` (Windows,
`%ProgramData%\agent-gate\audit`) or `/var/lib/agent-gate/audit` (Linux) when installed as a service. The state is beside it in the
state directory (`AGENT_GATE_STATE_DIR`). The server's own log (start, warnings) goes to stderr – the platform's log stream, the journal,
or `<data>\logs\agent-gate.log` on Windows. Forward the audit log off the machine before more people use the gate
([deploy.md §12](deploy.md#12-audit-forwarding)).
