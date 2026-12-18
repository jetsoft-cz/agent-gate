# 0002 – Targets defined in the UI, credentials bound in Passbolt

**Kind:** enhancement – a planned development of the tool, with the choices made along the way
**Status:** agreed 2026-12-09, implemented 2026-12-09 (not deployed)
**Builds on:** [design.md](../design.md), [0001](0001-generalization.md) (invariant I4, §3.3)

> **Note (2026-12-17):** done, and superseded in part by [0006](0006-hosted-gate-and-runners.md) §6, §12: there is no `ui_targets` switch and no `targets.json`; every target is part of the stored, sealed policy, and every change needs the administrator's passkey bound to it. The credential-binding rules of §4 now apply to every target ([design.md](../design.md) §4.5). Section numbers cited from `deploy.md` refer to the VM-era version (see git history).

## 1. Why

Adding a target was the most frequent change of a running gate, and the only one that needed a person on the gate VM:
edit the TOML, `check-config`, restart. A restart ends every activation, so everybody then had to activate again.
For a home or small-office deployment this does not scale.

Knowing a target's address is not what makes a target dangerous. An agent never sees addresses. A target is dangerous
when one of the gate's credentials is sent to it, or used with a read guarantee the credential does not support.
Both are now decided where the credential lives, in Passbolt. The UI only connects names.

## 2. What changes

- **Two sources of targets.** The configuration file, as before, and targets defined by administrators on the
  settings page (`/admin/settings`, section *Targets*). Both are written the same way: the body of a
  `[targets.<name>]` table, validated by the same rules. A UI target is stored in `<state_dir>/targets.json` and
  takes effect immediately. There is no restart and no activation is lost.
- **What stays in the file:** server, Entra, Passbolt, unlock, approval, audit, allowlists, rw filters, sources and
  targets with minted credentials (Entra service principals, GitHub Apps). A UI target refers to allowlists and rw
  filters by name. The file's targets cannot be changed or shadowed from the UI.
- **Credential binding (new).** A UI target gets a credential only when the credential's Passbolt resource allows
  this use. The gate checks this on every use, not only when the target is saved:
  - **URI.** For ssh the resource's URI is `ssh://host[:port]` (or `host[:port]`) and names the target's host and
    port (default 22). For http it is a URL with the scheme, host and port of `base_url` (default 80 / 443; the path
    does not matter). With `tls_server_name` the URI's host is that name, the identity the server's certificate is
    verified for, instead of the host of `base_url`. Hosts are compared literally, so a name and its IP address are
    different hosts.
  - **Username.** For ssh, the resource's username is the access's `user`.
  - **Read-only mark.** A trusted read (`ssh-trusted`, `http-trusted`), where the gate passes everything and relies
    on the account being unable to write, needs a line `agent-gate:read-only` in the resource's description. So
    does an `http-get` read with `extra_routes` (routes beyond `GET`, such as `POST /api/template`). The mark counts
    only on a line of its own (case and surrounding blanks do not matter), so a sentence like "not
    agent-gate:read-only" is no mark. The person who created the account sets it.
- **Rules only a UI target obeys.** Beyond the file's rules a UI target cannot set `tls_fingerprint` (it replaces
  the check of the server's identity that the binding relies on), cannot set `approval_passkey = "off"` (only
  `"required"` or nothing, so it never weakens `[approval]`), and its `ro.prefix` can only source a file
  under `/etc` (`. /etc/…;`, optionally with `2>/dev/null`, no `..`): a free prefix would run anything before the
  allowlisted command with a credential that is not marked read-only, and `/etc` keeps it away from files an
  approved `put_file` may have placed. `host_key` of an ssh UI target is set by the administrator, like in the
  file; the binding names the host, the host key proves it.

  A refused use is audited as `error` / `credential_binding` with the reason. The caller gets the same generic
  `target_error` as for a missing credential. Targets from the file are not bound: they are deployed by a human, as
  before.
- **Review and confirmation; the passkey follows `[approval] passkey`.** Creating, changing or removing a UI target
  is prepared on the page, reviewed (with a diff against the current definition) and confirmed. Where approvals
  need a passkey (`[approval] passkey = "required"`, or the target's current or new definition sets
  `approval_passkey = "required"`), the confirmation is the administrator's passkey assertion bound to the change's
  id and hash, the same mechanism as a write approval. Otherwise it is a plain confirmation (Entra sign-in, CSRF,
  same origin); a passkey offered anyway is still verified. The passkey is extra protection, not the boundary:
  what a UI target can do with a credential is bounded by its Passbolt resource either way (I5).
- **Writes and target changes are ordered.** Submitting a write (its checks and its queuing), approving it
  and admitting each of its steps hold a read lock on the target definitions; a target change holds the write
  lock. No lock is held over network I/O: submission checks the target's revision again before queuing. When a target changes, its pending
  writes are rejected first (they were submitted for the old definition; each rejection is an `rw_decision`
  record), then the new definition takes effect and the target's revision goes up. An approved write records the
  revisions it was approved for. A step that finds a revision changed is not run ("the definition of target … was
  changed after approval"), so the rest of a batch never runs against the new definition. A step that is already
  running finishes on the definition it was admitted with.
- **Rights left on a name.** Removing a target keeps its assignments (they appear under *Needs attention*). When a
  target is created under a name that still has stored rights, the review page lists them: the new target gets them
  at once. If those rights change before the confirmation, the confirmation is refused as a conflict.
- **Audit.** Each change is one record of the new type `target` (`code` = create | update | delete) with the
  administrator, the old and new hash and the new definition.
- **The settings page.** The admin page *Targets & assignments* is now *Settings* with two sections, *Targets* and
  *Permissions*. In *Permissions* each role is a card listing only its targets, with **+ Add target**.
  `/admin/targets` redirects to `/admin/settings`.

## 3. The invariant, restated

0001 had: **I4** *What a target is and how its read guarantee is produced is deployed by humans; nothing reachable
by an agent can change it.*

It becomes:

- **I4** What a target is and how its read guarantee is produced is decided by humans: in the configuration file,
  or by an administrator on the settings page (with their passkey where approvals need one). Nothing reachable by an agent can
  change it.
- **I5 (new)** A credential is used for a target defined in the UI only where the credential's Passbolt resource
  allows it (address, account, read-only mark). Whoever stores a credential in the gate's folder decides where it
  may go.

## 4. Threats

| Threat | Mitigation |
|---|---|
| An administrator (or a stolen admin session) points a UI target at a host of their choice with an existing credential, to make the gate send it there | the credential's resource URI does not name that host, so the gate does not hand it out (I5). Audited (`credential_binding`). |
| A UI target uses a write-capable account for a "trusted" read, so reads become writes without approval | a trusted read needs the read-only mark on the resource, set in Passbolt by whoever created the account |
| A browser-driving agent in the administrator's signed-in session creates or changes a target | with `[approval] passkey = "required"` each change needs a user-verified passkey assertion bound to that change, so the agent can prepare a change but not confirm it. With `"off"` (accepted, like for write approvals) the agent could confirm one, but a UI target still gets credentials only where Passbolt allows (I5), and every change is audited with the full definition. |
| An administrator weakens a UI target (allowlist → trusted, wider `extra_routes`, other `put` roots) | possible within I5: trusted reads and `extra_routes` need the read-only mark. It is a human decision (with a passkey where approvals need one), recorded with the full new definition. It is the same power the file's deployer has. |
| A UI target's `ro.prefix` runs a command before every allowlisted read (`rm …;`) | a UI target's prefix can only source a file under `/etc` |
| A UI target pins a certificate (`tls_fingerprint`) so that a credential bound to a host goes to whoever presents that certificate | not allowed for UI targets. With `tls_server_name` the binding names the verified server name. |
| A UI target sets `approval_passkey = "off"` and weakens a global `required` | only `"required"` or nothing |
| The read-only mark is matched in a sentence that negates it ("not agent-gate:read-only") | the mark counts only on a line of its own |
| A target is created under a name whose rights are still stored | the review page lists the rights the new target gets at once; if they change before the confirmation, it is refused |
| Two administrators edit the same target | the editor carries the hash of the definition it showed. A change prepared against an older state is refused as a conflict, also at confirmation. |
| Writes approved against the old definition run against the new one | pending writes on the target are rejected when it changes; submitting and approving hold a read lock, so none slips in between. Each step of an approved write checks the target's revision and is not run if it changed; the step running at the time finishes on the definition it was admitted with. |
| `targets.json` edited on the VM | the gate does not start with a file it cannot parse. A UI target that no longer validates against the file (e.g. its allowlist was removed) is left out, reported on the settings page and in the start log, and can be fixed there. |
| Passbolt resource metadata changed to widen a binding | only people with edit rights on the gate's folder can change it, the same people who can replace the secret itself. The gate reads the metadata on activation together with the secrets. |

## 5. Not done

- A form per field. The editor is the TOML body, the same language as the file, so every option works and
  validation stays in one place. A form can come later on top of the same API.
- Allowlists, rw filters and sources in the UI. They are policy shared by targets and change rarely.
- Binding for the file's targets. It is possible (the same check), but it would need every existing Passbolt resource
  to carry its URI and username first. It can be switched on later per deployment.
- Moving a file target to the UI. Remove it from the file and define it on the page (a restart is needed for the
  file part).

## 6. Deploying

1. Fill the **URI** (and for ssh the **username**) of each Passbolt resource a UI target will use. Add
   a line `agent-gate:read-only` to the description of read-only accounts used by trusted reads or `extra_routes`.
2. Only with `[approval] passkey = "required"`: register a passkey for every administrator who will change targets
   (`/admin/passkeys`).
3. Deploy the new binary with `[server] ui_targets = true` (off by default: without it targets come only from the config file). `targets.json` is created on the first change, mode 0600, in `state_dir`.
