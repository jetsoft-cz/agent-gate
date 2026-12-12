# Operations

## Who changes what

| What | Who | How |
|---|---|---|
| agent-gate code (binary) | a gate admin on the VM | `sudo agent-gate-upgrade` |
| `agent-gate.toml` (targets, allowlists, rw filters) | anyone may propose (an agent opens a pull request); a gate admin applies | review and merge in your configuration repository → on the VM `sudo agent-gate-config-apply` (pull, or `--file` after `scp`) |
| Targets defined in the UI, assignments (role → target) | `agent-gate-admin` in the UI | [deploy.md §5a, §6](../deploy.md#5a-targets-defined-in-the-ui) |
| Who holds which role | Entra admin | enterprise application → *Users and groups* |
| Who may activate | Passbolt: sharing of the gate account's TOTP resource | [deploy.md §3](../deploy.md#3-passbolt-the-gates-one-account) |
| The VM itself (firewall, SSH, units) | a gate admin on the VM | `install.env` + `sudo bash agent-gate-install.sh` |

Nothing deploys itself: no timer pulls code or configuration, no CI job pushes to the gate. Both scripts show what
changes and wait for `y`. **An agent never has a target pointing at the gate**: it would be approving changes to
the rules it is checked against.

Any restart of `agent-gate` **ends every activation** (secrets are in memory only), drops pending write requests and
breaks sign-ins in progress. Tell the people who are activated before upgrading or applying configuration.

## Upgrading agent-gate: `agent-gate-upgrade`

The VM builds the binary itself from the agent-gate repository (`GATE_REPO`). By default that is the public repository
over HTTPS, read anonymously. With an SSH URL (a private fork) it is read with a deploy key **without write access**
(`/root/.ssh/agent-gate-deploy`, created by the install script). Switching between the two: change `GATE_REPO`, run the
install script; the next upgrade sets the new URL on the checkout. The install script then lists a key that is no
longer used; remove it from GitHub and from the VM.

```bash
sudo agent-gate-upgrade              # latest origin/main: shows the new commits, asks, builds, deploys
sudo agent-gate-upgrade <commit|tag> # a specific version
sudo agent-gate-upgrade --test ...   # also runs go test ./... before deploying (slow)
sudo agent-gate-upgrade --status     # deployed commit, service state, binary SHA-256
sudo agent-gate-upgrade --rollback   # back to the previous binary
```

What it does: fetch → show `git log` from the deployed commit to the new one → ask → `go build -trimpath`
(`CGO_ENABLED=0`, `GOTOOLCHAIN=local`) → `agent-gate check-config` of the current configuration **with the new
binary** → keep the old binary as `agent-gate.prev` → install → restart → if the service is not active within 10 s,
print the journal and roll back automatically. The deployed commit is in `/etc/agent-gate/deployed-commit`.

Read the commit list before you type `y`. It is the only review the code gets on its way to the vault.

**Go version.** `GOTOOLCHAIN=local` means the build fails if `go.mod` asks for a newer Go than the pinned one. Update
`GO_VERSION` and `GO_SHA256` (from `https://go.dev/dl/?mode=json`) in `install.env` and run the install script.

**Building elsewhere** (no Go and no GitHub access on the VM): build with
`GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o agent-gate ./cmd/agent-gate`, copy the binary with its
SHA-256, check it on the VM, then `install -m 0755` and restart. You lose the commit list and the automatic rollback;
keep the previous binary yourself.

## Changing the configuration: `agent-gate-config-apply`

Two ways to bring `agent-gate.toml` to the VM:

- **From a file** – the simplest: a gate admin copies the file over SSH and applies it. No repository or deploy key on
  the VM; keep the file in version control on your side anyway.

  ```bash
  scp agent-gate.toml <admin>@<vm>:/tmp/agent-gate.toml
  ssh -t <admin>@<vm> sudo agent-gate-config-apply --file /tmp/agent-gate.toml
  ```

  The script works on a private copy of the file (it cannot change between check and install) and records its
  SHA-256 and time in `/etc/agent-gate/config-commit`.
- **From a repository** – the VM pulls it (`CONFIG_REPO`, `CONFIG_PATH` in `install.env`): over HTTPS if it is public,
  over SSH with its own deploy key (`/root/.ssh/agent-gate-config-deploy`, no write access). It is a separate key on
  purpose: GitHub accepts the first key offered and then refuses a repository the key does not belong to, so each script
  passes exactly its own key (`GIT_SSH_COMMAND -F /dev/null -i …`). You get the commit list and the deployed commit.

```bash
sudo agent-gate-config-apply                 # latest commit of CONFIG_BRANCH: commits, diff, check-config, ask, apply, restart
sudo agent-gate-config-apply <commit>        # a specific commit
sudo agent-gate-config-apply --file <path>   # a file copied to the VM
sudo agent-gate-config-apply --check [<commit>|--file <path>]   # only show the diff and run check-config
sudo agent-gate-config-apply --status        # what is applied, SHA-256 of the installed file
```

It validates the new file with the installed binary before anything changes, keeps the previous file as
`agent-gate.toml.prev`, and restores it if the service does not come back.

- `check-config` catches syntax and policy errors, e.g. `agent_notes` over 600 bytes. Run it in CI or locally
  before merging, so that `y` on the VM is not the first test.
- Without branch protection on the configuration repository, whoever can push to it decides what the next apply
  deploys. Reading the diff before `y` is then the only control. Pass a specific commit when in doubt.
- With `--file` the source of truth is wherever the admin keeps the file. Apply only what is committed there, so
  that the next admin does not overwrite a change they never saw.
- If the configuration also lives in a larger infrastructure repository, apply it from there with `--file` (or pull
  it); do not let a second tool (Ansible etc.) write the same file, or the two overwrite each other.

## Certificates

- `agent-gate-cert.timer` runs daily (random delay up to 6 h); lego renews 30 days before expiry, the hook copies the
  files to `/etc/agent-gate/tls/` and the gate re-reads them within a minute, without a restart.
- Check: `systemctl list-timers agent-gate-cert.timer`, `journalctl -u agent-gate-cert`,
  `openssl x509 -in /etc/agent-gate/tls/fullchain.pem -noout -enddate`.
- lego is pinned to a 4.x release in `install.env`: the commands in [deploy.md §4](../deploy.md#4-certificate-lets-encrypt-dns-challenge)
  match lego 4. lego 5 changed commands and flags. Test before moving to it.
- The DNS API key can usually change the whole zone. Restrict it at the provider if possible, and rotate it like any
  other admin secret (seal the new one, below).

## Re-sealing credentials

The sealed files in `/etc/credstore.encrypted/` open only on this VM's TPM and only with the same Secure Boot state.
After a new VM, a new vTPM, Secure Boot changes or a dbx/firmware update that changes PCR 7, seal again:

```bash
# Passbolt account of the gate (needs the account's private key file and its TOTP)
agent-gate enroll --url https://passbolt.example.net --key ./gate.asc \
  | sudo systemd-creds encrypt --with-key=tpm2 --name=passbolt-gate - /etc/credstore.encrypted/passbolt-gate
shred -u ./gate.asc
# DNS API credentials (names as in LEGO_DNS_CREDENTIALS)
read -rs K && printf %s "$K" | sudo systemd-creds encrypt --with-key=tpm2 --name=dns-api-key - /etc/credstore.encrypted/dns-api-key
```

So **keep the gate account's private key recoverable** in a place only gate admins control (an admin folder in
Passbolt, not the gate's own folder). Otherwise a lost vTPM means recreating the gate's Passbolt account and sharing
its folder again.

## Backups

| What | Where | Back up? |
|---|---|---|
| Configuration | your git repository | yes, it is the source |
| `assignments.json`, `targets.json`, `passkeys.json` | `/var/lib/agent-gate/` | **yes**, the only copy of assignments, UI targets and registered passkeys (public keys only) |
| Audit log | `/var/log/agent-gate/audit-*.jsonl` | yes, or rely on the forwarded copy ([deploy.md §12](../deploy.md#12-forwarding-the-audit-log-to-a-syslog-receiver)) |
| Sealed credentials | `/etc/credstore.encrypted/` | no use elsewhere; re-seal instead |
| Certificate | `/var/lib/lego/` | no; a new one is issued |
| Deploy keys | `/root/.ssh/*-deploy` | no; generate new ones and replace them in GitHub |

A whole-VM backup (vzdump, Azure Backup) is fine and restores the state files. Restored onto a new vTPM it needs
re-sealing.

## Rebuilding or moving the gate

1. New VM ([vm.md](vm.md)), the **same host name** (passkeys and the Entra identifier URI are bound to it).
2. `agent-gate-install.sh`, new deploy keys into GitHub (SSH URLs only), seal the DNS key, certificate.
3. Restore `/var/lib/agent-gate/*.json` (owner `agent-gate`, mode 0600).
4. Seal the Passbolt account, `agent-gate-upgrade`, `agent-gate-config-apply`, run the install script to start.
5. **If the address changed**: update every target's `from=` / `address=` restriction and the DNS record. Targets
   refuse the gate until then.
6. Remove the old VM's deploy keys (if any) from GitHub and destroy the old VM and its disks.

## OS updates and reboots

- `unattended-upgrades` installs security updates. Automatic reboots are off by default: a reboot ends every
  activation, so reboot in an announced window (`/var/run/reboot-required` tells you when it is needed).
- After a kernel or shim update that touches Secure Boot, check after the reboot that the service starts
  (`journalctl -u agent-gate -b`). A failure to load `passbolt-gate` means re-sealing.

## Watching it

- `journalctl -u agent-gate`: start errors, "fetching keys" errors (after 48 h without Entra's keys every MCP sign-in
  fails).
- Audit records worth alerting on: `otp_lockout_global` (somebody guesses the TOTP: rotate it),
  `audit_forward_lost` without a later `audit_forward_recovered`, `certificate_expiring`, `mint_escalated_grant`,
  `credential_binding`, `assignments_invalid`, `passkey_clone_suspected`.
- `systemd-analyze security agent-gate` after changing the unit; `ss -ltnup` should list only sshd and agent-gate.
- Service principal certificate expiry dates (Azure targets) where operators see them.

## People joining and leaving

**Joining:** Entra: `agent-gate-member` plus only the permission roles (`agent-gate-scope-<name>`) the person needs;
Passbolt: share the gate account's TOTP resource with their personal account if they will activate; they connect
their agent ([deploy.md §9](../deploy.md#9-connecting-agents)) and register a passkey if approvals need one.

**Leaving:** remove the Entra role assignments (takes effect at their next token refresh, UI sessions last at most
12 h, *Lock all* ends their activation now); unshare the TOTP **and rotate it** (they know it); remove their passkeys
(*Passkeys of all people*); remove their deploy or SSH keys from the gate VM if they were an admin.

## Emergency

1. **Lock all** in the UI (admin): every activation ends, the secrets are wiped from memory.
2. If the gate itself is suspect: `sudo systemctl stop agent-gate`, and in Passbolt remove the gate account's access
   to its folder (or the `ssh:*-rw` resources). Without them even a running gate can no longer get credentials.
3. Rotate the gate account's TOTP and the affected target credentials; read the forwarded audit copy, not only the
   local one.
