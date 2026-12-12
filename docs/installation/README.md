# Installing and running agent-gate

For the people who install agent-gate for a team and keep it running. It collects what the first production
installation (a Proxmox VM in a home/office network, December 2026) taught us, generalised so that it applies to any
hypervisor or cloud. The configuration reference stays in [deploy.md](../deploy.md); this folder is about the
machine, the network around it and the day-to-day work.

| Document | What it covers |
|---|---|
| [vm.md](vm.md) | The gate VM: requirements, hardening, what the scripts set up, recovery when you lock yourself out |
| [network.md](network.md) | Who may reach the gate, where the gate may go, and how to keep everything else away from the targets |
| [targets.md](targets.md) | Preparing the accounts on targets: read-only accounts, keys, allowlists that do not leak secrets |
| [azure.md](azure.md) | Running the gate VM in Azure |
| [operations.md](operations.md) | Upgrades, configuration changes, certificates, backups, rebuilds, people joining and leaving |
| [../../scripts/install/](../../scripts/install/) | `agent-gate-install.sh`, `agent-gate-upgrade.sh`, `agent-gate-config-apply.sh`, unit files |

## What an installation looks like

```
 people (browser) ──────────┐                          ┌──► targets: SSH / HTTPS
                            │ 443 /admin               │    (accounts that accept the gate's keys
 agents (Claude Code,       ▼                          │     only from the gate's address)
 claude.ai connector) ──► gate VM ─────────────────────┼──► Passbolt (one account for the gate)
               443 /mcp     │  agent-gate (one process)├──► login.microsoftonline.com (Entra)
                            │  sealed Passbolt key     └──► syslog receiver (audit copy)
 one admin, one SSH key ───►│  in the vTPM
          22 (admins only)  │
                            └── hypervisor / cloud control plane = root of trust
```

- **One dedicated VM, nothing else on it.** The gate holds every credential to every target while somebody is
  activated. Treat the VM as a vault.
- **Only people deploy the gate.** Code (`agent-gate-upgrade`) and configuration (`agent-gate-config-apply`) are brought
  to the VM by a person (pulled from git, or a configuration file copied over SSH), who sees what changes and confirms. An agent may at most open a pull request. The gate never
  has a target that points at itself: an agent must not be able to change the rules it is checked against.
- **Agents hold no keys.** The machine where Claude Code runs reaches the gate on 443 and nothing on the gate VM
  besides.
- **Targets trust the gate, not the network.** Every system account the gate uses is limited to the gate's address on
  the target itself (`from=` in `authorized_keys`, `address=` on RouterOS, …).

## Before you start: decisions

| Question | Why it matters | Where |
|---|---|---|
| Where does the VM run (on-prem hypervisor, Azure, …)? Who has admin rights there? | Whoever administers the hypervisor or the subscription can get root on the gate. Keep that group as small as the gate admins | [vm.md](vm.md), [azure.md](azure.md) |
| Must claude.ai connectors reach the gate, or only Claude Code inside your network? | claude.ai connects from Anthropic's public ranges, so the gate has to be reachable from the internet, with the UI restricted | [network.md](network.md) |
| How does the gate reach the targets (same LAN, site-to-site VPN)? Which address will the targets see? | That address goes into every `from=` restriction | [network.md](network.md) |
| Which host name, and which DNS provider issues the certificate (DNS-01)? | The name is bound into Entra (identifier URI) and into every passkey. Do not change it later | [deploy.md §2, §4, §13](../deploy.md) |
| Who are the gate admins, who may activate? | Entra roles; sharing of the gate account's TOTP in Passbolt | [deploy.md §2, §3](../deploy.md) |
| Where does the configuration live? | `agent-gate.toml` in version control on your side: copied over SSH and applied with `--file` (simplest), or pulled by the VM from a repository (private over SSH with a read-only deploy key, public over HTTPS) | [operations.md](operations.md) |

## Order of work

1. **Entra**: two app registrations (`scripts/entra-setup.ps1`, [deploy.md §2](../deploy.md#2-entra-id-two-app-registrations)).
   The host name of the gate must be on a domain verified in the tenant.
2. **VM**: create it with UEFI, Secure Boot, a TPM 2.0 / vTPM and no swap ([vm.md](vm.md), [azure.md](azure.md)).
3. **DNS**: an A record for the host name: public if the gate is exposed, otherwise only in your internal resolver.
4. **Base setup**: copy `scripts/install/` to the VM, fill in `install.env`, `sudo bash agent-gate-install.sh`
   ([vm.md](vm.md#the-install-script)). It prints what is still missing, and deploy keys for repositories given by SSH URL.
5. **Deploy keys** (only for SSH URLs): add the printed public keys to those repositories, **without write access**.
   The agent-gate repository itself is public and read over HTTPS without a key.
6. **Certificate**: a person seals the DNS API key with `systemd-creds` (the script prints the commands) and runs the
   install script again, which issues the certificate.
7. **Passbolt**: the gate's account, its folder, its TOTP shared with the people who activate; `agent-gate enroll`
   seals the account key ([deploy.md §3](../deploy.md#3-passbolt-the-gates-one-account)).
8. **Targets**: accounts and keys on each target ([targets.md](targets.md)), resources in the gate's Passbolt folder.
9. **Configuration**: on the VM `sudo agent-gate-upgrade` (builds the binary), then `agent-gate.toml` with
   `sudo agent-gate-config-apply --file …` (after `scp`) or from your repository ([operations.md](operations.md)).
10. **Start**: run the install script once more. It starts `agent-gate` when the binary, the configuration, the
    certificate and the sealed Passbolt key all exist.
11. **Assignments, people, agents**: [deploy.md §6, §9, §10](../deploy.md#6-assignments-permission-role--target).
12. **Audit forwarding** before more than one person uses it ([deploy.md §12](../deploy.md#12-forwarding-the-audit-log-to-a-syslog-receiver)).

Write down in your own infrastructure repository what you did: host name, IP, Entra IDs (not secrets), VM ID,
certificate and service principal expiry dates, who the admins are. The next person needs it.
