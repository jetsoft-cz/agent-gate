# scripts/install

Scripts for a dedicated agent-gate VM (Debian / Ubuntu, systemd ≥ 250, UEFI + Secure Boot + TPM 2.0, no swap).
Docs: [docs/installation/](../../docs/installation/README.md).

| File | Installed as | Purpose |
|---|---|---|
| `agent-gate-install.sh` | (run from this directory) | Idempotent base setup: checks, firewall, SSH hardening, guest agent restrictions, user and directories, Go, lego, units, deploy keys for SSH URLs; starts what is ready and lists what is missing. Never handles secrets |
| `install.env.example` | copy to `install.env` | Settings for the install script (no secrets) |
| `agent-gate-upgrade.sh` | `/usr/local/sbin/agent-gate-upgrade` | Build and deploy the binary from git, with commit list, config check, `.prev` and automatic rollback |
| `agent-gate-config-apply.sh` | `/usr/local/sbin/agent-gate-config-apply` | Apply `agent-gate.toml` from a file copied to the VM (`--file`) or from your configuration repository, with diff, config check and automatic restore |
| `agent-gate.service` | `/etc/systemd/system/` | The hardened service unit |
| `agent-gate-cert.timer`, `agent-gate-cert-hook` | `/etc/systemd/system/`, `/usr/local/sbin/` | Daily certificate renewal; the service unit is generated from `install.env` |

```bash
scp -r scripts/install <admin>@<vm>:agent-gate-install
ssh <admin>@<vm>
cd agent-gate-install && cp install.env.example install.env && vi install.env
sudo bash agent-gate-install.sh
```
