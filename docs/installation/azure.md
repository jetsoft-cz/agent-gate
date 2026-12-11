# Running the gate in Azure

> **Not yet deployed in Azure.** This page applies the rules from the on-prem installation to Azure. Check each point
> marked *verify* at the first deployment and update this page.

## Use a VM, not a PaaS service

The gate needs a TPM to seal the Passbolt account key (`systemd-creds`), memory that is never swapped, a systemd
sandbox and a TLS listener that sees client addresses. App Service, Container Apps and AKS give you none of these
reliably, and the gate has no Key Vault / managed-identity alternative for its sealed key. Use one **Linux VM**.

## The VM

| Setting | Value |
|---|---|
| Image | Ubuntu Server 24.04 LTS, **Gen2** |
| Security type | **Trusted launch** with Secure Boot **and** vTPM on (*verify*: `systemd-creds has-tpm2` → `yes`) |
| Size | 1–2 vCPU, 2–4 GB (e.g. B2s); the gate is small, building it on the VM fits in 2 GB |
| Admin | SSH public key only, a dedicated gate key ([vm.md](vm.md#admin-key)); the admin user is not `admin` |
| Public IP | none if only internal clients use it. Only if claude.ai connectors are needed: a Standard public IP **directly on the NIC** (or a layer-4 Standard Load Balancer, which keeps the client address). No Application Gateway or Front Door: they terminate TLS and hide the client address |
| Disks | Standard SSD is enough; encryption at rest is on by default |
| Swap | Azure images normally have none. The Linux agent's `ResourceDisk.EnableSwap` must stay `n`. The install script refuses to run with swap on |
| Managed identity | **none** (or one without any role). Any process on the VM can get its tokens |
| Auto-shutdown | off. A restart ends every activation anyway, so plan reboots ([operations.md](operations.md#os-updates-and-reboots)) |
| Confidential VM (optional) | AMD SEV-SNP / Intel TDX sizes encrypt memory against the host. This narrows "the cloud operator can read the gate's memory". *Verify* image and `systemd-creds` support before choosing it |

## Who is root on the gate: Azure RBAC

In Azure the root of trust is the **subscription**, not a hypervisor you run. Several control-plane actions give root
on the VM or its data without SSH:

| Action | Effect | Containment |
|---|---|---|
| Run Command (`Microsoft.Compute/virtualMachines/runCommand/action`) | runs a script as root | turn extension handling off (below); RBAC |
| VMAccess extension ("Reset password", "Reset SSH public key") | adds a key / password for any user | turn extension handling off; RBAC |
| Serial console | login prompt | useless without a password user; can be disabled for the subscription |
| Disk snapshot / export, Azure Backup | a copy of the disk | sealed credentials do not open on another VM; the state files (assignments, passkeys) and audit logs are readable |
| Deleting / re-creating the vTPM, redeploying | loss of the sealed keys | re-seal ([operations.md](operations.md#re-sealing-credentials)) |

So:

- Put the gate in **its own resource group, ideally its own subscription**. Only gate admins get `Owner`,
  `Contributor` or `Virtual Machine Contributor` there, preferably through PIM (just-in-time, approved, audited).
  Inherited roles from the management group count too.
- **Turn off extension handling** in the guest: `AZURE_DISABLE_EXTENSIONS=yes` in `install.env` sets
  `Extensions.Enabled=n` in `/etc/waagent.conf` and restarts the agent. This is the Azure counterpart of restricting
  `qemu-guest-agent` on Proxmox. Then Run Command, VMAccess, Azure Monitor agent and other extensions no longer work
  on this VM. *Verify*: `az vm run-command invoke -g <rg> -n <vm> --command-id RunShellScript --scripts id` must fail
  or time out.
- Alert on control-plane changes of the gate's resource group (Activity Log: `runCommand`, `extensions/write`,
  `virtualMachines/write`, NSG writes).

## Network

**NSG on the gate's NIC (inbound):**

| Priority | Source | Port | |
|---|---|---|---|
| 100 | people's networks (VPN / office ranges), agent machines | 443 | |
| 110 | Anthropic's published outbound IP ranges | 443 | only if claude.ai connectors are used; then set `ui_allowed_sources` to the people's ranges |
| 120 | Azure Bastion subnet or the admins' VPN range | 22 | never `Any` |
| – | everything else | – | deny (the default `AllowVnetInBound` rule lets the **whole VNet** in. Override it with an explicit deny below your allows) |

The nftables firewall on the VM (`SSH_SOURCES`, `HTTPS_SOURCES`) repeats the same rules. Keep both: an NSG change by a
subscription admin must not be enough to open SSH.

**Outbound** (NSG or Azure Firewall, if you filter): service tag `AzureActiveDirectory` (Entra), Passbolt, the
targets, the syslog receiver, Let's Encrypt and your DNS provider's API, `github.com` (SSH 22, for the upgrade and
config scripts), Ubuntu mirrors. Keep `168.63.129.16` (Azure's DHCP / DNS / wireserver) and `169.254.169.254`
(instance metadata) reachable, or the VM loses its network configuration.

**Reaching on-prem targets:** site-to-site VPN or ExpressRoute from the gate's VNet. Over a VPN gateway the target
normally sees the gate's **private** IP. That IP goes into the targets' `from=` restrictions; check it in a target's log
after the first call. Give the gate a static private IP (NIC → IP configuration → Static), otherwise a redeploy can
change it and every target refuses the gate.

**Agent machines in Azure** (VMs running Claude Code): their own subnet, with an NSG that allows them to reach the gate
on 443 only, not its port 22 and not the targets ([network.md](network.md#the-machines-where-agents-run)).

## Certificate and DNS

- Name: any host on a domain verified in your Entra tenant. If the zone is in **Azure DNS**, lego's `azuredns`
  provider can issue the certificate. Do not give the gate VM a managed identity with *DNS Zone Contributor*: it would
  let a compromised gate rewrite the zone. Use a service principal limited to the gate's record set (a TXT record
  `_acme-challenge.<host>` needs the right on that record set, *verify* that lego works with record-level scope), sealed
  like the other DNS credentials. Or keep using an external DNS provider.
- Private only: a record in a Private DNS zone linked to the VNets of the clients. The certificate still comes via
  DNS-01 on the public zone.

## Audit

Forward the audit log off the VM ([deploy.md §12](../deploy.md#12-forwarding-the-audit-log-to-a-syslog-receiver)) to a
receiver in **another administrative domain** (a different subscription / team), append-only for the gate. The Azure
Monitor agent is an extension and does not run with extensions off. Use the gate's syslog forwarding instead.

## Checklist after the first deployment

- `systemd-creds has-tpm2` → `yes`; `mokutil --sb-state` → `SecureBoot enabled`; `swapon --show` empty.
- Run Command and "Reset SSH public key" from the portal fail.
- From outside the allowed ranges: 443 refused (or `403` on `/admin` when exposed), 22 not reachable.
- A target's log shows the gate's expected source address.
- `systemd-analyze security agent-gate` → OK; `ss -ltnup` shows only sshd and agent-gate.
- Record in your infrastructure repository: subscription, resource group, VM name, private/public IP, who holds which
  role on the resource group.
