# The gate VM

## Requirements

| | Requirement | Why |
|---|---|---|
| OS | Linux with systemd ≥ 250. Tested on Ubuntu 24.04 cloud images; the scripts expect Debian/Ubuntu (`apt`) | `systemd-creds`, the service sandbox |
| Firmware | UEFI with **Secure Boot on** and a **TPM 2.0** (vTPM) | The Passbolt account key and the DNS API key are sealed to the TPM. A copy of the disk is useless elsewhere |
| Swap | **none** | Secrets are kept in memory only (`mlockall`); nothing may page them to disk. The install script refuses to run with swap on |
| Size | 1 vCPU, 2 GB RAM, 16 GB disk is enough, including building the binary on the VM | The gate is one small Go process |
| Services | sshd, the gate, the certificate timer, the OS updater, the hypervisor's guest agent (restricted). Nothing else | Everything else is attack surface next to the secrets |
| Admin access | one Linux admin account, SSH with one dedicated key only | See [Admin key](#admin-key) |

**Secure Boot stays on.** `systemd-creds --with-key=tpm2` binds to PCR 7, which records the Secure Boot state. Turn
Secure Boot off and the sealed credentials can no longer be decrypted. The same can happen after a firmware or
Secure Boot database (dbx) update. Then seal them again (`agent-gate enroll`, the DNS commands in
[operations.md](operations.md#re-sealing-credentials)).

## Creating the VM

### Proxmox

What worked (`qm create`, Ubuntu 24.04 cloud image, cloud-init):

```bash
qm create 102 --name agent-gate --ostype l26 --cpu host --cores 1 --memory 2048 \
  --scsihw virtio-scsi-single --scsi0 <storage>:0,import-from=<cloud image>,discard=on,iothread=1,ssd=1 \
  --boot order=scsi0 --scsi1 <storage>:cloudinit \
  --net0 virtio,bridge=vmbr0,firewall=0 --serial0 socket --vga serial0 --agent enabled=1 --onboot 1 \
  --ciuser gateadmin --sshkeys gate-admin.pub --ipconfig0 ip=<ip>/24,gw=<gw> --nameserver <dns> --ciupgrade 0
# before the first start:
qm set 102 --bios ovmf --efidisk0 <storage>:1,efitype=4m,pre-enrolled-keys=1 --tpmstate0 <storage>:1,version=v2.0
qm resize 102 scsi0 16G && qm start 102
```

Pitfalls we hit:

- **Under OVMF (UEFI) the cloud-init disk must not be on IDE.** With `ide2` the kernel sees no CD-ROM, cloud-init
  never runs and the VM boots as `ubuntu login:` without network, user or key. Use `--scsi1 <storage>:cloudinit`.
  Changing it later requires the VM to be off (`qm set <id> --delete ide2`).
- **Do not call the cloud-init user `admin`** (or `adm`, `sudo`, `lxd`): Ubuntu has a system group `admin`, `useradd`
  fails, and the VM looks healthy but rejects every key.
- `error: prohibited by secure boot policy.` right after shim is from GRUB and harmless.
- Add the TPM and EFI disk **before the first boot**.

### Azure

See [azure.md](azure.md) (Trusted launch VM, no public SSH, extensions off).

### Anything else

Any VM with UEFI + Secure Boot + vTPM 2.0 works. Check on the VM: `systemd-creds has-tpm2` must print `yes` on the
first line, `swapon --show` must print nothing.

## The install script

[`scripts/install/agent-gate-install.sh`](../../scripts/install/agent-gate-install.sh) turns a fresh VM into a gate VM.
It is idempotent: run it after every manual step and it does the next thing that has become possible. **It never
handles a secret.** Sealing keys is done by a person, and the script prints the commands.

```bash
# on your machine
scp -r scripts/install gateadmin@<vm>:agent-gate-install
# on the VM
cd ~/agent-gate-install && cp install.env.example install.env && vi install.env
sudo bash agent-gate-install.sh
```

What it sets up:

| Area | What |
|---|---|
| Checks | systemd ≥ 250, no swap, TPM2 usable by `systemd-creds` (installs the `libtss2` libraries that cloud images lack. Without them sealing fails with `Failed to create TPM2 context: Operation not supported`), Secure Boot state (warning) |
| Firewall | nftables, inbound `drop` except loopback, established, ICMP, DHCP replies, SSH from `SSH_SOURCES`, HTTPS from `HTTPS_SOURCES`; forward `drop` |
| SSH | `AllowUsers <admin>`, key only, `MaxAuthTries 3`, **no TCP / agent / X11 forwarding, no tunnels**, so an SSH session on the gate cannot become a tunnel into the targets' network. Optionally replaces `authorized_keys` with exactly the admin key(s) |
| Guest agent | Proxmox `qemu-guest-agent`: only status, freeze/thaw for backups, shutdown. No `guest-exec`, `guest-file-*`, `guest-set-user-password`. Azure: optionally turns extension handling off ([azure.md](azure.md)) |
| Updates | `unattended-upgrades` on (security updates) |
| Gate | system user `agent-gate`, `/etc/agent-gate` (root:agent-gate 0750), `/var/lib/agent-gate` and `/var/log/agent-gate` (0700), the hardened unit `agent-gate.service` |
| Certificate | pinned `lego` (SHA-256 checked), hook, `agent-gate-cert.service` + daily timer for your DNS provider; issues the first certificate once the DNS credentials are sealed |
| Build and deploy | pinned Go toolchain (SHA-256 checked), agent-gate repository over HTTPS (or a read-only deploy key for an SSH URL), the same for your configuration repository, `/usr/local/sbin/agent-gate-upgrade` and `agent-gate-config-apply` |
| Start | enables `agent-gate` only when binary, config, certificate and sealed Passbolt key exist; then lists what is still missing and the listening sockets |

**Before you close your SSH session** after the first run (or after changing `SSH_SOURCES`, `ADMIN_USER` or the key),
open a **new** SSH session. The firewall keeps established connections, so a mistake only shows on the next login.

### The service sandbox

`agent-gate.service` runs as `agent-gate` with `ProtectSystem=strict`, `SystemCallFilter=@system-service`,
`MemoryDenyWriteExecute`, `PrivateDevices`, `ProtectProc=invisible`, `LimitCORE=0` (memory with secrets never ends up
in a core dump), `UMask=0077`, only `CAP_NET_BIND_SERVICE` and `CAP_IPC_LOCK`, and writes only to the state and audit
directories. Check it with `systemd-analyze security agent-gate`: the first installation scores 1.7 ("OK").

## Admin key

- One Linux admin account (with sudo, so its key is root on the gate). Its `authorized_keys` holds **only** the gate
  admin key(s). The install script replaces whatever cloud-init or the cloud portal put there.
- Use a **separate key for the gate**, with a passphrase, never loaded into an ssh-agent, never present on a machine
  where an AI agent or an IDE extension runs. If a less trusted key (the one you use for ordinary VMs, the agent VM, CI
  runners) leaks, it must not open the gate.
- A useful ladder: hypervisor/cloud admin key > gate key > key for ordinary VMs. Each one opens only its own level.
- The admin account has **no password**. The hypervisor console is therefore no way in, and that is intended. Plan
  the recovery path instead (below).

## Root of trust

Whoever controls the hypervisor (or the cloud subscription) can read the VM's memory, or boot a signed image with the
same PCR 7 and unseal the credentials. This is not solved by the gate, only contained:

- keep the group of hypervisor / subscription admins as small as the gate admins,
- restrict the hypervisor's guest agent (no command execution, no file access, no password reset). Then a hypervisor
  account that can only use the API does not get a shell in the gate for free,
- do **not** give the gate root on the hypervisor it runs on if you can avoid it. If you do (we did, to let agents
  manage the hypervisor with approval), a compromised gate also owns the recovery path. Write that decision down.

## Locked out after a firewall or SSH change

The console does not help (no password) and guest exec is disabled, so repair the disk offline:

- **Proxmox**: `qm stop <id>`; `qm config <id> | grep scsi0` gives the zvol; `mount /dev/zvol/<pool>/vm-<id>-disk-<n>-part1 /mnt`;
  fix `/mnt/etc/nftables.conf` or delete `/mnt/etc/ssh/sshd_config.d/20-agent-gate.conf`; `umount /mnt`; `qm start <id>`.
- **Azure**: `az vm repair create` attaches a copy of the OS disk to a rescue VM; fix the same files; `az vm repair restore`.

Sealed credentials survive this. PCR 7 does not change when files on the disk change.
