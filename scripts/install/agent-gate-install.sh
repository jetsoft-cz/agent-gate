#!/bin/bash
# Prepares a dedicated agent-gate VM (Debian / Ubuntu, systemd >= 250, UEFI + Secure Boot + TPM 2.0, no swap).
#
#   sudo bash agent-gate-install.sh [settings-file]      (default: install.env next to this script)
#
# Idempotent: run it again after each manual step; it starts what has become possible and lists what is missing.
# It never handles a secret – sealing the DNS API key and the Passbolt account is done by a person (commands printed).
# Docs: docs/installation/README.md, docs/installation/vm.md
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ENV_FILE=${1:-$HERE/install.env}
CREDSTORE=/etc/credstore.encrypted
BIN=/usr/local/bin/agent-gate
CONF=/etc/agent-gate/agent-gate.toml
GITHUB_HOSTKEY="github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"

die()  { echo "ERROR: $*" >&2; exit 1; }
note() { echo; echo "==> $*"; }
warn() { echo "WARNING: $*" >&2; }

[ "$(id -u)" -eq 0 ] || die "run with sudo"
[ -f "$ENV_FILE" ] || die "settings file $ENV_FILE not found – copy install.env.example to install.env and fill it in"
# shellcheck disable=SC1090
. "$ENV_FILE"

: "${GATE_DOMAIN:?set in $ENV_FILE}" "${ACME_EMAIL:?set in $ENV_FILE}" "${ADMIN_USER:?set in $ENV_FILE}"
: "${SSH_SOURCES:?set in $ENV_FILE}" "${HTTPS_SOURCES:?set in $ENV_FILE}"
: "${LEGO_DNS_PROVIDER:?}" "${LEGO_DNS_CREDENTIALS:?}" "${LEGO_VERSION:?}" "${LEGO_SHA256:?}"
: "${GO_VERSION:?}" "${GO_SHA256:?}"
# Public repository over HTTPS by default: no key, anyone can install. An SSH URL (fork, private copy) uses a deploy key.
GATE_REPO=${GATE_REPO:-https://github.com/jetsoft-cz/agent-gate.git}
SSH_SOURCES6=${SSH_SOURCES6:-}
HTTPS_SOURCES6=${HTTPS_SOURCES6:-}
ADMIN_PUBKEY_FILE=${ADMIN_PUBKEY_FILE:-}
CONFIG_REPO=${CONFIG_REPO:-}
CONFIG_PATH=${CONFIG_PATH:-agent-gate.toml}
CONFIG_BRANCH=${CONFIG_BRANCH:-main}
# SSH URL (git@host:path, ssh://) = deploy key; HTTPS = anonymous read of a public repository.
ssh_url() { case "$1" in ""|http://*|https://*) return 1 ;; *) return 0 ;; esac; }
QGA_RESTRICT=${QGA_RESTRICT:-yes}
AZURE_DISABLE_EXTENSIONS=${AZURE_DISABLE_EXTENSIONS:-no}
case "$ADMIN_PUBKEY_FILE" in /*|"") ;; *) ADMIN_PUBKEY_FILE=$HERE/$ADMIN_PUBKEY_FILE ;; esac
for f in agent-gate.service agent-gate-cert.timer agent-gate-cert-hook agent-gate-upgrade.sh agent-gate-config-apply.sh; do
  [ -f "$HERE/$f" ] || die "$f missing next to the script (copy the whole scripts/install directory)"
done

# Install a file only when its content differs. Returns 0 if it changed, 1 if it was already up to date.
put() { # src dest mode [owner:group]
  local src=$1 dest=$2 mode=$3 own=${4:-root:root}
  if [ -f "$dest" ] && cmp -s "$src" "$dest"; then
    chmod "$mode" "$dest"; chown "$own" "$dest"; return 1
  fi
  install -m "$mode" -o "${own%%:*}" -g "${own#*:}" "$src" "$dest"
  echo "  updated $dest"
}
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# --- checks ---------------------------------------------------------------------------------------------
note "Checks"
id "$ADMIN_USER" >/dev/null 2>&1 || die "admin user $ADMIN_USER does not exist"
command -v apt-get >/dev/null || die "this script expects Debian / Ubuntu (apt-get)"
[ "$(uname -m)" = x86_64 ] || die "this script downloads amd64 binaries; adapt it for $(uname -m)"
sdv=$(systemctl --version | awk 'NR==1 {print $2}')
[ "${sdv%%.*}" -ge 250 ] || die "systemd $sdv is older than 250"
[ -z "$(swapon --show --noheadings)" ] || die "swap is on – secrets must never reach disk: swapoff -a and remove swap from /etc/fstab (Azure: ResourceDisk.EnableSwap=n)"
SB=/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c
if [ -r "$SB" ] && [ "$(od -An -tu1 -j4 -N1 "$SB" | tr -d ' ')" = 1 ]; then
  echo "  Secure Boot: on"
else
  warn "Secure Boot is off (or this is not UEFI). Sealed credentials bind to PCR 7 – turn it on before sealing anything."
fi
echo "  systemd $sdv, no swap"

# --- packages -------------------------------------------------------------------------------------------
note "Packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends nftables git ca-certificates curl openssh-client unattended-upgrades >/dev/null
# systemd-creds loads the tpm2-tss libraries at run time; cloud images lack them
# ("Failed to create TPM2 context: Operation not supported"). Package names differ between releases (t64 suffix).
tss=()
for base in esys-3.0.2-0 rc0 mu-4.0.1-0 mu0 tcti-device0; do
  for suffix in t64 ""; do
    # A candidate, not just a name: Ubuntu 24.04 still knows libtss2-mu0 (replaced by the t64 package) and
    # apt-cache show succeeds for it, but it has no installable version.
    cand=$(apt-cache policy "libtss2-$base$suffix" 2>/dev/null | awk '/Candidate:/ {print $2}')
    if [ -n "$cand" ] && [ "$cand" != "(none)" ]; then tss+=("libtss2-$base$suffix"); break; fi
  done
done
if [ ${#tss[@]} -gt 0 ]; then
  apt-get install -y -qq --no-install-recommends "${tss[@]}" >/dev/null
fi
tpm=$(systemd-creds has-tpm2 2>/dev/null | head -n1 || true)
[ "$tpm" = yes ] || die "systemd-creds has-tpm2 says '${tpm:-nothing}' – the VM needs a TPM 2.0 / vTPM (and the libtss2 libraries)"
echo "  TPM2 usable by systemd-creds"
cat > "$TMP/auto" <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
put "$TMP/auto" /etc/apt/apt.conf.d/20auto-upgrades 0644 || true

# --- firewall -------------------------------------------------------------------------------------------
note "Firewall (nftables)"
rule() { # family sources port
  [ -n "$2" ] || return 0
  # shellcheck disable=SC2086
  printf '    %s saddr { %s } tcp dport %s accept\n' "$1" "$(echo $2 | sed 's/ /, /g')" "$3"
}
{
  cat <<'EOF'
#!/usr/sbin/nft -f
# Installed by agent-gate-install.sh – change install.env and run the script again, not this file.
flush ruleset

table inet filter {
  chain input {
    type filter hook input priority filter; policy drop;
    iif "lo" accept
    ct state established,related accept
    ct state invalid drop
    meta l4proto { icmp, ipv6-icmp } accept
    udp sport 67 udp dport 68 accept
EOF
  rule ip "$SSH_SOURCES" 22
  rule ip "$HTTPS_SOURCES" 443
  rule ip6 "$SSH_SOURCES6" 22
  rule ip6 "$HTTPS_SOURCES6" 443
  cat <<'EOF'
  }
  chain forward {
    type filter hook forward priority filter; policy drop;
  }
  chain output {
    type filter hook output priority filter; policy accept;
  }
}
EOF
} > "$TMP/nft"
nft -c -f "$TMP/nft" || die "generated nftables rules do not validate"
if put "$TMP/nft" /etc/nftables.conf 0644; then
  systemctl restart nftables
  warn "firewall changed – open a NEW SSH session before closing this one"
fi
systemctl enable nftables >/dev/null 2>&1
if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
  warn "ufw is active as well – disable it (ufw disable); /etc/nftables.conf is the firewall here"
fi

# --- SSH ------------------------------------------------------------------------------------------------
note "SSH"
# sshd takes the first value of an option; 20- sorts before the cloud image's 50-/60- files.
cat > "$TMP/sshd" <<EOF
# Installed by agent-gate-install.sh
# Only the admin, only a key, no forwarding: an SSH session on the gate must not be a tunnel into the targets' network.
AllowUsers $ADMIN_USER
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
MaxAuthTries 3
LoginGraceTime 30
AllowTcpForwarding no
AllowStreamLocalForwarding no
AllowAgentForwarding no
X11Forwarding no
PermitTunnel no
GatewayPorts no
PermitUserEnvironment no
EOF
ssh_changed=0
if put "$TMP/sshd" /etc/ssh/sshd_config.d/20-agent-gate.conf 0644; then ssh_changed=1; fi
if [ -n "$ADMIN_PUBKEY_FILE" ]; then
  [ -f "$ADMIN_PUBKEY_FILE" ] || die "ADMIN_PUBKEY_FILE $ADMIN_PUBKEY_FILE not found"
  grep -v '^[[:space:]]*\(#\|$\)' "$ADMIN_PUBKEY_FILE" > "$TMP/keys" || true
  [ -s "$TMP/keys" ] || die "$ADMIN_PUBKEY_FILE has no key"
  ssh-keygen -lf "$TMP/keys" >/dev/null || die "$ADMIN_PUBKEY_FILE is not a valid public key file"
  home=$(getent passwd "$ADMIN_USER" | cut -d: -f6)
  grp=$(id -gn "$ADMIN_USER")
  install -d -m 0700 -o "$ADMIN_USER" -g "$grp" "$home/.ssh"
  if put "$TMP/keys" "$home/.ssh/authorized_keys" 0600 "$ADMIN_USER:$grp"; then ssh_changed=1; fi
  echo "  authorized_keys of $ADMIN_USER: $(ssh-keygen -lf "$home/.ssh/authorized_keys" | awk '{print $2}' | paste -sd' ')"
fi
install -d -m 0755 /run/sshd
sshd -t || die "sshd configuration invalid – fix /etc/ssh/sshd_config.d/20-agent-gate.conf before logging out"
if [ "$ssh_changed" -eq 1 ]; then
  # try-: with socket activation (Ubuntu 24.04) ssh.service may not run yet; then the next start reads the new config
  systemctl try-reload-or-restart ssh 2>/dev/null || systemctl try-reload-or-restart sshd
  warn "SSH changed – open a NEW SSH session before closing this one"
fi

# --- hypervisor guest agents ----------------------------------------------------------------------------
if [ "$QGA_RESTRICT" = yes ] && command -v qemu-ga >/dev/null; then
  note "qemu-guest-agent: status, fs freeze/thaw and shutdown only"
  install -d -m 0755 /etc/qemu
  cat > "$TMP/qga" <<'EOF'
# Installed by agent-gate-install.sh – no guest-exec, no guest-file-*, no guest-set-user-password:
# the hypervisor's API must not be a shell into the gate. Check from the host: qm guest exec <id> id must fail.
[general]
allow-rpcs=guest-sync,guest-sync-delimited,guest-ping,guest-info,guest-get-osinfo,guest-get-host-name,guest-get-time,guest-get-timezone,guest-get-users,guest-get-vcpus,guest-get-fsinfo,guest-get-disks,guest-network-get-interfaces,guest-fsfreeze-status,guest-fsfreeze-freeze,guest-fsfreeze-freeze-list,guest-fsfreeze-thaw,guest-fstrim,guest-shutdown
EOF
  if put "$TMP/qga" /etc/qemu/qemu-ga.conf 0644; then
    systemctl restart qemu-guest-agent || warn "qemu-guest-agent did not restart"
  fi
fi
if [ "$AZURE_DISABLE_EXTENSIONS" = yes ]; then
  note "Azure Linux agent: extension handling off (no Run Command, no VMAccess)"
  [ -f /etc/waagent.conf ] || die "AZURE_DISABLE_EXTENSIONS=yes but /etc/waagent.conf does not exist"
  if grep -q '^Extensions.Enabled=n$' /etc/waagent.conf; then
    echo "  already off"
  else
    if grep -q '^Extensions.Enabled=' /etc/waagent.conf; then
      sed -i 's/^Extensions.Enabled=.*/Extensions.Enabled=n/' /etc/waagent.conf
    else
      echo 'Extensions.Enabled=n' >> /etc/waagent.conf
    fi
    systemctl restart walinuxagent 2>/dev/null || systemctl restart waagent
    echo "  set Extensions.Enabled=n"
  fi
fi

# --- user and directories (deploy.md §1) ----------------------------------------------------------------
note "User and directories"
id agent-gate >/dev/null 2>&1 || useradd --system --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin agent-gate
install -d -m 0750 -o root -g agent-gate /etc/agent-gate
install -d -m 0700 -o agent-gate -g agent-gate /var/log/agent-gate /var/lib/agent-gate
install -d -m 0700 -o root -g root /var/lib/lego "$CREDSTORE" /root/.ssh /var/lib/agent-gate-src \
  /var/lib/agent-gate-config-src /var/cache/agent-gate-build
cat > "$TMP/admin-env" <<EOF
# Installed by agent-gate-install.sh from install.env – read by agent-gate-upgrade and agent-gate-config-apply.
GATE_REPO=$GATE_REPO
CONFIG_REPO=$CONFIG_REPO
CONFIG_PATH=$CONFIG_PATH
CONFIG_BRANCH=$CONFIG_BRANCH
EOF
put "$TMP/admin-env" /etc/agent-gate/admin-scripts.env 0644 || true

# --- Go, deploy keys, admin scripts ---------------------------------------------------------------------
note "Go $GO_VERSION, deploy keys, admin scripts"
if [ ! -x "/usr/local/go-$GO_VERSION/bin/go" ]; then
  curl -fsSL -o "$TMP/go.tgz" "https://go.dev/dl/go$GO_VERSION.linux-amd64.tar.gz"
  echo "$GO_SHA256  $TMP/go.tgz" | sha256sum -c --quiet - || die "Go archive checksum mismatch"
  install -d -m 0755 "/usr/local/go-$GO_VERSION"
  tar -C "/usr/local/go-$GO_VERSION" --strip-components=1 -xzf "$TMP/go.tgz"
fi
[ -L /usr/local/go ] || [ ! -e /usr/local/go ] || die "/usr/local/go exists and is not a symlink – move it away"
ln -sfn "/usr/local/go-$GO_VERSION" /usr/local/go

grep -qxF "$GITHUB_HOSTKEY" /root/.ssh/known_hosts 2>/dev/null || echo "$GITHUB_HOSTKEY" >> /root/.ssh/known_hosts
chmod 0600 /root/.ssh/known_hosts
# Deploy keys only for SSH URLs. They are created on the VM and never leave it; only the public part goes to GitHub,
# as a deploy key WITHOUT write access.
if ssh_url "$GATE_REPO"; then
  [ -f /root/.ssh/agent-gate-deploy ] || ssh-keygen -q -t ed25519 -N "" -C "agent-gate@$(hostname)-readonly" -f /root/.ssh/agent-gate-deploy
fi
if ssh_url "$CONFIG_REPO"; then
  [ -f /root/.ssh/agent-gate-config-deploy ] || ssh-keygen -q -t ed25519 -N "" -C "agent-gate-config@$(hostname)-readonly" -f /root/.ssh/agent-gate-config-deploy
fi
put "$HERE/agent-gate-upgrade.sh" /usr/local/sbin/agent-gate-upgrade 0755 || true
put "$HERE/agent-gate-config-apply.sh" /usr/local/sbin/agent-gate-config-apply 0755 || true

# --- certificate (deploy.md §4) -------------------------------------------------------------------------
note "lego $LEGO_VERSION and the certificate service"
if ! /usr/local/bin/lego --version 2>/dev/null | grep -qF "$LEGO_VERSION"; then
  curl -fsSL -o "$TMP/lego.tgz" "https://github.com/go-acme/lego/releases/download/v$LEGO_VERSION/lego_v${LEGO_VERSION}_linux_amd64.tar.gz"
  echo "$LEGO_SHA256  $TMP/lego.tgz" | sha256sum -c --quiet - || die "lego archive checksum mismatch"
  tar -C "$TMP" -xzf "$TMP/lego.tgz" lego
  install -m 0755 "$TMP/lego" /usr/local/bin/lego
fi
put "$HERE/agent-gate-cert-hook" /usr/local/sbin/agent-gate-cert-hook 0755 || true

dns_creds=()
for pair in $LEGO_DNS_CREDENTIALS; do
  var=${pair%%=*}; cred=${pair#*=}
  [[ "$var" =~ ^[A-Z0-9_]+_FILE$ ]] || die "LEGO_DNS_CREDENTIALS: '$var' must be a lego variable ending in _FILE"
  [[ "$cred" =~ ^[a-z0-9][a-z0-9._-]*$ ]] || die "LEGO_DNS_CREDENTIALS: bad credential name '$cred'"
  dns_creds+=("$cred")
done
{
  cat <<'EOF'
# Installed by agent-gate-install.sh – change install.env and run the script again, not this file.
[Unit]
Description=agent-gate certificate (lego, DNS-01)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
EOF
  for pair in $LEGO_DNS_CREDENTIALS; do
    echo "LoadCredentialEncrypted=${pair#*=}:$CREDSTORE/${pair#*=}"
    echo "Environment=${pair%%=*}=%d/${pair#*=}"
  done
  echo "Environment=DOMAIN=$GATE_DOMAIN EMAIL=$ACME_EMAIL DNS_PROVIDER=$LEGO_DNS_PROVIDER"
  # The variables inside the single-quoted sh -c string are part of one word, so systemd passes them through and
  # sh expands them from the environment above.
  cat <<'EOF'
# "run" the first time, "renew" afterwards (renews 30 days before expiry)
ExecStart=/bin/sh -c 'if [ -e /var/lib/lego/certificates/$DOMAIN.crt ]; then a="renew --renew-hook"; else a="run --run-hook"; fi; \
  exec /usr/local/bin/lego --accept-tos --path /var/lib/lego --email "$EMAIL" --dns "$DNS_PROVIDER" --domains "$DOMAIN" $a /usr/local/sbin/agent-gate-cert-hook'
EOF
} > "$TMP/cert-service"
put "$TMP/cert-service" /etc/systemd/system/agent-gate-cert.service 0644 || true
put "$HERE/agent-gate-cert.timer" /etc/systemd/system/agent-gate-cert.timer 0644 || true

# --- agent-gate service (deploy.md §7) ------------------------------------------------------------------
note "agent-gate service"
unit_changed=0
if put "$HERE/agent-gate.service" /etc/systemd/system/agent-gate.service 0644; then unit_changed=1; fi
systemctl daemon-reload

# --- start what is ready --------------------------------------------------------------------------------
note "Starting what is ready"
missing=()
dns_ready=1
for c in "${dns_creds[@]}"; do
  [ -f "$CREDSTORE/$c" ] || { dns_ready=0; missing+=("sealed DNS credential $CREDSTORE/$c"); }
done
if [ "$dns_ready" -eq 1 ]; then
  systemctl enable --now agent-gate-cert.timer >/dev/null 2>&1
  if [ ! -f /etc/agent-gate/tls/fullchain.pem ]; then
    echo "  issuing the first certificate for $GATE_DOMAIN …"
    systemctl start agent-gate-cert.service || { journalctl -u agent-gate-cert --no-pager -n 20 >&2; die "certificate not issued"; }
  fi
fi
[ -f /etc/agent-gate/tls/fullchain.pem ] || missing+=("certificate (issued once the DNS credentials are sealed)")
[ -f "$CREDSTORE/passbolt-gate" ] || missing+=("sealed Passbolt account $CREDSTORE/passbolt-gate (agent-gate enroll)")
[ -x "$BIN" ] || missing+=("binary $BIN (sudo agent-gate-upgrade)")
[ -f "$CONF" ] || missing+=("configuration $CONF (sudo agent-gate-config-apply)")

if [ ${#missing[@]} -eq 0 ]; then
  "$BIN" check-config "$CONF" >/dev/null || die "$BIN check-config $CONF fails"
  systemctl enable agent-gate >/dev/null 2>&1
  if ! systemctl is-active --quiet agent-gate; then
    systemctl start agent-gate
    echo "  agent-gate started"
  elif [ "$unit_changed" -eq 1 ]; then
    systemctl restart agent-gate
    echo "  agent-gate restarted (unit changed) – every activation ended, activate again in the UI"
  fi
  sleep 2
  systemctl is-active --quiet agent-gate || { journalctl -u agent-gate --no-pager -n 20 >&2; die "agent-gate does not run"; }
  echo "  agent-gate: active"
fi

# --- summary --------------------------------------------------------------------------------------------
note "Summary"
deploy_key() { # url key-file
  if ssh_url "$1"; then
    echo "Deploy key for $1 (GitHub → Settings → Deploy keys, WITHOUT write access):"
    echo "  $(cat "$2.pub")"
  elif [ -n "$1" ]; then
    echo "$1: HTTPS, no deploy key"
    if [ -f "$2" ]; then
      echo "  unused key $2 – remove it from the repository's deploy keys, then: sudo rm $2 $2.pub"
    fi
  fi
}
deploy_key "$GATE_REPO" /root/.ssh/agent-gate-deploy
deploy_key "$CONFIG_REPO" /root/.ssh/agent-gate-config-deploy
if [ ${#missing[@]} -gt 0 ]; then
  echo
  echo "Still missing – do it, then run this script again:"
  for m in "${missing[@]}"; do echo "  - $m"; done
  if [ "$dns_ready" -eq 0 ]; then
    echo
    echo "Seal the DNS API credentials (as a person; the value is typed, not stored):"
    for c in "${dns_creds[@]}"; do
      echo "  read -rs V && printf %s \"\$V\" | sudo systemd-creds encrypt --with-key=tpm2 --name=$c - $CREDSTORE/$c"
    done
  fi
  if [ ! -f "$CREDSTORE/passbolt-gate" ]; then
    echo
    echo "Seal the gate's Passbolt account (needs the binary; docs/deploy.md §3):"
    echo "  agent-gate enroll --url https://<passbolt> --key ./gate.asc | sudo systemd-creds encrypt --with-key=tpm2 --name=passbolt-gate - $CREDSTORE/passbolt-gate && shred -u ./gate.asc"
  fi
fi
echo
echo "Listening sockets (expect only sshd and agent-gate, plus the DHCP client):"
ss -Hltnup | awk '{print "  " $1, $5, $7}'
