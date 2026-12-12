#!/bin/bash
# Installed by agent-gate-install.sh as /usr/local/sbin/agent-gate-upgrade.
#
# Builds and deploys agent-gate from its repository (GATE_REPO in /etc/agent-gate/admin-scripts.env),
# over HTTPS (public repository, no key) or over SSH with the deploy key /root/.ssh/agent-gate-deploy (no write access):
#   sudo agent-gate-upgrade                  latest origin/main: shows the new commits, asks, builds, deploys
#   sudo agent-gate-upgrade <commit|tag>     a specific version
#   sudo agent-gate-upgrade --test [<ref>]   also runs go test ./... before deploying (slow)
#   sudo agent-gate-upgrade --rollback       back to the previous binary (.prev)
#   sudo agent-gate-upgrade --status         what is deployed
#
# A restart of agent-gate ends every activation (secrets live in memory only) – activate again afterwards.
# Only people deploy the gate: there is no timer and no remote trigger for this script.
set -euo pipefail

SETTINGS=/etc/agent-gate/admin-scripts.env
SRC=/var/lib/agent-gate-src
BIN=/usr/local/bin/agent-gate
CONF=/etc/agent-gate/agent-gate.toml
STATE=/etc/agent-gate/deployed-commit
BUILD=/var/cache/agent-gate-build
NEW_BIN=$BUILD/agent-gate.new
KEY=/root/.ssh/agent-gate-deploy

die() { echo "ERROR: $*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || die "run with sudo"
[ -f "$SETTINGS" ] || die "$SETTINGS missing – run agent-gate-install.sh"
# shellcheck disable=SC1090
. "$SETTINGS"
: "${GATE_REPO:?GATE_REPO not set in $SETTINGS}"

export PATH=/usr/local/go/bin:/usr/sbin:/usr/bin:/sbin:/bin
export GOTOOLCHAIN=local CGO_ENABLED=0
export GOPATH=$BUILD/gopath GOCACHE=$BUILD/cache
export GIT_TERMINAL_PROMPT=0
# SSH URL (git@host:path, ssh://) = deploy key; HTTPS = anonymous read of a public repository, no key.
USE_KEY=1
case "$GATE_REPO" in http://*|https://*) USE_KEY=0 ;; esac
if [ "$USE_KEY" -eq 1 ]; then
  # Exactly this key, ignoring /root/.ssh/config: GitHub accepts the first key offered and then refuses a repository
  # that key does not belong to.
  export GIT_SSH_COMMAND="ssh -F /dev/null -i $KEY -o IdentitiesOnly=yes -o UserKnownHostsFile=/root/.ssh/known_hosts -o StrictHostKeyChecking=yes"
fi

service_enabled() { systemctl is-enabled --quiet agent-gate 2>/dev/null; }

restart_and_check() {
  systemctl restart agent-gate
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    sleep 1
    systemctl is-active --quiet agent-gate && return 0
  done
  return 1
}

rollback() {
  [ -x "$BIN.prev" ] || die "no previous binary $BIN.prev"
  if [ -f "$CONF" ]; then
    "$BIN.prev" check-config "$CONF" >/dev/null || die "the previous binary refuses the current configuration"
  fi
  cp -p "$BIN" "$BIN.failed" 2>/dev/null || true
  install -m 0755 "$BIN.prev" "$BIN"
  if [ -f "$STATE.prev" ]; then cp -p "$STATE.prev" "$STATE"; else rm -f "$STATE"; fi
  if service_enabled; then
    restart_and_check || die "the previous version does not start either – journalctl -u agent-gate"
  fi
  echo "Rolled back to $(cat "$STATE" 2>/dev/null || echo 'an unknown version')."
}

REF=origin/main
RUN_TESTS=0
case "${1:-}" in
  --rollback) rollback; exit 0 ;;
  --status)
    echo "deployed: $(cat "$STATE" 2>/dev/null || echo unknown)"
    echo "service:  $(systemctl is-active agent-gate || true)"
    [ -x "$BIN" ] && sha256sum "$BIN"
    exit 0 ;;
  --test) RUN_TESTS=1; REF="${2:-origin/main}" ;;
  -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
  "") ;;
  -*) die "unknown option $1" ;;
  *) REF="$1" ;;
esac

command -v go >/dev/null || die "Go not found in /usr/local/go – run agent-gate-install.sh"
if [ "$USE_KEY" -eq 1 ]; then
  [ -f "$KEY" ] || die "deploy key $KEY missing – run agent-gate-install.sh"
  hint="is $KEY.pub a deploy key (read-only) of the repository?"
else
  hint="is the repository public?"
fi

# --- source ---------------------------------------------------------------------------------------------
if [ ! -d "$SRC/.git" ]; then
  echo "Cloning $GATE_REPO …"
  git clone --quiet "$GATE_REPO" "$SRC" || die "clone failed – $hint"
fi
git -C "$SRC" remote set-url origin "$GATE_REPO"
git -C "$SRC" fetch --quiet --prune --tags origin || die "git fetch failed"
NEW=$(git -C "$SRC" rev-parse --verify --quiet "$REF^{commit}") || die "unknown version: $REF"
CUR=$(cat "$STATE" 2>/dev/null || echo "")

echo "deployed: ${CUR:-unknown}"
echo "new:      $NEW ($REF)"
if [ "$NEW" = "$CUR" ]; then
  echo "This version is already deployed."; exit 0
fi
echo
if [ -n "$CUR" ] && git -C "$SRC" merge-base --is-ancestor "$CUR" "$NEW" 2>/dev/null; then
  echo "New commits:"
  git -C "$SRC" log --oneline --no-decorate "$CUR..$NEW"
else
  echo "Last 10 commits of the new version (the deployed one is unknown or not its ancestor):"
  git -C "$SRC" log --oneline --no-decorate -10 "$NEW"
fi
echo
read -rp "Build and deploy $NEW? A restart ends every activation. [y/N] " ok
case "$ok" in y|Y) ;; *) echo "Nothing changed."; exit 0 ;; esac

# --- build ----------------------------------------------------------------------------------------------
git -C "$SRC" -c advice.detachedHead=false checkout --quiet --force --detach "$NEW"
git -C "$SRC" clean -fdxq
cd "$SRC"
echo "Building ($(go version)) …"
if [ "$RUN_TESTS" -eq 1 ]; then
  go test ./... || die "tests failed – nothing deployed"
fi
go build -trimpath -ldflags="-s -w" -o "$NEW_BIN" ./cmd/agent-gate || die "build failed – nothing deployed"
if [ -f "$CONF" ]; then
  "$NEW_BIN" check-config "$CONF" || die "the new version refuses $CONF – nothing deployed"
else
  echo "No $CONF yet – configuration not checked."
fi

# --- deploy ---------------------------------------------------------------------------------------------
if [ -x "$BIN" ]; then
  cp -p "$BIN" "$BIN.prev"
  if [ -f "$STATE" ]; then cp -p "$STATE" "$STATE.prev"; else rm -f "$STATE.prev"; fi
fi
install -m 0755 "$NEW_BIN" "$BIN"
rm -f "$NEW_BIN"
echo "$NEW" > "$STATE"

if ! service_enabled; then
  echo "Installed $NEW (SHA-256 $(sha256sum "$BIN" | cut -d' ' -f1))."
  echo "The service is not enabled yet – run agent-gate-install.sh again once everything it lists is in place."
  exit 0
fi
if restart_and_check; then
  echo "Deployed $NEW, service running. SHA-256: $(sha256sum "$BIN" | cut -d' ' -f1)"
  echo "Activate again in the UI."
else
  echo "The new version does not start – rolling back:" >&2
  journalctl -u agent-gate --no-pager -n 15 >&2 || true
  if [ -x "$BIN.prev" ]; then rollback; fi
  exit 1
fi
