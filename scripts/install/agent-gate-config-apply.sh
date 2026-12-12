#!/bin/bash
# Installed by agent-gate-install.sh as /usr/local/sbin/agent-gate-config-apply.
#
# Applies agent-gate.toml, either from your configuration repository (CONFIG_REPO, CONFIG_PATH, CONFIG_BRANCH in
# /etc/agent-gate/admin-scripts.env; over HTTPS for a public repository, over SSH with the deploy key
# /root/.ssh/agent-gate-config-deploy, no write access) or from a file you copied to the VM:
#   sudo agent-gate-config-apply             latest commit of CONFIG_BRANCH: commits, diff, check-config, ask, apply
#   sudo agent-gate-config-apply <commit>    a specific commit
#   sudo agent-gate-config-apply --file <path>        a file (e.g. after scp to /tmp); no repository needed
#   sudo agent-gate-config-apply --check [<commit>|--file <path>]   only the diff and check-config, nothing changes
#   sudo agent-gate-config-apply --status    what is applied
#
# Applying restarts agent-gate: every activation ends. Only people apply: there is no timer and no remote trigger.
set -euo pipefail

SETTINGS=/etc/agent-gate/admin-scripts.env
SRC=/var/lib/agent-gate-config-src
BIN=/usr/local/bin/agent-gate
CONF=/etc/agent-gate/agent-gate.toml
STATE=/etc/agent-gate/config-commit
KEY=/root/.ssh/agent-gate-config-deploy

die() { echo "ERROR: $*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || die "run with sudo"
[ -f "$SETTINGS" ] || die "$SETTINGS missing – run agent-gate-install.sh"
# shellcheck disable=SC1090
. "$SETTINGS"
CONFIG_REPO=${CONFIG_REPO:-}
CONFIG_PATH=${CONFIG_PATH:-agent-gate.toml}
CONFIG_BRANCH=${CONFIG_BRANCH:-main}

export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export GIT_TERMINAL_PROMPT=0

REF=origin/$CONFIG_BRANCH
CHECK_ONLY=0
FILE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --status)
      echo "applied:  $(cat "$STATE" 2>/dev/null || echo unknown)"
      if [ -n "$CONFIG_REPO" ]; then echo "repo:     $CONFIG_REPO $CONFIG_PATH ($CONFIG_BRANCH)"; fi
      [ -f "$CONF" ] && echo "sha256:   $(sha256sum "$CONF" | cut -d' ' -f1)"
      echo "service:  $(systemctl is-active agent-gate || true)"
      exit 0 ;;
    --check) CHECK_ONLY=1 ;;
    --file) [ $# -ge 2 ] || die "--file needs a path"; FILE=$2; shift ;;
    -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
    -*) die "unknown option $1" ;;
    *) REF="$1" ;;
  esac
  shift
done

[ -x "$BIN" ] || die "$BIN missing – deploy the binary first (agent-gate-upgrade)"
CUR=$(cat "$STATE" 2>/dev/null || echo "")

if [ -n "$FILE" ]; then
  # --- file -----------------------------------------------------------------------------------------------
  [ -f "$FILE" ] || die "$FILE does not exist"
  # Work on a private copy: the uploaded file may be writable by the admin user, and must not change between
  # the check and the install.
  WORK=$(mktemp -d)
  trap 'rm -rf "$WORK"' EXIT
  NEW_CONF=$WORK/agent-gate.toml
  install -m 0600 "$FILE" "$NEW_CONF"
  SUM=$(sha256sum "$NEW_CONF" | cut -d' ' -f1)
  NEW="file sha256:$SUM ($(date -u +%FT%TZ), $FILE)"
  LABEL="$FILE (sha256 ${SUM:0:12})"
  echo "applied: ${CUR:-unknown}"
  echo "new:     $LABEL"
else
  # --- repository -----------------------------------------------------------------------------------------
  [ -n "$CONFIG_REPO" ] || die "CONFIG_REPO not set – set it in install.env and run agent-gate-install.sh, or use --file"
  # SSH URL = deploy key; HTTPS = anonymous read of a public repository, no key.
  case "$CONFIG_REPO" in
    http://*|https://*) hint="is the repository public?" ;;
    *)
      [ -f "$KEY" ] || die "deploy key $KEY missing – set CONFIG_REPO and run agent-gate-install.sh"
      hint="is $KEY.pub a deploy key (read-only) of the repository?"
      # Exactly this key: GitHub accepts the first key offered and then refuses a repository that key does not belong to.
      export GIT_SSH_COMMAND="ssh -F /dev/null -i $KEY -o IdentitiesOnly=yes -o UserKnownHostsFile=/root/.ssh/known_hosts -o StrictHostKeyChecking=yes"
      ;;
  esac
  # The checkout and its history are root's only: 0700 on the directory, also for a checkout made before.
  install -d -m 0700 -o root -g root "$SRC"
  chmod 0700 "$SRC"
  if [ ! -d "$SRC/.git" ]; then
    echo "Cloning $CONFIG_REPO …"
    git clone --quiet --no-checkout "$CONFIG_REPO" "$SRC" || die "clone failed – $hint"
  fi
  git -C "$SRC" remote set-url origin "$CONFIG_REPO"
  git -C "$SRC" fetch --quiet --prune origin || die "git fetch failed"
  NEW=$(git -C "$SRC" rev-parse --verify --quiet "$REF^{commit}") || die "unknown version: $REF"
  LABEL="$CONFIG_PATH @ ${NEW:0:12}"

  echo "applied: ${CUR:-unknown}"
  echo "new:     $NEW ($REF)"
  if [ -n "$CUR" ] && [ "$CUR" != "$NEW" ] && git -C "$SRC" merge-base --is-ancestor "$CUR" "$NEW" 2>/dev/null; then
    echo
    echo "Commits changing $CONFIG_PATH:"
    git -C "$SRC" log --oneline --no-decorate "$CUR..$NEW" -- "$CONFIG_PATH"
  fi

  git -C "$SRC" -c advice.detachedHead=false checkout --quiet --force --detach "$NEW"
  git -C "$SRC" clean -fdxq
  NEW_CONF=$SRC/$CONFIG_PATH
  [ -f "$NEW_CONF" ] || die "$CONFIG_PATH does not exist at $NEW"
fi

echo
if [ -f "$CONF" ] && cmp -s "$CONF" "$NEW_CONF"; then
  echo "The configuration is unchanged."
  [ "$CHECK_ONLY" -eq 1 ] || [ -n "$FILE" ] || echo "$NEW" > "$STATE"
  exit 0
fi
echo "=== diff: installed → new ==="
OLD_CONF=$CONF
[ -f "$CONF" ] || { OLD_CONF=/dev/null; echo "(no configuration installed yet)"; }
diff -u --label "installed $CONF" --label "$LABEL" "$OLD_CONF" "$NEW_CONF" || true
echo
"$BIN" check-config "$NEW_CONF" || die "check-config refuses the new configuration – nothing changed"
[ "$CHECK_ONLY" -eq 1 ] && { echo "Check only, nothing changed."; exit 0; }

echo
read -rp "Apply $LABEL? agent-gate restarts and every activation ends. [y/N] " ok
case "$ok" in y|Y) ;; *) echo "Nothing changed."; exit 0 ;; esac

# --- apply ----------------------------------------------------------------------------------------------
[ -f "$CONF" ] && cp -p "$CONF" "$CONF.prev"
install -m 0640 -o root -g agent-gate "$NEW_CONF" "$CONF.new"
mv -f "$CONF.new" "$CONF"
[ -f "$STATE" ] && cp -p "$STATE" "$STATE.prev"
echo "$NEW" > "$STATE"

if ! systemctl is-enabled --quiet agent-gate 2>/dev/null; then
  echo "Applied $LABEL. The service is not enabled yet – run agent-gate-install.sh again once everything it lists is in place."
  exit 0
fi
systemctl restart agent-gate
for _ in 1 2 3 4 5 6 7 8 9 10; do
  sleep 1
  if systemctl is-active --quiet agent-gate; then
    echo "Applied $LABEL, service running. Activate again in the UI."
    exit 0
  fi
done
echo "agent-gate does not start with the new configuration – restoring the previous one:" >&2
journalctl -u agent-gate --no-pager -n 15 >&2 || true
if [ -f "$CONF.prev" ]; then
  cp -p "$CONF.prev" "$CONF"
  if [ -f "$STATE.prev" ]; then cp -p "$STATE.prev" "$STATE"; else rm -f "$STATE"; fi
  systemctl restart agent-gate || true
  sleep 3
  systemctl is-active --quiet agent-gate && echo "Previous configuration restored, service running." >&2 \
    || echo "The previous configuration does not start either – journalctl -u agent-gate" >&2
fi
exit 1
