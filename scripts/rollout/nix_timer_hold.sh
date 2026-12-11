#!/bin/sh
# Effective NixOS systemd timer exclusion for nixos-upgrade.timer.
#
# On NixOS, generated system units live in /etc/systemd/system/ (read-only symlink
# into /nix/store), which has higher precedence than /run/systemd/system/<unit>.
# Consequently `systemctl mask --runtime nixos-upgrade.timer` creates a shadowed
# symlink while systemd keeps LoadState=loaded.
#
# By contrast, systemd loads drop-ins from /run/systemd/system/<unit>.d/*.conf on
# top of /etc/systemd/system/<unit>, so clearing all timer triggers and setting
# Persistent=false in /run/systemd/system/nixos-upgrade.timer.d/99-paseo-rollout-hold.conf
# effectively prevents nixos-upgrade.timer from arming or firing during rollout.
#
# Usage:
#   sudo /bin/sh "$KIT/nix_timer_hold.sh" quiesce
#   sudo /bin/sh "$KIT/nix_timer_hold.sh" restore
set -eu

DROPIN_DIR="/run/systemd/system/nixos-upgrade.timer.d"
DROPIN_FILE="$DROPIN_DIR/99-paseo-rollout-hold.conf"

usage() {
  cat <<'EOF'
usage: nix_timer_hold.sh {quiesce|restore}

Commands:
  quiesce  Write /run/systemd/system/nixos-upgrade.timer.d/99-paseo-rollout-hold.conf
           (clearing all timer triggers and setting Persistent=false), reload systemd,
           and stop nixos-upgrade.timer.
  restore  Remove the rollout hold drop-in, reload systemd, and start nixos-upgrade.timer.
           Run ONLY after linux-verify passes or after nix-rollback reconciles branch & host.
EOF
}

case "${1:-}" in
  -h|--help)
    usage
    exit 0
    ;;
  quiesce)
    if [ "$#" -ne 1 ]; then
      usage >&2
      exit 2
    fi
    mkdir -p -m 0755 "$DROPIN_DIR"
    TMP_FILE="$DROPIN_FILE.tmp.$$"
    cat > "$TMP_FILE" <<'EOF'
# Temporary Paseo rollout hold; overrides /etc/systemd/system/nixos-upgrade.timer.
# Removed only after linux-verify passes or after nix-rollback reconciles branch & host.
[Timer]
OnCalendar=
OnActiveSec=
OnBootSec=
OnStartupSec=
OnUnitActiveSec=
OnUnitInactiveSec=
Persistent=false
EOF
    chmod 0644 "$TMP_FILE"
    mv -f "$TMP_FILE" "$DROPIN_FILE"
    systemctl daemon-reload
    systemctl stop nixos-upgrade.timer
    ;;
  restore)
    if [ "$#" -ne 1 ]; then
      usage >&2
      exit 2
    fi
    rm -f "$DROPIN_FILE"
    rmdir "$DROPIN_DIR" 2>/dev/null || true
    systemctl daemon-reload
    systemctl start nixos-upgrade.timer
    ;;
  *)
    usage >&2
    exit 2
    ;;
esac
