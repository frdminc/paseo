#!/bin/sh
# Effective NixOS systemd timer exclusion for nixos-upgrade.timer (ROLLBACK-ONLY per 2026-12-25 ruling #1935).
#
# On NixOS, generated system units live in /etc/systemd/system/ (read-only symlink
# into /nix/store), which has higher precedence than /run/systemd/system/<unit>.
# Consequently `systemctl mask --runtime nixos-upgrade.timer` creates a shadowed
# symlink while systemd keeps LoadState=loaded.
#
# By contrast, systemd loads drop-ins from /run/systemd/system/<unit>.d/*.conf on
# top of /etc/systemd/system/<unit>, so clearing all timer triggers and setting
# Persistent=false in /run/systemd/system/nixos-upgrade.timer.d/99-paseo-rollout-hold.conf
# effectively prevents nixos-upgrade.timer from arming or firing during a live rollback.
#
# Usage:
#   sudo /bin/sh "$KIT/nix_timer_hold.sh" status
#   sudo /bin/sh "$KIT/nix_timer_hold.sh" quiesce
#   sudo /bin/sh "$KIT/nix_timer_hold.sh" restore
set -eu

DROPIN_DIR="/run/systemd/system/nixos-upgrade.timer.d"
DROPIN_FILE="$DROPIN_DIR/99-paseo-rollout-hold.conf"
EXPECTED_DROPIN='# Temporary Paseo rollback-only hold; overrides /etc/systemd/system/nixos-upgrade.timer.
# Removed before leaving rollback via nix_timer_hold.sh restore.
[Timer]
OnCalendar=
OnActiveSec=
OnBootSec=
OnStartupSec=
OnUnitActiveSec=
OnUnitInactiveSec=
Persistent=false'

usage() {
  cat <<'EOF'
usage: nix_timer_hold.sh {status|quiesce|restore}

Commands:
  status   Show hold drop-in presence, nixos-upgrade.timer/service state, and queued jobs.
  quiesce  Rollback-only: refuse (exit 3) if nixos-upgrade.service is active or queued,
           write /run/systemd/system/nixos-upgrade.timer.d/99-paseo-rollout-hold.conf,
           reload systemd, stop nixos-upgrade.timer, and verify exclusion (auto-restoring
           on failure so a broken quiesce never strands the hold).
  restore  Remove the rollout hold drop-in, reload systemd, start nixos-upgrade.timer,
           and verify the drop-in is absent and the timer is active.
EOF
}

is_empty_elapse() {
  case "${1:-}" in
    ""|"0"|"n/a"|"infinity") return 0 ;;
    *) return 1 ;;
  esac
}

verify_dropin_quiesced() {
  t_active="$(systemctl show -p ActiveState --value nixos-upgrade.timer)"
  t_dropins="$(systemctl show -p DropInPaths --value nixos-upgrade.timer)"
  t_cal="$(systemctl show -p TimersCalendar --value nixos-upgrade.timer)"
  t_next_rt="$(systemctl show -p NextElapseUSecRealtime --value nixos-upgrade.timer)"
  t_next_mono="$(systemctl show -p NextElapseUSecMonotonic --value nixos-upgrade.timer)"
  [ "$t_active" = "inactive" ] || return 1
  case " $t_dropins " in
    *" $DROPIN_FILE "*) ;;
    *) return 1 ;;
  esac
  [ -z "$t_cal" ] || return 1
  is_empty_elapse "$t_next_rt" || return 1
  is_empty_elapse "$t_next_mono" || return 1
  return 0
}

restore_timer() {
  rm -f "$DROPIN_FILE"
  rmdir "$DROPIN_DIR" 2>/dev/null || true
  systemctl daemon-reload
  systemctl start nixos-upgrade.timer
  [ ! -e "$DROPIN_FILE" ] && [ ! -L "$DROPIN_FILE" ] || {
    echo "nix_timer_hold: restore failed; $DROPIN_FILE still present" >&2
    return 1
  }
  r_load="$(systemctl show -p LoadState --value nixos-upgrade.timer)"
  r_active="$(systemctl show -p ActiveState --value nixos-upgrade.timer)"
  r_sub="$(systemctl show -p SubState --value nixos-upgrade.timer)"
  r_dropins="$(systemctl show -p DropInPaths --value nixos-upgrade.timer)"
  r_cal="$(systemctl show -p TimersCalendar --value nixos-upgrade.timer)"
  r_next_rt="$(systemctl show -p NextElapseUSecRealtime --value nixos-upgrade.timer)"
  [ "$r_load" = "loaded" ] || {
    echo "nix_timer_hold: restore failed; nixos-upgrade.timer LoadState=$r_load (expected loaded)" >&2
    return 1
  }
  [ "$r_active" = "active" ] || {
    echo "nix_timer_hold: restore failed; nixos-upgrade.timer ActiveState=$r_active (expected active)" >&2
    return 1
  }
  [ "$r_sub" = "waiting" ] || {
    echo "nix_timer_hold: restore failed; nixos-upgrade.timer SubState=$r_sub (expected waiting)" >&2
    return 1
  }
  case " $r_dropins " in
    *" $DROPIN_FILE "*)
      echo "nix_timer_hold: restore failed; $DROPIN_FILE still loaded in DropInPaths" >&2
      return 1
      ;;
  esac
  [ -n "$r_cal" ] || {
    echo "nix_timer_hold: restore failed; nixos-upgrade.timer TimersCalendar is empty" >&2
    return 1
  }
  if is_empty_elapse "$r_next_rt"; then
    echo "nix_timer_hold: restore failed; nixos-upgrade.timer NextElapseUSecRealtime=$r_next_rt" >&2
    return 1
  fi
}

WROTE_DROPIN=0
cleanup_on_exit() {
  rc="$?"
  if [ "$rc" -ne 0 ] && [ "$WROTE_DROPIN" -eq 1 ]; then
    echo "nix_timer_hold: quiesce failed (rc=$rc); restoring nixos-upgrade.timer" >&2
    restore_timer || echo "nix_timer_hold: CRITICAL: automatic timer restore failed" >&2
  fi
}
cleanup_on_signal() {
  sig="$1"
  trap - INT TERM HUP EXIT
  if [ "$WROTE_DROPIN" -eq 1 ]; then
    echo "nix_timer_hold: caught $sig during quiesce; restoring nixos-upgrade.timer" >&2
    restore_timer || echo "nix_timer_hold: CRITICAL: automatic timer restore failed" >&2
  fi
  exit 143
}

case "${1:-}" in
  -h|--help)
    usage
    exit 0
    ;;
  status)
    if [ "$#" -ne 1 ]; then
      usage >&2
      exit 2
    fi
    if [ -e "$DROPIN_FILE" ] || [ -L "$DROPIN_FILE" ]; then
      echo "dropin=present path=$DROPIN_FILE"
    else
      echo "dropin=absent path=$DROPIN_FILE"
    fi
    systemctl show -p LoadState -p ActiveState -p SubState -p DropInPaths -p TimersCalendar -p NextElapseUSecRealtime -p NextElapseUSecMonotonic nixos-upgrade.timer
    echo "---"
    systemctl show -p LoadState -p ActiveState -p SubState nixos-upgrade.service
    echo "---"
    jobs_out="$(systemctl list-jobs --no-legend)"
    printf '%s\n' "$jobs_out" | grep -E '(^|[[:space:]])nixos-upgrade\.(service|timer)([[:space:]]|$)' || true
    ;;
  quiesce)
    if [ "$#" -ne 1 ]; then
      usage >&2
      exit 2
    fi
    # Refuse before touching drop-in if an upgrade is already running or queued.
    svc_active="$(systemctl show -p ActiveState --value nixos-upgrade.service)"
    svc_sub="$(systemctl show -p SubState --value nixos-upgrade.service)"
    if [ "$svc_active" != "inactive" ] || [ "$svc_sub" != "dead" ]; then
      echo "nix_timer_hold: refusing quiesce; nixos-upgrade.service is ActiveState=$svc_active SubState=$svc_sub" >&2
      exit 3
    fi
    jobs_out="$(systemctl list-jobs --no-legend)"
    queued="$(printf '%s\n' "$jobs_out" | grep -E '(^|[[:space:]])nixos-upgrade\.(service|timer)([[:space:]]|$)' || true)"
    if [ -n "$queued" ]; then
      echo "nix_timer_hold: refusing quiesce; queued nixos-upgrade job: $queued" >&2
      exit 3
    fi

    # Idempotent exit if exact drop-in is already installed and effectively quiesced.
    if [ -f "$DROPIN_FILE" ] && [ ! -L "$DROPIN_FILE" ]; then
      existing="$(cat "$DROPIN_FILE")"
      if [ "$existing" = "$EXPECTED_DROPIN" ] && verify_dropin_quiesced; then
        exit 0
      fi
    fi

    trap cleanup_on_exit EXIT
    trap 'cleanup_on_signal INT' INT
    trap 'cleanup_on_signal TERM' TERM
    trap 'cleanup_on_signal HUP' HUP
    mkdir -p -m 0755 "$DROPIN_DIR"
    TMP_FILE="$DROPIN_FILE.tmp.$$"
    printf '%s\n' "$EXPECTED_DROPIN" > "$TMP_FILE"
    chmod 0644 "$TMP_FILE"
    mv -f "$TMP_FILE" "$DROPIN_FILE"
    WROTE_DROPIN=1
    systemctl daemon-reload
    systemctl stop nixos-upgrade.timer
    verify_dropin_quiesced || {
      echo "nix_timer_hold: post-quiesce verification failed" >&2
      exit 1
    }
    WROTE_DROPIN=0
    trap - INT TERM HUP EXIT
    ;;
  restore)
    if [ "$#" -ne 1 ]; then
      usage >&2
      exit 2
    fi
    restore_timer
    ;;
  *)
    usage >&2
    exit 2
    ;;
esac
