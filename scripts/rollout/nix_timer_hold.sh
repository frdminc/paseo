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
# Ownership lock: quiesce and restore require --owner <claim_id> (except operator
# recovery via `restore --force-recover`). Refuses exit 3 if nixos-upgrade.service
# is active or queued; refuses exit 4 if held by another owner or unrecognized drop-in.
#
# Usage:
#   sudo /bin/sh "$KIT/nix_timer_hold.sh" status
#   sudo /bin/sh "$KIT/nix_timer_hold.sh" quiesce --owner <claim_id>
#   sudo /bin/sh "$KIT/nix_timer_hold.sh" restore --owner <claim_id>
#   sudo /bin/sh "$KIT/nix_timer_hold.sh" restore --force-recover
set -eu

DROPIN_DIR="/run/systemd/system/nixos-upgrade.timer.d"
DROPIN_FILE="$DROPIN_DIR/99-paseo-rollout-hold.conf"
OWNER_FILE="$DROPIN_DIR/.paseo-rollout-hold.owner"
LOCK_DIR="$DROPIN_DIR/.paseo-rollout-hold.lock"

usage() {
  cat <<'EOF'
usage:
  nix_timer_hold.sh status
  nix_timer_hold.sh quiesce --owner <claim_id>
  nix_timer_hold.sh restore --owner <claim_id>
  nix_timer_hold.sh restore --force-recover

Commands:
  status   Show hold drop-in presence, owner, nixos-upgrade.timer/service state, and queued jobs.
  quiesce  Rollback-only: refuse (exit 3) if nixos-upgrade.service is active or queued,
           refuse (exit 4) if held by another owner or unrecognized drop-in,
           write owner file and /run/systemd/system/nixos-upgrade.timer.d/99-paseo-rollout-hold.conf,
           reload systemd, stop nixos-upgrade.timer, and verify exclusion (auto-restoring
           on failure so a broken quiesce never strands the hold).
  restore  Verify matching --owner (exit 4 on mismatch; bypass only with --force-recover),
           remove the rollout hold drop-in and owner file, reload systemd, start
           nixos-upgrade.timer, and verify the drop-in is absent and the timer is active.
EOF
}

validate_owner() {
  case "${1:-}" in
    "")
      echo "nix_timer_hold: owner id must be non-empty" >&2
      return 2
      ;;
    *[!A-Za-z0-9_.:-]*)
      echo "nix_timer_hold: owner id contains invalid characters: $1" >&2
      return 2
      ;;
  esac
  return 0
}

expected_dropin_for() {
  printf '%s\n' \
    "# Temporary Paseo rollback-only hold; overrides /etc/systemd/system/nixos-upgrade.timer." \
    "# Removed before leaving rollback via nix_timer_hold.sh restore." \
    "# Owner: $1" \
    "[Timer]" \
    "OnCalendar=" \
    "OnActiveSec=" \
    "OnBootSec=" \
    "OnStartupSec=" \
    "OnUnitActiveSec=" \
    "OnUnitInactiveSec=" \
    "Persistent=false"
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

LOCK_HELD=0
WROTE_DROPIN=0

acquire_lock() {
  acq_mode="${1:-quiesce}"
  force_reclaim="${2:-0}"
  mkdir -p -m 0755 "$DROPIN_DIR"
  if ! mkdir "$LOCK_DIR" 2>/dev/null; then
    # Brief wait in case the creator is between mkdir and meta write.
    meta_wait=0
    while [ ! -f "$LOCK_DIR/meta" ] && [ "$meta_wait" -lt 2 ]; do
      sleep 0.1 2>/dev/null || sleep 1
      meta_wait=$((meta_wait + 1))
    done
    if [ "$acq_mode" != "restore" ]; then
      echo "nix_timer_hold: another nix_timer_hold operation holds $LOCK_DIR (if stale, run restore --force-recover)" >&2
      exit 4
    fi
    holder_pid=""
    holder_starttime=""
    if [ -f "$LOCK_DIR/meta" ] && [ ! -L "$LOCK_DIR/meta" ]; then
      holder_pid="$(sed -n 's/^pid=//p' "$LOCK_DIR/meta" 2>/dev/null | head -n 1 || true)"
      holder_starttime="$(sed -n 's/^starttime=//p' "$LOCK_DIR/meta" 2>/dev/null | head -n 1 || true)"
    fi
    stale_ok=0
    if [ -n "$holder_pid" ]; then
      if is_holder_live "$holder_pid" "$holder_starttime"; then
        echo "nix_timer_hold: refusing lock reclaim; holder pid=$holder_pid is still live" >&2
        exit 4
      fi
      stale_ok=1
    elif [ "$force_reclaim" -eq 1 ]; then
      stale_ok=1
    fi
    if [ "$stale_ok" -ne 1 ]; then
      echo "nix_timer_hold: another nix_timer_hold operation holds $LOCK_DIR without verifiable stale metadata (use restore --force-recover)" >&2
      exit 4
    fi
    stale_dir="$LOCK_DIR.stale.$$"
    if ! mv "$LOCK_DIR" "$stale_dir" 2>/dev/null; then
      echo "nix_timer_hold: lock reclaim race on $LOCK_DIR; aborting" >&2
      exit 4
    fi
    rm -rf "$stale_dir"
    if ! mkdir "$LOCK_DIR" 2>/dev/null; then
      echo "nix_timer_hold: another nix_timer_hold operation reclaimed $LOCK_DIR" >&2
      exit 4
    fi
  fi
  LOCK_HELD=1
  my_start="$(read_proc_starttime "$$")"
  tmp_meta="$LOCK_DIR/meta.tmp.$$"
  printf 'pid=%s\nowner=%s\nstarttime=%s\n' "$$" "${OWNER_ID:-force-recover}" "$my_start" > "$tmp_meta"
  chmod 0644 "$tmp_meta"
  mv -f "$tmp_meta" "$LOCK_DIR/meta"
}

read_proc_starttime() {
  rp_pid="${1:-}"
  case "$rp_pid" in
    ""|*[!0-9]*) return 0 ;;
  esac
  if [ -r "/proc/$rp_pid/stat" ]; then
    awk '{
      pos = index($0, ") ")
      if (pos == 0) exit 0
      rest = substr($0, pos + 2)
      n = split(rest, f, " ")
      if (n >= 20) print f[20]
    }' "/proc/$rp_pid/stat" 2>/dev/null || true
  fi
}

is_holder_live() {
  ih_pid="${1:-}"
  ih_start="${2:-}"
  case "$ih_pid" in
    ""|0|*[!0-9]*) return 0 ;;
  esac
  if ! kill -0 "$ih_pid" 2>/dev/null && ! ps -p "$ih_pid" >/dev/null 2>&1; then
    return 1
  fi
  if [ -n "$ih_start" ] && [ -r "/proc/$ih_pid/stat" ]; then
    cur_start="$(read_proc_starttime "$ih_pid")"
    if [ -n "$cur_start" ] && [ "$cur_start" != "$ih_start" ]; then
      return 1
    fi
  fi
  return 0
}

check_service_idle_or_settled_failed() {
  svc_load="$(systemctl show -p LoadState --value nixos-upgrade.service)"
  svc_active="$(systemctl show -p ActiveState --value nixos-upgrade.service)"
  svc_sub="$(systemctl show -p SubState --value nixos-upgrade.service)"
  svc_main_pid="$(systemctl show -p MainPID --value nixos-upgrade.service)"
  svc_ctrl_pid="$(systemctl show -p ControlPID --value nixos-upgrade.service)"
  svc_cg="$(systemctl show -p ControlGroup --value nixos-upgrade.service)"
  if [ "$svc_load" != "loaded" ]; then
    echo "nix_timer_hold: refusing quiesce; nixos-upgrade.service LoadState=$svc_load (expected loaded)" >&2
    exit 3
  fi
  case "$svc_main_pid" in
    ""|"0") ;;
    *)
      echo "nix_timer_hold: refusing quiesce; nixos-upgrade.service MainPID=$svc_main_pid" >&2
      exit 3
      ;;
  esac
  case "$svc_ctrl_pid" in
    ""|"0") ;;
    *)
      echo "nix_timer_hold: refusing quiesce; nixos-upgrade.service ControlPID=$svc_ctrl_pid" >&2
      exit 3
      ;;
  esac
  if [ "$svc_active" = "inactive" ] && [ "$svc_sub" = "dead" ]; then
    :
  elif [ "$svc_active" = "failed" ] && [ "$svc_sub" = "failed" ]; then
    if [ -n "$svc_cg" ] && [ -r "/sys/fs/cgroup${svc_cg}/cgroup.procs" ]; then
      cg_pids="$(tr -d '[:space:]' < "/sys/fs/cgroup${svc_cg}/cgroup.procs" || true)"
      if [ -n "$cg_pids" ]; then
        echo "nix_timer_hold: refusing quiesce; failed nixos-upgrade.service still has cgroup PIDs in $svc_cg" >&2
        exit 3
      fi
    fi
  else
    echo "nix_timer_hold: refusing quiesce; nixos-upgrade.service is ActiveState=$svc_active SubState=$svc_sub" >&2
    exit 3
  fi
  jobs_out="$(systemctl list-jobs --no-legend)"
  queued="$(printf '%s\n' "$jobs_out" | grep -E '(^|[[:space:]])nixos-upgrade\.(service|timer)([[:space:]]|$)' || true)"
  if [ -n "$queued" ]; then
    echo "nix_timer_hold: refusing quiesce; queued nixos-upgrade job: $queued" >&2
    exit 3
  fi
}

release_lock() {
  if [ "$LOCK_HELD" -eq 1 ]; then
    rm -rf "$LOCK_DIR" 2>/dev/null || true
    LOCK_HELD=0
  fi
}

restore_timer() {
  rm -f "$DROPIN_FILE" "$OWNER_FILE"
  systemctl daemon-reload
  systemctl start nixos-upgrade.timer
  [ ! -e "$DROPIN_FILE" ] && [ ! -L "$DROPIN_FILE" ] || {
    echo "nix_timer_hold: restore failed; $DROPIN_FILE still present" >&2
    return 1
  }
  [ ! -e "$OWNER_FILE" ] && [ ! -L "$OWNER_FILE" ] || {
    echo "nix_timer_hold: restore failed; $OWNER_FILE still present" >&2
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

cleanup_on_exit() {
  rc="$?"
  rm -f "${TMP_OWNER:-}" "${TMP_FILE:-}"
  if [ "$rc" -ne 0 ] && [ "$WROTE_DROPIN" -eq 1 ]; then
    echo "nix_timer_hold: quiesce failed (rc=$rc); restoring nixos-upgrade.timer" >&2
    restore_timer || echo "nix_timer_hold: CRITICAL: automatic timer restore failed" >&2
  fi
  release_lock
  rmdir "$DROPIN_DIR" 2>/dev/null || true
}
cleanup_on_signal() {
  sig="$1"
  trap - INT TERM HUP EXIT
  rm -f "${TMP_OWNER:-}" "${TMP_FILE:-}"
  if [ "$WROTE_DROPIN" -eq 1 ]; then
    echo "nix_timer_hold: caught $sig during quiesce; restoring nixos-upgrade.timer" >&2
    restore_timer || echo "nix_timer_hold: CRITICAL: automatic timer restore failed" >&2
  fi
  release_lock
  rmdir "$DROPIN_DIR" 2>/dev/null || true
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
    if [ -f "$OWNER_FILE" ] && [ ! -L "$OWNER_FILE" ]; then
      echo "owner=$(cat "$OWNER_FILE")"
    elif [ -e "$OWNER_FILE" ] || [ -L "$OWNER_FILE" ]; then
      echo "owner=invalid"
    else
      echo "owner=absent"
    fi
    systemctl show -p LoadState -p ActiveState -p SubState -p DropInPaths -p TimersCalendar -p NextElapseUSecRealtime -p NextElapseUSecMonotonic nixos-upgrade.timer
    echo "---"
    systemctl show -p LoadState -p ActiveState -p SubState -p MainPID -p ControlPID -p ControlGroup -p Result nixos-upgrade.service
    echo "---"
    jobs_out="$(systemctl list-jobs --no-legend)"
    printf '%s\n' "$jobs_out" | grep -E '(^|[[:space:]])nixos-upgrade\.(service|timer)([[:space:]]|$)' || true
    ;;
  quiesce)
    if [ "$#" -ne 3 ] || [ "${2:-}" != "--owner" ]; then
      usage >&2
      exit 2
    fi
    OWNER_ID="$3"
    validate_owner "$OWNER_ID"

    # Refuse before touching drop-in or lock if an upgrade is active, queued, or has live cgroup PIDs.
    # A settled ActiveState=failed/SubState=failed unit with zero PIDs/jobs is allowed for rollback recovery.
    check_service_idle_or_settled_failed

    acquire_lock quiesce 0
    trap cleanup_on_exit EXIT
    trap 'cleanup_on_signal INT' INT
    trap 'cleanup_on_signal TERM' TERM
    trap 'cleanup_on_signal HUP' HUP

    EXPECTED_DROPIN="$(expected_dropin_for "$OWNER_ID")"
    if [ -e "$DROPIN_FILE" ] || [ -L "$DROPIN_FILE" ] || [ -e "$OWNER_FILE" ] || [ -L "$OWNER_FILE" ]; then
      if [ -f "$OWNER_FILE" ] && [ ! -L "$OWNER_FILE" ]; then
        existing_owner="$(cat "$OWNER_FILE")"
        echo "nix_timer_hold: refusing quiesce; hold already present with owner '$existing_owner' (requested '$OWNER_ID')" >&2
      else
        echo "nix_timer_hold: refusing quiesce; unrecognized existing drop-in or owner file at $DROPIN_DIR" >&2
      fi
      exit 4
    fi

    # Re-check service/jobs inside the lock before writing drop-in.
    check_service_idle_or_settled_failed

    TMP_OWNER="$OWNER_FILE.tmp.$$"
    printf '%s\n' "$OWNER_ID" > "$TMP_OWNER"
    chmod 0644 "$TMP_OWNER"
    mv -f "$TMP_OWNER" "$OWNER_FILE"
    TMP_OWNER=""
    WROTE_DROPIN=1

    TMP_FILE="$DROPIN_FILE.tmp.$$"
    printf '%s\n' "$EXPECTED_DROPIN" > "$TMP_FILE"
    chmod 0644 "$TMP_FILE"
    mv -f "$TMP_FILE" "$DROPIN_FILE"
    TMP_FILE=""
    systemctl daemon-reload
    systemctl stop nixos-upgrade.timer
    verify_dropin_quiesced || {
      echo "nix_timer_hold: post-quiesce verification failed" >&2
      exit 1
    }
    WROTE_DROPIN=0
    trap - INT TERM HUP EXIT
    release_lock
    ;;
  restore)
    FORCE_RECOVER=0
    OWNER_ID=""
    if [ "$#" -eq 2 ] && [ "${2:-}" = "--force-recover" ]; then
      FORCE_RECOVER=1
    elif [ "$#" -eq 3 ] && [ "${2:-}" = "--owner" ]; then
      OWNER_ID="$3"
      validate_owner "$OWNER_ID"
    else
      usage >&2
      exit 2
    fi

    acquire_lock restore "$FORCE_RECOVER"
    trap 'release_lock; rmdir "$DROPIN_DIR" 2>/dev/null || true' EXIT
    trap 'trap - INT TERM HUP EXIT; release_lock; rmdir "$DROPIN_DIR" 2>/dev/null || true; exit 143' INT TERM HUP

    if [ "$FORCE_RECOVER" -eq 0 ]; then
      if [ -f "$OWNER_FILE" ] && [ ! -L "$OWNER_FILE" ]; then
        existing_owner="$(cat "$OWNER_FILE")"
        if [ "$existing_owner" != "$OWNER_ID" ]; then
          echo "nix_timer_hold: refusing restore; hold owned by '$existing_owner' (requested '$OWNER_ID')" >&2
          exit 4
        fi
      elif [ -e "$OWNER_FILE" ] || [ -L "$OWNER_FILE" ]; then
        echo "nix_timer_hold: refusing restore; invalid owner file $OWNER_FILE (use --force-recover)" >&2
        exit 4
      elif [ -e "$DROPIN_FILE" ] || [ -L "$DROPIN_FILE" ]; then
        echo "nix_timer_hold: refusing restore; $DROPIN_FILE exists without owner file (use --force-recover)" >&2
        exit 4
      fi
    fi

    restore_timer
    trap - INT TERM HUP EXIT
    release_lock
    rmdir "$DROPIN_DIR" 2>/dev/null || true
    ;;
  *)
    usage >&2
    exit 2
    ;;
esac
