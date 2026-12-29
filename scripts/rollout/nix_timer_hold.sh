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
# Serialization: ALL quiesce and restore operations (including --force-recover) share
# persistent kernel-backed flock(2) lock files (never unlinked or renamed) so timer
# recovery can NEVER overlap an active rollback switch or another recoverer. Before
# re-enabling the timer, restore also verifies no recorded switch PID/PGID is alive
# and that nixos-upgrade.service has explicit zero PIDs and an absent/unpopulated
# cgroup v2 hierarchy (cgroup.events populated=0 and empty cgroup.procs).
#
# Usage:
#   sudo /bin/sh "$KIT/nix_timer_hold.sh" status
#   sudo /bin/sh "$KIT/nix_timer_hold.sh" quiesce --owner <claim_id> [--lock-file <abs_path>]
#   sudo /bin/sh "$KIT/nix_timer_hold.sh" restore --owner <claim_id> [--lock-file <abs_path>]
#   sudo /bin/sh "$KIT/nix_timer_hold.sh" restore --force-recover [--lock-file <abs_path>]
#   sudo /bin/sh "$KIT/nix_timer_hold.sh" reconcile-pre-go --owner <claim_id>.<attempt_id> [--lock-file <abs_path>]
set -eu

DROPIN_DIR="/run/systemd/system/nixos-upgrade.timer.d"
DROPIN_FILE="$DROPIN_DIR/99-paseo-rollout-hold.conf"
OWNER_FILE="$DROPIN_DIR/.paseo-rollout-hold.owner"
LOCK_PTR_FILE="$DROPIN_DIR/.paseo-rollout-hold.lockpath"
LOCK_FILE_DEFAULT="$DROPIN_DIR/.paseo-rollout-target.lock"
CGROUP_ROOT="/sys/fs/cgroup"

usage() {
  cat <<'EOF'
usage:
  nix_timer_hold.sh status
  nix_timer_hold.sh quiesce --owner <claim_id> [--lock-file <abs_path>]
  nix_timer_hold.sh restore --owner <claim_id> [--lock-file <abs_path>]
  nix_timer_hold.sh restore --force-recover [--lock-file <abs_path>]
  nix_timer_hold.sh reconcile-pre-go --owner <claim_id>.<attempt_id> [--lock-file <abs_path>]

Commands:
  status           Show hold drop-in presence, owner, lock path, nixos-upgrade.timer/service state, and queued jobs.
  quiesce          Rollback-only: acquire kernel flock(s), migrate any settled legacy R6 lock bytes in-place,
                   refuse (exit 3) if nixos-upgrade.service is active, queued, lacks explicit PID/cgroup evidence,
                   or has a populated cgroup; refuse (exit 4) if locked or held by another owner or unrecognized
                   drop-in; write owner file, lock metadata, lock pointer, and 99-paseo-rollout-hold.conf; reload
                   systemd; stop nixos-upgrade.timer; and verify exclusion (auto-restoring on failure so a broken
                   quiesce never strands the hold).
  restore          Acquire the same kernel flock(s) (refuse exit 4 while switch or another recoverer holds
                   them, on launch_pending/indeterminate/corrupt metadata, or while a recorded switch PID/PGID
                   is still alive); refuse (exit 3) if nixos-upgrade.service is active/queued/populated; verify
                   matching --owner (bypass only with --force-recover); remove hold drop-in, metadata, owner file,
                   and lock pointer (leaving lock files persistent); reload systemd; start nixos-upgrade.timer;
                   and verify active schedule.
  reconcile-pre-go Owner-bound recovery for a valid pipe-gated launch_pending record whose launcher wrapper
                   died before publishing running/GO\n: acquires the same kernel flock(s), verifies owner match
                   and dead wrapper PID/starttime, and transitions .meta.json atomically to restorable idle.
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

validate_abs_lock_path() {
  vp="${1:-}"
  case "$vp" in
    /*) ;;
    *)
      echo "nix_timer_hold: lock file must be an absolute path: $vp" >&2
      exit 2
      ;;
  esac
  case "$vp" in
    */|*/../*|*/..|*/./*|*/.)
      echo "nix_timer_hold: invalid lock file path: $vp" >&2
      exit 2
      ;;
  esac
  if [ -L "$vp" ]; then
    echo "nix_timer_hold: lock file must not be a symlink: $vp" >&2
    exit 4
  fi
  if [ -e "$vp" ] && [ ! -f "$vp" ]; then
    echo "nix_timer_hold: lock file must be a regular file: $vp" >&2
    exit 4
  fi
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

flock_fd_nb() {
  fd_num="$1"
  if command -v flock >/dev/null 2>&1; then
    if ! flock -n "$fd_num"; then
      echo "nix_timer_hold: kernel lock busy on fd $fd_num (rollback switch or recoverer active)" >&2
      exit 4
    fi
    return 0
  fi
  python3 -I -B -c '
import fcntl, sys
fd = int(sys.argv[1])
try:
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    sys.stderr.write(f"nix_timer_hold: kernel lock busy on fd {fd} (rollback switch or recoverer active)\n")
    sys.exit(4)
' "$fd_num"
}

TARGET_LOCK=""
CLI_LOCK_FILE=""
EXTRA_LOCK=""
WROTE_DROPIN=0
FD8_OPEN=0
FD9_OPEN=0
FD7_OPEN=0

close_locks() {
  if [ "$FD7_OPEN" -eq 1 ]; then
    exec 7>&- || true
    FD7_OPEN=0
  fi
  if [ "$FD9_OPEN" -eq 1 ]; then
    exec 9>&- || true
    FD9_OPEN=0
  fi
  if [ "$FD8_OPEN" -eq 1 ]; then
    exec 8>&- || true
    FD8_OPEN=0
  fi
}

acquire_kernel_locks() {
  acq_mode="$1"
  force_reclaim="$2"
  mkdir -p -m 0755 "$DROPIN_DIR"
  validate_abs_lock_path "$LOCK_FILE_DEFAULT"
  exec 8>>"$LOCK_FILE_DEFAULT"
  FD8_OPEN=1
  flock_fd_nb 8

  ptr_lock=""
  if [ "$acq_mode" = "restore" ]; then
    if [ -L "$LOCK_PTR_FILE" ]; then
      if [ "$force_reclaim" -ne 1 ]; then
        echo "nix_timer_hold: invalid symlink lock pointer $LOCK_PTR_FILE (use --force-recover)" >&2
        exit 4
      fi
    elif [ -f "$LOCK_PTR_FILE" ]; then
      ptr_lock="$(tr -d '\r\n' < "$LOCK_PTR_FILE")"
      if [ -n "$ptr_lock" ]; then
        validate_abs_lock_path "$ptr_lock"
      fi
    fi
  fi

  if [ "$acq_mode" = "quiesce" ]; then
    if [ -n "$CLI_LOCK_FILE" ]; then
      validate_abs_lock_path "$CLI_LOCK_FILE"
      TARGET_LOCK="$CLI_LOCK_FILE"
    else
      TARGET_LOCK="$LOCK_FILE_DEFAULT"
    fi
  else
    if [ -n "$ptr_lock" ] && [ -n "$CLI_LOCK_FILE" ] && [ "$ptr_lock" != "$CLI_LOCK_FILE" ]; then
      if [ "$force_reclaim" -ne 1 ]; then
        echo "nix_timer_hold: refusing restore; lock pointer '$ptr_lock' != --lock-file '$CLI_LOCK_FILE'" >&2
        exit 4
      fi
      TARGET_LOCK="$ptr_lock"
      EXTRA_LOCK="$CLI_LOCK_FILE"
    elif [ -n "$ptr_lock" ]; then
      TARGET_LOCK="$ptr_lock"
    elif [ -n "$CLI_LOCK_FILE" ]; then
      if [ "$force_reclaim" -eq 0 ] && { [ -e "$DROPIN_FILE" ] || [ -L "$DROPIN_FILE" ]; }; then
        echo "nix_timer_hold: refusing restore; hold exists without lock pointer $LOCK_PTR_FILE (use --force-recover)" >&2
        exit 4
      fi
      validate_abs_lock_path "$CLI_LOCK_FILE"
      TARGET_LOCK="$CLI_LOCK_FILE"
    else
      if [ "$force_reclaim" -eq 0 ] && { [ -e "$DROPIN_FILE" ] || [ -L "$DROPIN_FILE" ]; }; then
        echo "nix_timer_hold: refusing restore; hold exists without lock pointer $LOCK_PTR_FILE (use --force-recover)" >&2
        exit 4
      fi
      TARGET_LOCK="$LOCK_FILE_DEFAULT"
    fi
  fi

  if [ "$TARGET_LOCK" != "$LOCK_FILE_DEFAULT" ]; then
    validate_abs_lock_path "$TARGET_LOCK"
    if [ "$acq_mode" = "restore" ] && [ ! -e "$TARGET_LOCK" ] && [ "$force_reclaim" -eq 0 ]; then
      echo "nix_timer_hold: refusing restore; recorded target lock $TARGET_LOCK is missing (use --force-recover)" >&2
      exit 4
    fi
    if [ -e "$TARGET_LOCK" ] || [ "$acq_mode" = "quiesce" ]; then
      target_parent="$(dirname "$TARGET_LOCK")"
      if [ ! -d "$target_parent" ]; then
        echo "nix_timer_hold: lock file parent directory missing: $target_parent" >&2
        exit 4
      fi
      exec 9>>"$TARGET_LOCK"
      FD9_OPEN=1
      flock_fd_nb 9
    fi
  fi

  if [ -n "$EXTRA_LOCK" ] && [ "$EXTRA_LOCK" != "$LOCK_FILE_DEFAULT" ] && [ "$EXTRA_LOCK" != "$TARGET_LOCK" ]; then
    validate_abs_lock_path "$EXTRA_LOCK"
    if [ -e "$EXTRA_LOCK" ]; then
      exec 7>>"$EXTRA_LOCK"
      FD7_OPEN=1
      flock_fd_nb 7
    fi
  fi
}

write_quiesce_meta() {
  lp_path="$1"
  owner_id="$2"
  meta_path="${lp_path}.meta.json"
  python3 -I -B -c '
import errno, json, os, pathlib, stat, sys, tempfile

lock_path = pathlib.Path(sys.argv[1])
meta_path = pathlib.Path(sys.argv[2])
owner_id = sys.argv[3]

if meta_path.is_symlink():
    sys.stderr.write(f"nix_timer_hold: refusing quiesce; metadata path is a symlink: {meta_path}\n")
    sys.exit(4)
if meta_path.exists() and not meta_path.is_file():
    sys.stderr.write(f"nix_timer_hold: refusing quiesce; metadata path is not a regular file: {meta_path}\n")
    sys.exit(4)

payload = {
    "schema": 1,
    "owner": owner_id,
    "switch_state": "quiesced",
    "switch_active": False,
    "switch_pid": None,
    "switch_pgid": None,
    "switch_starttime": None,
}
raw = (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8")
parent = meta_path.parent
fd, tmp_name = tempfile.mkstemp(prefix=f".{meta_path.name}.", suffix=".tmp", dir=str(parent))
tmp_path = pathlib.Path(tmp_name)
try:
    os.fchmod(fd, 0o600)
    if os.geteuid() == 0:
        try:
            lst = os.lstat(lock_path)
            if stat.S_ISREG(lst.st_mode):
                os.fchown(fd, lst.st_uid, lst.st_gid)
        except OSError:
            pass
    with os.fdopen(fd, "wb") as fh:
        fh.write(raw)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp_path, meta_path)
    try:
        dfd = os.open(str(parent), os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.EBADF, errno.EROFS):
            raise
except BaseException:
    try:
        tmp_path.unlink()
    except OSError:
        pass
    raise
' "$lp_path" "$meta_path" "$owner_id"
}

migrate_legacy_lock_record() {
  lp_path="$1"
  publish_settled_meta="${2:-0}"
  expected_owner="${3:-}"
  force_recover="${4:-0}"
  if [ -z "$lp_path" ]; then
    return 0
  fi
  python3 -I -B -c '
import errno, json, os, pathlib, stat, sys, tempfile

lock_path = pathlib.Path(sys.argv[1])
publish_settled_meta = sys.argv[2] == "1"
expected_owner = sys.argv[3]
force_recover = sys.argv[4] == "1"
meta_path = pathlib.Path(f"{lock_path}.meta.json")

if meta_path.is_symlink():
    sys.stderr.write(f"nix_timer_hold: refusing action; metadata path is a symlink: {meta_path}\n")
    sys.exit(4)
if lock_path.is_symlink():
    sys.stderr.write(f"nix_timer_hold: refusing action; lock path is a symlink: {lock_path}\n")
    sys.exit(4)
if not lock_path.exists():
    sys.exit(0)
if not lock_path.is_file():
    sys.stderr.write(f"nix_timer_hold: refusing action; lock path is not a regular file: {lock_path}\n")
    sys.exit(4)
try:
    raw = lock_path.read_text(encoding="utf-8")
except OSError as exc:
    sys.stderr.write(f"nix_timer_hold: refusing action; cannot read lock file {lock_path}: {exc}\n")
    sys.exit(4)
if not raw.strip():
    sys.exit(0)

try:
    data = json.loads(raw)
except Exception as exc:
    sys.stderr.write(f"nix_timer_hold: refusing action; corrupt lock record in {lock_path}: {exc}\n")
    sys.exit(4)
if not isinstance(data, dict):
    sys.stderr.write(f"nix_timer_hold: refusing action; lock record in {lock_path} is not a JSON object\n")
    sys.exit(4)

def read_proc_starttime(pid):
    stat_path = pathlib.Path(f"/proc/{pid}/stat")
    try:
        txt = stat_path.read_text(encoding="utf-8")
    except OSError:
        return None
    pos = txt.rfind(") ")
    if pos == -1:
        return None
    fields = txt[pos + 2:].split()
    return fields[19] if len(fields) >= 20 else None

def pid_alive(pid, expected_start):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    if isinstance(expected_start, str) and expected_start.strip():
        cur = read_proc_starttime(pid)
        if cur is not None and cur != expected_start.strip():
            return False
    return True

def pgid_has_live_members(pgid):
    proc_root = pathlib.Path("/proc")
    if proc_root.is_dir():
        target = str(pgid)
        for entry in proc_root.iterdir():
            if not entry.name.isdigit():
                continue
            try:
                txt = (entry / "stat").read_text(encoding="utf-8")
            except OSError:
                continue
            pos = txt.rfind(") ")
            if pos == -1:
                continue
            fields = txt[pos + 2:].split()
            if len(fields) >= 3 and fields[0] != "Z":
                if fields[2] == target or (len(fields) >= 4 and fields[3] == target):
                    return True
        return False
    try:
        os.kill(-pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True

sw_active = data.get("switch_active")
if type(sw_active) is not bool:
    sys.stderr.write(f"nix_timer_hold: refusing action; invalid switch_active={sw_active!r} in {lock_path}\n")
    sys.exit(4)

sw_pid = data.get("switch_pid")
sw_pgid = data.get("switch_pgid")
sw_start = data.get("switch_starttime")
has_pid = type(sw_pid) is int and sw_pid > 0
has_pgid = type(sw_pgid) is int and sw_pgid > 0

if sw_pid is not None and not has_pid:
    sys.stderr.write(f"nix_timer_hold: refusing action; invalid switch_pid={sw_pid!r} in {lock_path}\n")
    sys.exit(4)
if sw_pgid is not None and not has_pgid:
    sys.stderr.write(f"nix_timer_hold: refusing action; invalid switch_pgid={sw_pgid!r} in {lock_path}\n")
    sys.exit(4)

if "switch_state" in data:
    sw_state = data.get("switch_state")
    if sw_state == "launch_pending":
        sys.stderr.write(f"nix_timer_hold: refusing action; indeterminate launch_pending in {lock_path}\n")
        sys.exit(4)
    if sw_state not in ("quiesced", "idle", "running", "descendants_survived"):
        sys.stderr.write(f"nix_timer_hold: refusing action; invalid switch_state={sw_state!r} in {lock_path}\n")
        sys.exit(4)
    if (sw_state in ("running", "descendants_survived") or sw_active is True) and not (has_pid and has_pgid):
        sys.stderr.write(f"nix_timer_hold: refusing action; active lock record missing PID/PGID in {lock_path}\n")
        sys.exit(4)
elif sw_active is True:
    if not (has_pid and has_pgid):
        sys.stderr.write(
            f"nix_timer_hold: refusing action; ambiguous legacy lock record (switch_active=true without PID/PGID) in {lock_path}\n"
        )
        sys.exit(4)

rec_owner = data.get("owner")
rec_claim = data.get("claim_id")
rec_attempt = data.get("attempt_id")
if publish_settled_meta and (not force_recover) and expected_owner:
    if isinstance(rec_owner, str) and rec_owner.strip() and rec_owner.strip() != expected_owner:
        sys.stderr.write(
            f"nix_timer_hold: refusing restore; legacy lock owner {rec_owner!r} does not match --owner {expected_owner!r}\n"
        )
        sys.exit(4)
    if (
        isinstance(rec_claim, str)
        and rec_claim.strip()
        and isinstance(rec_attempt, str)
        and rec_attempt.strip()
        and f"{rec_claim.strip()}.{rec_attempt.strip()}" != expected_owner
    ):
        sys.stderr.write(
            f"nix_timer_hold: refusing restore; legacy lock claim/attempt does not match --owner {expected_owner!r}\n"
        )
        sys.exit(4)

if has_pid and pid_alive(sw_pid, sw_start):
    sys.stderr.write(f"nix_timer_hold: refusing action; switch_pid={sw_pid} in {lock_path} is still alive\n")
    sys.exit(4)
if has_pgid and pgid_has_live_members(sw_pgid):
    sys.stderr.write(
        f"nix_timer_hold: refusing action; switch process group/session pgid={sw_pgid} in {lock_path} still has live members\n"
    )
    sys.exit(4)

# M3: publish durable settled companion metadata BEFORE clearing legacy bytes on restore.
if publish_settled_meta and not meta_path.exists():
    if expected_owner:
        meta_owner = expected_owner
    elif isinstance(rec_owner, str) and rec_owner.strip():
        meta_owner = rec_owner.strip()
    elif isinstance(rec_claim, str) and rec_claim.strip() and isinstance(rec_attempt, str) and rec_attempt.strip():
        meta_owner = f"{rec_claim.strip()}.{rec_attempt.strip()}"
    else:
        meta_owner = "force-recover"
    settled_meta = {
        "schema": 1,
        "owner": meta_owner,
        "migrated_from_legacy_lock": True,
        "switch_state": "idle",
        "switch_active": False,
        "switch_pid": sw_pid if has_pid else None,
        "switch_pgid": sw_pgid if has_pgid else None,
        "switch_starttime": sw_start.strip() if isinstance(sw_start, str) and sw_start.strip() else None,
    }
    raw_meta = (json.dumps(settled_meta, sort_keys=True) + "\n").encode("utf-8")
    parent = meta_path.parent
    mfd, tmp_name = tempfile.mkstemp(prefix=f".{meta_path.name}.", suffix=".tmp", dir=str(parent))
    tmp_path = pathlib.Path(tmp_name)
    try:
        os.fchmod(mfd, 0o600)
        if os.geteuid() == 0:
            try:
                lst = os.lstat(lock_path)
                if stat.S_ISREG(lst.st_mode):
                    os.fchown(mfd, lst.st_uid, lst.st_gid)
            except OSError:
                pass
        with os.fdopen(mfd, "wb") as fh:
            fh.write(raw_meta)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, meta_path)
        try:
            dfd = os.open(str(parent), os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError as exc:
            if exc.errno not in (errno.EINVAL, errno.EBADF, errno.EROFS):
                raise
    except BaseException:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise

# Record is proven settled; truncate the persistent lock inode in-place (never unlink/rename).
flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
fd = os.open(str(lock_path), flags)
try:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        sys.stderr.write(f"nix_timer_hold: refusing action; lock path is not regular during migration: {lock_path}\n")
        sys.exit(4)
    os.ftruncate(fd, 0)
    os.fsync(fd)
finally:
    os.close(fd)
' "$lp_path" "$publish_settled_meta" "$expected_owner" "$force_recover"
}

reconcile_pre_go_meta() {
  lp_path="$1"
  owner_id="$2"
  meta_path="${lp_path}.meta.json"
  python3 -I -B -c '
import errno, json, os, pathlib, stat, sys, tempfile

lock_path = pathlib.Path(sys.argv[1])
meta_path = pathlib.Path(sys.argv[2])
owner_id = sys.argv[3]

if meta_path.is_symlink():
    sys.stderr.write(f"nix_timer_hold: refusing reconcile-pre-go; metadata path is a symlink: {meta_path}\n")
    sys.exit(4)
if not meta_path.exists() or not meta_path.is_file():
    sys.stderr.write(f"nix_timer_hold: refusing reconcile-pre-go; missing regular metadata file: {meta_path}\n")
    sys.exit(4)
try:
    raw = meta_path.read_text(encoding="utf-8")
except OSError as exc:
    sys.stderr.write(f"nix_timer_hold: refusing reconcile-pre-go; cannot read {meta_path}: {exc}\n")
    sys.exit(4)
if not raw.strip():
    sys.stderr.write(f"nix_timer_hold: refusing reconcile-pre-go; empty metadata file: {meta_path}\n")
    sys.exit(4)
try:
    data = json.loads(raw)
except Exception as exc:
    sys.stderr.write(f"nix_timer_hold: refusing reconcile-pre-go; corrupt metadata in {meta_path}: {exc}\n")
    sys.exit(4)
if not isinstance(data, dict):
    sys.stderr.write(f"nix_timer_hold: refusing reconcile-pre-go; metadata in {meta_path} is not a JSON object\n")
    sys.exit(4)

schema_val = data.get("schema")
if schema_val != 1:
    sys.stderr.write(f"nix_timer_hold: refusing reconcile-pre-go; invalid schema={schema_val!r}\n")
    sys.exit(4)
sw_state = data.get("switch_state")
if sw_state != "launch_pending":
    sys.stderr.write(
        f"nix_timer_hold: refusing reconcile-pre-go; switch_state={sw_state!r} != launch_pending\n"
    )
    sys.exit(4)
sw_active = data.get("switch_active")
if sw_active is not True:
    sys.stderr.write(
        f"nix_timer_hold: refusing reconcile-pre-go; switch_active={sw_active!r} != true\n"
    )
    sys.exit(4)
launch_mode = data.get("launch_mode")
if launch_mode != "pipe_gated":
    sys.stderr.write(
        f"nix_timer_hold: refusing reconcile-pre-go; launch_mode={launch_mode!r} != pipe_gated\n"
    )
    sys.exit(4)
launch_id = data.get("launch_id")
if not isinstance(launch_id, str) or not launch_id.strip():
    sys.stderr.write("nix_timer_hold: refusing reconcile-pre-go; missing non-empty launch_id\n")
    sys.exit(4)
if data.get("switch_pid") is not None or data.get("switch_pgid") is not None:
    sys.stderr.write("nix_timer_hold: refusing reconcile-pre-go; switch_pid/switch_pgid must be null in pre-GO record\n")
    sys.exit(4)

claim_id = data.get("claim_id")
attempt_id = data.get("attempt_id")
rec_owner = data.get("owner")
if (
    not isinstance(claim_id, str)
    or not isinstance(attempt_id, str)
    or rec_owner != owner_id
    or f"{claim_id}.{attempt_id}" != owner_id
):
    sys.stderr.write(
        f"nix_timer_hold: refusing reconcile-pre-go; metadata owner {rec_owner!r} does not match --owner {owner_id!r}\n"
    )
    sys.exit(4)

wrapper_pid = data.get("wrapper_pid")
wrapper_start = data.get("wrapper_starttime")
if type(wrapper_pid) is not int or wrapper_pid <= 0:
    sys.stderr.write(f"nix_timer_hold: refusing reconcile-pre-go; invalid wrapper_pid={wrapper_pid!r}\n")
    sys.exit(4)
if pathlib.Path("/proc").is_dir() and (not isinstance(wrapper_start, str) or not wrapper_start.strip()):
    sys.stderr.write(
        "nix_timer_hold: refusing reconcile-pre-go; missing wrapper_starttime on /proc host (ambiguous PID reuse)\n"
    )
    sys.exit(4)

def read_proc_starttime(pid):
    try:
        txt = pathlib.Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    except OSError:
        return None
    pos = txt.rfind(") ")
    if pos == -1:
        return None
    fields = txt[pos + 2:].split()
    return fields[19] if len(fields) >= 20 else None

def pid_alive(pid, expected_start):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    if isinstance(expected_start, str) and expected_start.strip():
        cur = read_proc_starttime(pid)
        if cur is not None and cur != expected_start.strip():
            return False
    return True

if pid_alive(wrapper_pid, wrapper_start):
    sys.stderr.write(
        f"nix_timer_hold: refusing reconcile-pre-go; launcher wrapper_pid={wrapper_pid} is still alive\n"
    )
    sys.exit(4)

reconciled = {
    "schema": 1,
    "owner": owner_id,
    "claim_id": claim_id,
    "attempt_id": attempt_id,
    "launch_id": launch_id.strip(),
    "launch_mode": "pipe_gated",
    "reconciled_from": "launch_pending",
    "reconciled_dead_wrapper_pid": wrapper_pid,
    "switch_state": "idle",
    "switch_active": False,
    "switch_pid": None,
    "switch_pgid": None,
    "switch_starttime": None,
}
raw_out = (json.dumps(reconciled, sort_keys=True) + "\n").encode("utf-8")
parent = meta_path.parent
fd, tmp_name = tempfile.mkstemp(prefix=f".{meta_path.name}.", suffix=".tmp", dir=str(parent))
tmp_path = pathlib.Path(tmp_name)
try:
    os.fchmod(fd, 0o600)
    if os.geteuid() == 0:
        try:
            lst = os.lstat(lock_path)
            if stat.S_ISREG(lst.st_mode):
                os.fchown(fd, lst.st_uid, lst.st_gid)
        except OSError:
            pass
    with os.fdopen(fd, "wb") as fh:
        fh.write(raw_out)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp_path, meta_path)
    try:
        dfd = os.open(str(parent), os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.EBADF, errno.EROFS):
            raise
except BaseException:
    try:
        tmp_path.unlink()
    except OSError:
        pass
    raise
print(f"nix_timer_hold: reconciled pre-GO launch_pending for owner={owner_id} (dead wrapper_pid={wrapper_pid})")
' "$lp_path" "$meta_path" "$owner_id"
}

check_no_live_activation_process() {
  lp_path="$1"
  hold_present="${2:-0}"
  if [ -z "$lp_path" ]; then
    return 0
  fi
  python3 -I -B -c '
import json, os, pathlib, stat, sys

lock_path = pathlib.Path(sys.argv[1])
hold_present = sys.argv[2] == "1"
meta_path = pathlib.Path(f"{lock_path}.meta.json")

def read_proc_starttime(pid):
    stat_path = pathlib.Path(f"/proc/{pid}/stat")
    try:
        txt = stat_path.read_text(encoding="utf-8")
    except OSError:
        return None
    pos = txt.rfind(") ")
    if pos == -1:
        return None
    fields = txt[pos + 2:].split()
    return fields[19] if len(fields) >= 20 else None

def pid_alive(pid, expected_start):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    if isinstance(expected_start, str) and expected_start.strip():
        cur = read_proc_starttime(pid)
        if cur is not None and cur != expected_start.strip():
            return False
    return True

def pgid_has_live_members(pgid):
    proc_root = pathlib.Path("/proc")
    if proc_root.is_dir():
        target = str(pgid)
        for entry in proc_root.iterdir():
            if not entry.name.isdigit():
                continue
            try:
                txt = (entry / "stat").read_text(encoding="utf-8")
            except OSError:
                continue
            pos = txt.rfind(") ")
            if pos == -1:
                continue
            fields = txt[pos + 2:].split()
            if len(fields) >= 3 and fields[0] != "Z":
                if fields[2] == target or (len(fields) >= 4 and fields[3] == target):
                    return True
        return False
    try:
        os.kill(-pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True

def validate_meta_obj(raw, source_path):
    if not raw.strip():
        sys.stderr.write(f"nix_timer_hold: refusing restore; empty indeterminate lock metadata in {source_path}\n")
        sys.exit(4)
    try:
        data = json.loads(raw)
    except Exception as exc:
        sys.stderr.write(f"nix_timer_hold: refusing restore; corrupt lock metadata in {source_path}: {exc}\n")
        sys.exit(4)
    if not isinstance(data, dict):
        sys.stderr.write(f"nix_timer_hold: refusing restore; lock metadata in {source_path} is not a JSON object\n")
        sys.exit(4)

    sw_state = data.get("switch_state")
    if sw_state == "launch_pending":
        sys.stderr.write(f"nix_timer_hold: refusing restore; indeterminate launch_pending metadata in {source_path}\n")
        sys.exit(4)
    if sw_state not in ("quiesced", "idle", "running", "descendants_survived"):
        sys.stderr.write(
            f"nix_timer_hold: refusing restore; missing or invalid switch_state={sw_state!r} in {source_path}\n"
        )
        sys.exit(4)

    sw_active = data.get("switch_active")
    if type(sw_active) is not bool:
        sys.stderr.write(
            f"nix_timer_hold: refusing restore; invalid switch_active={sw_active!r} in {source_path}\n"
        )
        sys.exit(4)

    sw_pid = data.get("switch_pid")
    sw_pgid = data.get("switch_pgid")
    sw_start = data.get("switch_starttime")
    has_pid = type(sw_pid) is int and sw_pid > 0
    has_pgid = type(sw_pgid) is int and sw_pgid > 0

    if sw_pid is not None and not has_pid:
        sys.stderr.write(f"nix_timer_hold: refusing restore; invalid switch_pid={sw_pid!r} in {source_path}\n")
        sys.exit(4)
    if sw_pgid is not None and not has_pgid:
        sys.stderr.write(f"nix_timer_hold: refusing restore; invalid switch_pgid={sw_pgid!r} in {source_path}\n")
        sys.exit(4)

    if sw_state in ("running", "descendants_survived") or sw_active is True:
        if not (has_pid and has_pgid):
            sys.stderr.write(
                f"nix_timer_hold: refusing restore; switch_state={sw_state!r}/switch_active={sw_active!r} "
                f"without verifiable switch_pid and switch_pgid in {source_path}\n"
            )
            sys.exit(4)
        if pid_alive(sw_pid, sw_start):
            sys.stderr.write(f"nix_timer_hold: refusing restore; switch_pid={sw_pid} is still alive\n")
            sys.exit(4)
        if pgid_has_live_members(sw_pgid):
            sys.stderr.write(
                f"nix_timer_hold: refusing restore; switch process group/session pgid={sw_pgid} still has live members\n"
            )
            sys.exit(4)
    else:
        if sw_active is True:
            sys.stderr.write(
                f"nix_timer_hold: refusing restore; inconsistent switch_state={sw_state!r} with switch_active=true\n"
            )
            sys.exit(4)
        if has_pid and pid_alive(sw_pid, sw_start):
            sys.stderr.write(f"nix_timer_hold: refusing restore; switch_pid={sw_pid} is still alive\n")
            sys.exit(4)
        if has_pgid and pgid_has_live_members(sw_pgid):
            sys.stderr.write(
                f"nix_timer_hold: refusing restore; switch process group/session pgid={sw_pgid} still has live members\n"
            )
            sys.exit(4)

if meta_path.is_symlink():
    sys.stderr.write(f"nix_timer_hold: refusing restore; metadata path is a symlink: {meta_path}\n")
    sys.exit(4)
if meta_path.exists():
    if not meta_path.is_file():
        sys.stderr.write(f"nix_timer_hold: refusing restore; metadata path is not a regular file: {meta_path}\n")
        sys.exit(4)
    try:
        meta_raw = meta_path.read_text(encoding="utf-8")
    except OSError as exc:
        sys.stderr.write(f"nix_timer_hold: refusing restore; cannot read lock metadata {meta_path}: {exc}\n")
        sys.exit(4)
    validate_meta_obj(meta_raw, meta_path)
elif hold_present:
    sys.stderr.write(
        f"nix_timer_hold: refusing restore; indeterminate: hold exists without activation metadata {meta_path}\n"
    )
    sys.exit(4)
' "$lp_path" "$hold_present"
}

check_service_idle_or_settled_failed() {
  if ! svc_out="$(systemctl show -p LoadState -p ActiveState -p SubState -p MainPID -p ControlPID -p ControlGroup nixos-upgrade.service)"; then
    echo "nix_timer_hold: refusing action; systemctl show nixos-upgrade.service failed" >&2
    exit 3
  fi
  if ! jobs_out="$(systemctl list-jobs --no-legend)"; then
    echo "nix_timer_hold: refusing action; systemctl list-jobs failed" >&2
    exit 3
  fi
  python3 -I -B -c '
import errno, os, pathlib, re, sys

svc_out = sys.argv[1]
jobs_out = sys.argv[2]
cg_root = pathlib.Path(sys.argv[3])

kv = {}
for line in svc_out.splitlines():
    if not line.strip():
        continue
    if "=" not in line:
        sys.stderr.write(f"nix_timer_hold: malformed systemctl show line: {line!r}\n")
        sys.exit(3)
    k, v = line.split("=", 1)
    key = k.strip()
    if not key or key in kv:
        sys.stderr.write(f"nix_timer_hold: invalid or duplicate systemctl key: {line!r}\n")
        sys.exit(3)
    kv[key] = v.strip()

required = ("LoadState", "ActiveState", "SubState", "MainPID", "ControlPID", "ControlGroup")
missing = [k for k in required if k not in kv]
if missing:
    sys.stderr.write(f"nix_timer_hold: nixos-upgrade.service missing required properties {missing!r}\n")
    sys.exit(3)

if kv["LoadState"] != "loaded":
    val = kv["LoadState"]
    sys.stderr.write(f"nix_timer_hold: nixos-upgrade.service LoadState={val!r} (expected loaded)\n")
    sys.exit(3)
if kv["MainPID"] != "0" or kv["ControlPID"] != "0":
    mp = kv["MainPID"]
    cp = kv["ControlPID"]
    sys.stderr.write(
        f"nix_timer_hold: nixos-upgrade.service has non-zero or invalid PIDs "
        f"MainPID={mp!r}, ControlPID={cp!r}\n"
    )
    sys.exit(3)

state = (kv["ActiveState"], kv["SubState"])
if state not in (("inactive", "dead"), ("failed", "failed")):
    sys.stderr.write(f"nix_timer_hold: nixos-upgrade.service is ActiveState={state[0]!r} SubState={state[1]!r}\n")
    sys.exit(3)

cg = kv["ControlGroup"]
if state == ("failed", "failed") or cg != "":
    rel = (cg or "/system.slice/nixos-upgrade.service").lstrip("/")
    if not cg_root.is_dir() or not os.access(cg_root, os.R_OK | os.X_OK):
        sys.stderr.write(f"nix_timer_hold: cgroup root {cg_root} inaccessible\n")
        sys.exit(3)
    cg_dir = cg_root / rel
    try:
        os.lstat(cg_dir)
    except OSError as exc:
        if exc.errno == errno.ENOENT and os.access(cg_dir.parent, os.R_OK | os.X_OK):
            cg_dir = None
        else:
            sys.stderr.write(f"nix_timer_hold: cannot stat cgroup {cg_dir}: {exc}\n")
            sys.exit(3)
    if cg_dir is not None:
        ev_path = cg_dir / "cgroup.events"
        try:
            ev_txt = ev_path.read_text(encoding="utf-8")
        except OSError as exc:
            sys.stderr.write(f"nix_timer_hold: cannot read {ev_path}: {exc}\n")
            sys.exit(3)
        pop_vals = []
        for el in ev_txt.splitlines():
            parts = el.split()
            if len(parts) == 2 and parts[0] == "populated":
                pop_vals.append(parts[1])
        if len(pop_vals) != 1 or pop_vals[0] != "0":
            sys.stderr.write(f"nix_timer_hold: cgroup {cg_dir} cgroup.events populated={pop_vals!r}\n")
            sys.exit(3)
        procs_path = cg_dir / "cgroup.procs"
        try:
            procs_txt = procs_path.read_text(encoding="utf-8")
        except OSError as exc:
            sys.stderr.write(f"nix_timer_hold: cannot read {procs_path}: {exc}\n")
            sys.exit(3)
        if procs_txt.strip():
            sys.stderr.write(f"nix_timer_hold: cgroup {cg_dir} has live cgroup.procs entries\n")
            sys.exit(3)

for line in jobs_out.splitlines():
    text = line.strip()
    if not text:
        continue
    if not re.match(r"^\d+\s+\S+\s+\S+\s+\S+$", text):
        sys.stderr.write(f"nix_timer_hold: unparseable systemctl list-jobs line: {text!r}\n")
        sys.exit(3)
    unit = text.split()[1]
    if unit in ("nixos-upgrade.service", "nixos-upgrade.timer"):
        sys.stderr.write(f"nix_timer_hold: queued nixos-upgrade job: {text!r}\n")
        sys.exit(3)
' "$svc_out" "$jobs_out" "$CGROUP_ROOT"
}

restore_timer() {
  rm -f "$DROPIN_FILE" "$OWNER_FILE" "$LOCK_PTR_FILE"
  if [ -n "$TARGET_LOCK" ]; then
    rm -f "${TARGET_LOCK}.meta.json"
  fi
  if [ -n "$EXTRA_LOCK" ]; then
    rm -f "${EXTRA_LOCK}.meta.json"
  fi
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
  [ ! -e "$LOCK_PTR_FILE" ] && [ ! -L "$LOCK_PTR_FILE" ] || {
    echo "nix_timer_hold: restore failed; $LOCK_PTR_FILE still present" >&2
    return 1
  }
  if [ -n "$TARGET_LOCK" ]; then
    [ ! -e "${TARGET_LOCK}.meta.json" ] && [ ! -L "${TARGET_LOCK}.meta.json" ] || {
      echo "nix_timer_hold: restore failed; ${TARGET_LOCK}.meta.json still present" >&2
      return 1
    }
  fi
  if [ -n "$EXTRA_LOCK" ]; then
    [ ! -e "${EXTRA_LOCK}.meta.json" ] && [ ! -L "${EXTRA_LOCK}.meta.json" ] || {
      echo "nix_timer_hold: restore failed; ${EXTRA_LOCK}.meta.json still present" >&2
      return 1
    }
  fi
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
  rm -f "${TMP_OWNER:-}" "${TMP_PTR:-}" "${TMP_FILE:-}"
  if [ "$rc" -ne 0 ] && [ "$WROTE_DROPIN" -eq 1 ]; then
    echo "nix_timer_hold: quiesce failed (rc=$rc); restoring nixos-upgrade.timer" >&2
    restore_timer || echo "nix_timer_hold: CRITICAL: automatic timer restore failed" >&2
  fi
  close_locks
}

cleanup_on_signal() {
  sig="$1"
  trap - INT TERM HUP EXIT
  rm -f "${TMP_OWNER:-}" "${TMP_PTR:-}" "${TMP_FILE:-}"
  if [ "$WROTE_DROPIN" -eq 1 ]; then
    echo "nix_timer_hold: caught $sig during quiesce; restoring nixos-upgrade.timer" >&2
    restore_timer || echo "nix_timer_hold: CRITICAL: automatic timer restore failed" >&2
  fi
  close_locks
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
    if [ -f "$LOCK_PTR_FILE" ] && [ ! -L "$LOCK_PTR_FILE" ]; then
      echo "lockpath=$(cat "$LOCK_PTR_FILE")"
    elif [ -e "$LOCK_PTR_FILE" ] || [ -L "$LOCK_PTR_FILE" ]; then
      echo "lockpath=invalid"
    else
      echo "lockpath=absent"
    fi
    systemctl show -p LoadState -p ActiveState -p SubState -p DropInPaths -p TimersCalendar -p NextElapseUSecRealtime -p NextElapseUSecMonotonic nixos-upgrade.timer
    echo "---"
    systemctl show -p LoadState -p ActiveState -p SubState -p MainPID -p ControlPID -p ControlGroup -p Result nixos-upgrade.service
    echo "---"
    jobs_out="$(systemctl list-jobs --no-legend)"
    printf '%s\n' "$jobs_out" | grep -E '(^|[[:space:]])nixos-upgrade\.(service|timer)([[:space:]]|$)' || true
    ;;
  quiesce)
    shift
    OWNER_ID=""
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --owner)
          [ "$#" -ge 2 ] || { usage >&2; exit 2; }
          OWNER_ID="$2"
          shift 2
          ;;
        --lock-file)
          [ "$#" -ge 2 ] || { usage >&2; exit 2; }
          CLI_LOCK_FILE="$2"
          shift 2
          ;;
        *)
          usage >&2
          exit 2
          ;;
      esac
    done
    validate_owner "$OWNER_ID"

    # Refuse before touching drop-in or lock if an upgrade is active, queued, or lacks settled cgroup evidence.
    check_service_idle_or_settled_failed

    acquire_kernel_locks quiesce 0
    trap cleanup_on_exit EXIT
    trap 'cleanup_on_signal INT' INT
    trap 'cleanup_on_signal TERM' TERM
    trap 'cleanup_on_signal HUP' HUP

    EXPECTED_DROPIN="$(expected_dropin_for "$OWNER_ID")"
    if [ -e "$DROPIN_FILE" ] || [ -L "$DROPIN_FILE" ] || [ -e "$OWNER_FILE" ] || [ -L "$OWNER_FILE" ] || [ -e "$LOCK_PTR_FILE" ] || [ -L "$LOCK_PTR_FILE" ]; then
      if [ -f "$OWNER_FILE" ] && [ ! -L "$OWNER_FILE" ]; then
        existing_owner="$(cat "$OWNER_FILE")"
        echo "nix_timer_hold: refusing quiesce; hold already present with owner '$existing_owner' (requested '$OWNER_ID')" >&2
      else
        echo "nix_timer_hold: refusing quiesce; unrecognized existing drop-in, owner, or lock pointer at $DROPIN_DIR" >&2
      fi
      exit 4
    fi

    # M3: validate and migrate any settled legacy R6 lock bytes in-place before writing a new hold.
    migrate_legacy_lock_record "$TARGET_LOCK" "0" "" "0"
    check_no_live_activation_process "$TARGET_LOCK" "0"

    # Re-check service/cgroup/jobs inside the kernel lock before writing drop-in.
    check_service_idle_or_settled_failed

    TMP_OWNER="$OWNER_FILE.tmp.$$"
    printf '%s\n' "$OWNER_ID" > "$TMP_OWNER"
    chmod 0644 "$TMP_OWNER"
    mv -f "$TMP_OWNER" "$OWNER_FILE"
    TMP_OWNER=""
    WROTE_DROPIN=1

    write_quiesce_meta "$TARGET_LOCK" "$OWNER_ID"

    TMP_PTR="$LOCK_PTR_FILE.tmp.$$"
    printf '%s\n' "$TARGET_LOCK" > "$TMP_PTR"
    chmod 0644 "$TMP_PTR"
    mv -f "$TMP_PTR" "$LOCK_PTR_FILE"
    TMP_PTR=""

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
    close_locks
    ;;
  restore)
    shift
    FORCE_RECOVER=0
    OWNER_ID=""
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --force-recover)
          FORCE_RECOVER=1
          shift
          ;;
        --owner)
          [ "$#" -ge 2 ] || { usage >&2; exit 2; }
          OWNER_ID="$2"
          shift 2
          ;;
        --lock-file)
          [ "$#" -ge 2 ] || { usage >&2; exit 2; }
          CLI_LOCK_FILE="$2"
          shift 2
          ;;
        *)
          usage >&2
          exit 2
          ;;
      esac
    done
    if [ "$FORCE_RECOVER" -eq 1 ] && [ -n "$OWNER_ID" ]; then
      usage >&2
      exit 2
    fi
    if [ "$FORCE_RECOVER" -eq 0 ]; then
      validate_owner "$OWNER_ID"
    fi

    acquire_kernel_locks restore "$FORCE_RECOVER"
    trap 'close_locks' EXIT
    trap 'trap - INT TERM HUP EXIT; close_locks; exit 143' INT TERM HUP

    HOLD_PRESENT=0
    if [ -e "$DROPIN_FILE" ] || [ -L "$DROPIN_FILE" ] || [ -e "$OWNER_FILE" ] || [ -L "$OWNER_FILE" ] || [ -e "$LOCK_PTR_FILE" ] || [ -L "$LOCK_PTR_FILE" ]; then
      HOLD_PRESENT=1
    fi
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
    migrate_legacy_lock_record "$TARGET_LOCK" "$HOLD_PRESENT" "$OWNER_ID" "$FORCE_RECOVER"
    check_no_live_activation_process "$TARGET_LOCK" "$HOLD_PRESENT"
    if [ -n "$EXTRA_LOCK" ] && [ "$EXTRA_LOCK" != "$TARGET_LOCK" ]; then
      migrate_legacy_lock_record "$EXTRA_LOCK" "0" "" "$FORCE_RECOVER"
      check_no_live_activation_process "$EXTRA_LOCK" "0"
    fi
    check_service_idle_or_settled_failed

    restore_timer
    trap - INT TERM HUP EXIT
    close_locks
    ;;
  reconcile-pre-go)
    shift
    OWNER_ID=""
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --owner)
          [ "$#" -ge 2 ] || { usage >&2; exit 2; }
          OWNER_ID="$2"
          shift 2
          ;;
        --lock-file)
          [ "$#" -ge 2 ] || { usage >&2; exit 2; }
          CLI_LOCK_FILE="$2"
          shift 2
          ;;
        *)
          usage >&2
          exit 2
          ;;
      esac
    done
    validate_owner "$OWNER_ID"

    acquire_kernel_locks restore 0
    trap 'close_locks' EXIT
    trap 'trap - INT TERM HUP EXIT; close_locks; exit 143' INT TERM HUP

    if [ ! -f "$OWNER_FILE" ] || [ -L "$OWNER_FILE" ]; then
      echo "nix_timer_hold: refusing reconcile-pre-go; missing or invalid owner file $OWNER_FILE" >&2
      exit 4
    fi
    existing_owner="$(cat "$OWNER_FILE")"
    if [ "$existing_owner" != "$OWNER_ID" ]; then
      echo "nix_timer_hold: refusing reconcile-pre-go; hold owned by '$existing_owner' (requested '$OWNER_ID')" >&2
      exit 4
    fi

    migrate_legacy_lock_record "$TARGET_LOCK" "0" "$OWNER_ID" "0"
    reconcile_pre_go_meta "$TARGET_LOCK" "$OWNER_ID"
    trap - INT TERM HUP EXIT
    close_locks
    ;;
  *)
    usage >&2
    exit 2
    ;;
esac
