#!/usr/bin/env python3
# Rev 43 of the approval-gated Paseo macOS cutover executor.
# Missing artifact pins permit only --version. Checks read the app, profile and
# OS facts. Stop and smoke query the selected local CLI. Apply steps require a
# clean operator terminal and approval. Quit checks record evidence but never
# quit an app. Launch steps open only the pinned installed bundle.

import argparse, datetime, hashlib, json, os, pathlib, plistlib, pwd, re, secrets, shlex, shutil, stat, subprocess, sys, tempfile, time, unicodedata, zipfile

HERE = pathlib.Path(__file__).resolve().parent
RUNBOOK = HERE.parents[1] / 'docs' / 'rollout' / 'RUNBOOK.md'
QUIET_HELPER = HERE / 'fork10_quiet_gate.py'
QUIET_HELPER_SHA256 = '793654e88acf9c5ba9cd7553e39471f77e47524a340395c01c86ff0508c3ca38'
READY_HELPER = HERE / 'mac_wait_ready.py'
READY_HELPER_SHA256 = 'a1311799a10d4ee75a27ef8de87b1efdd4a729adf123e327bf351c59a6dddc57'

OFFLINE_HELPER = HERE / 'mac_offline.py'
OFFLINE_HELPER_SHA256 = '527222630269876fd38eab1b277391216287d2c659332a159423fdb9184c2d49'

RUNBOOK_SHA256 = 'dc374dd4eedd1d5daa99d389f066f47b726fed1f7f4458978cc37c5e3d5e5d3c'  # refresh after artifact pin changes
ZIP_REAL = pathlib.Path(
    '/Users/djbclark/.local/state/paseo-staging/20261218-fork14-0.21.1-r7/paseo-fork-v0.21.1-r7-macos-arm64.zip'
)
ROLLBACK_COPY_REL = pathlib.Path('.local/state/paseo-rollback/20261218-fork13-0.21.1/Paseo.app')
BIGMAC_ROLLBACK_COPY_REL = pathlib.Path('.local/state/paseo-rollback/20261218-fork13-0.21.1/Paseo.app')
PENDING_NAME = 'Paseo-0.19.3-arm64.zip'
APP_SNAP_NAME = 'app-vendor-before'
APP_ASIDE_NAME = 'Paseo-vendor-before.app'
STAGE_ZIP_NAME = 'stage-v0211-fork14.zip'
EXPECT_REAL = {
    'runbook_sha': RUNBOOK_SHA256,
    'zip_sha': '9c11343a09432946783ad5be76fa89f348fe9ff95d05b9af64cb8d22c8b9103b',
    'zip_size': 206674552,
    'new_asar_sha': '25ae79f79144b35395670452e0c957f805fc248811d35142fe914f1b38fb8abe',
    'new_cdhash': '26d5e290e044e038d463d5c09add8320f6f9d299',
    'new_team': 'XWZC8G497C',
    'new_signer_cn': 'Apple Development: djbclark@gmail.com (R7NDWQV585)',
    'new_cert_sha256': '7cdc6e2f47d3b6c1299a44e24f3329ba68359e28958402bf0613d49d8edb2150',
    'old_asar_sha': 'eca2b5693ef5f746186c230bfb2cdd394b2737080418d2fe19aeb638a1ea9d45',
    'old_cdhash': 'bc0e3209205ea58384755f71f1f8de4a5fa079a8',
    'old_team': 'XWZC8G497C',
    'old_signer_cn': 'Apple Development: djbclark@gmail.com (R7NDWQV585)',
    'old_cert_sha256': '7cdc6e2f47d3b6c1299a44e24f3329ba68359e28958402bf0613d49d8edb2150',
    'host_server_id_sha256': '20e3cfc05938387b6dfde39dd45409a8edfd463aeb530c54650fa806af9e7477',
    'old_update_feed': False,
    'pending_name': PENDING_NAME,
    'pending_extra_sha256': {},
    'pending_sha': None,
    'pending_info_sha': None,
    'pending_names': [],
    'shipit_state_sha': '2bae296b3f81743826cfd94a0431314f1ceda576d1b9e49d96d91fa0ae5208b5',
    'old_version': '0.21.1',
    'new_version': '0.21.1',
    'old_fork_build': 'djbclark fork 13',
    'new_fork_build': 'djbclark fork 14',
    'verify_daemon_identity': True,
    'beta2_version': '0.16.0-beta.2',
    'bundle_id': 'sh.paseo.desktop',
    'min_os': '13.0.0',
}
EXPECT_MAC = {
    'host_server_id_sha256': 'ccd2c903ecad5c35e6c41746f7f9c25700a251fb559d06ddf276e60cbae895d3',
    'shipit_state_sha': '0cd72ea8a021eba8a247dc7befda8dea336870d748cabbc0c21abda32c11b7ea',
}

SUPERVISOR_PID_NAME = 'paseo.pid'
# Real process titles (packages/server/scripts/supervisor-entrypoint.ts, src/server/daemon-worker.ts,
# speech/providers/local/worker-process.ts). They carry no bundle path, so executables come from `lsof -d txt`.
SUPERVISOR_TITLE = 'Paseo Supervisor'
DAEMON_TITLE = 'Paseo Daemon'
WORKER_TITLES = (DAEMON_TITLE, 'Paseo Voice')
PASEO_TITLES = (SUPERVISOR_TITLE,) + WORKER_TITLES
# L2: include aside and snapshot bundle names so a process launched from any copy is caught even without Helper children
TXT_MARKS = ('/Paseo.app/', '/Paseo-local-beta2.app/', f'/{APP_ASIDE_NAME}/', f'/{APP_SNAP_NAME}/')
CMD_MARKS = TXT_MARKS + ('Paseo Helper', 'paseo-supervisor')
GUI_EXE_SUFFIX = '/Contents/MacOS/Paseo'
SHIPIT_MARK = '/Squirrel.framework/Resources/ShipIt'
DEV_MARKS = ('/src/paseo-shift-drag-copy-wt/',)                 # the operator's dev Electron: ignored
OPEN_BIN = '/usr/bin/open'                                      # L-4: no agent-writable launcher; env set here
CLEAN_PATH = '/usr/bin:/bin:/usr/sbin:/sbin'
PY = '/Users/djbclark/.local/bin/python3'
ENV_PREFIXES = ('PASEO_', 'CODEX_', 'CLAUDE_CODE_')
ENV_EXACT = ('CLAUDECODE',)
ROLLOUT_CONTROL_ENV = frozenset({
    'PASEO_ROLLOUT_CONTROL_STATE',
    'PASEO_ROLLOUT_CANARY_RECEIPT',
    'PASEO_ROLLOUT_PINS_FILE',
    'PASEO_ROLLOUT_KIT_MANIFEST',
})
FORWARD_APPLY_CMDS = frozenset({'stop', 'snapshot', 'stage', 'swap', 'launch'})
ALL_MUTATING_CMDS = frozenset({'stop', 'snapshot', 'stage', 'swap', 'launch', 'rollback', 'launch-old'})
LIVE_FILE_RE = re.compile(r'(\.db|-wal|-shm|-journal)$|\.sqlite|^paseo\.pid$|^daemon\.log$')
# M-1: rotated daemon logs (rotating-file-stream renames daemon.log to <yyyymmdd-hhmm-nn>-daemon.log and prunes the
# oldest); electron-log renames main.log to main.old.log. Neither counts as a missing profile entry in check 1c.
ROTATED_DAEMON_RE = re.compile(r'\d{8}-\d{4}-\d{2}-daemon\.log')
PROFILE_SKIP_RE = re.compile(r'(\.sock|\.pid|\.lock|local-credential)$|^daemon\.log|^\d{8}-\d{4}-\d{2}-daemon\.log$')
# L-9: the only lsof stderr that does not make a check fail (a file deleted between the walk and the lsof call)
LSOF_BENIGN_RE = re.compile(r'^lsof: status error on .*: No such file or directory$')
INSTALL_MARK = 'quitAndInstall'
POLL_SEC = 2
STOP_SETTLE_SEC = 15            # rev 15 L1: brief settle poll for Paseo Helper workers exiting after `daemon stop`
LAUNCH_HELPER_RETRY_SEC = 10    # lesson 2: brief retry in `launch --apply` when only transient Paseo Helper exits
LSOF_CHUNK = 100


def _account_home():
    """The account home from the password database, never $HOME (same pattern as ade-merge-ready)."""
    return pwd.getpwuid(os.getuid()).pw_dir


SUDO_ASK = os.path.join(_account_home(), '.local', 'bin', 'sudo-ask')
PRINTF = '/usr/bin/printf'
AUTH_TIMEOUT = 700          # sudo-ask waits up to 600 s for a click; past this the tool gives up and changes nothing
DIALOG_CHAR_MAX = 700
DIALOG_COST_MAX = 620       # sudo-ask shows argv printf %q-escaped and cuts at 700 chars; refuse over-long dialogs

DIALOG_LINES = {
    'stop': ('Stops the Paseo daemon: every agent, including the lead, stops mid-turn and every Paseo terminal '
             'closes; nothing runs again until the new app starts in step 8.'),
    'snapshot': ('Copies stopped ~/.paseo, Electron userdata, and pinned vendor Paseo.app into $RUN/snapshot '
                 'with per-file SHA-256 manifests.'),
    'stage': ('Copies and unzips fork 14 (0.21.1) ZIP into $RUN/stage and verifies app.asar SHA, codesign, pinned '
              'CDHash, regular disable-app-updates marker, and no app-update.yml.'),
    'swap': ('Atomically moves pinned vendor Paseo.app aside into $RUN/old and moves staged fork 14 (0.21.1) into '
             '/Applications/Paseo.app.'),
    'launch': 'Records launch-baseline.json and opens /Applications/Paseo.app (fork 14, 0.21.1) once with a clean environment.',
    'launch-old': 'Opens the restored pinned vendor bundle once while the Mac is offline. Keep it offline until the guarded quit passes.',
    'launch-record-baseline': ('Records launch-baseline.json in $RUN ahead of a manual one-time launch of '
                               '/Applications/Paseo.app (fork 14, 0.21.1).'),
    'rollback': ('Moves live profile/app trees into $RUN/failed and restores the stopped pinned vendor snapshot '
                 'and profile back into place.'),
}


def _dialog_cost(text):
    """Worst-case characters sudo-ask shows for text (`printf %q` escaping; copied from ade-merge-ready)."""
    return sum(1 if (c.isalnum() and c.isascii()) or c in '._-/' else 2 if c.isascii() else 4 * len(c.encode())
               for c in text)


def _auth_env():
    """Scrubbed environment for sudo-ask / sudo: drops BASH_ENV, ENV, SHELLOPTS, BASH_FUNC_* (ade-merge-ready)."""
    pw = pwd.getpwuid(os.getuid())
    env = {'PATH': CLEAN_PATH, 'HOME': pw.pw_dir, 'USER': pw.pw_name, 'LOGNAME': pw.pw_name}
    if os.environ.get('LANG'):
        env['LANG'] = os.environ['LANG']
    return env
# Log patterns for smoke check (d). Matches are counted and reported by pattern name and line number only: a log line
# may carry credentials, so no matched text is ever printed.
BAD_LOG = {
    'migration': re.compile(r'migration[^"\n]{0,40}(fail|error)|(fail|error)[^"\n]{0,40}migration', re.I),
    'schema': re.compile(r'schema[^"\n]{0,40}(error|mismatch|invalid|incompatible)', re.I),
    'sqlite': re.compile(r'SQLITE_(CORRUPT|NOTADB|ERROR)'),
    'uncaught': re.compile(r'uncaught ?exception|unhandled ?rejection', re.I),
    'install': re.compile(INSTALL_MARK),
    'updater': re.compile(r'update-downloaded|update downloaded|Downloading update|update available', re.I),
}
# Vendor 0.19.1 ships an update feed. Old smoke treats update log lines as
# notes, still fails on install activity and requires an offline network check.
# Fork 10 ships without an update feed and updater activity fails its smoke.
ROUTINE_OLD = ('updater',)
MAIN_FATAL = re.compile(r'^\s*(?:\[[^\]]+\]\s*)?(?:\[(?:fatal|error)\]|fatal:)', re.I)
MAIN_BENIGN = (
    re.compile(
        r'^\s*(?:\[[^\]]+\]\s*)?\[error\]\s+ResizeObserver loop completed with undelivered notifications\.\s*$',
        re.I,
    ),
    re.compile(
        r'^\s*(?:\[[^\]]+\]\s*)?\[error\]\s+'
        r'(?:reopen-archived:\s+could not list archived workspaces|\[baton\]\s+refresh failed:)\s+'
        r'DaemonConnectionError:\s+'
        r'(?:No response to plugin\.rpc\.invoke\.request after \d+ms|Subscription request failed|Transport (?:not connected|closed))\s*$',
        re.I,
    ),
    re.compile(
        r'^\s*(?:\[[^\]]+\]\s*)?\[error\]\s+Could not determine provider family\.\s*$',
        re.I,
    ),
)
REMOTE_SUB_TIMEOUT_RE = re.compile(
    r'^\s*(?:\[[^\]]+\]\s*)?\[error\]\s+Subscription failed\s+(\{.*\})\s*$',
    re.I,
)


def _is_remote_subscription_timeout(line, local_server_id):
    if not local_server_id:
        return False
    m = REMOTE_SUB_TIMEOUT_RE.search(line)
    if not m:
        return False
    try:
        payload = json.loads(m.group(1))
    except ValueError:
        return False
    if not isinstance(payload, dict):
        return False
    sid = payload.get('serverId')
    err = payload.get('err')
    return (
        isinstance(sid, str) and bool(sid.strip()) and sid.strip() != local_server_id
        and isinstance(err, dict) and err.get('code') == 'DAEMON_REQUEST_TIMEOUT'
    )


def main_fatal(line, *, local_server_id=None):
    if not MAIN_FATAL.search(line):
        return False
    if any(rx.search(line) for rx in MAIN_BENIGN):
        return False
    if _is_remote_subscription_timeout(line, local_server_id):
        return False
    return True


class Stop(Exception):
    pass


class Refused(Stop):
    """Bad arguments, runbook pin mismatch, or context: exit 2, nothing was changed."""


class ApprovalDenied(Stop):
    """Operator did not approve, approval timed out/failed, or dialog text exceeded limit: exit 3, nothing was changed."""


def _run(argv, timeout=15):
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)


def parse_ps(out):
    procs = []
    for line in out.splitlines():
        m = re.match(r'\s*(\d+)\s+(\d+)\s+(\w{3} \w{3}\s+\d+ \d\d:\d\d:\d\d \d{4})\s+(.*)', line)
        if m:
            procs.append({'pid': int(m[1]), 'ppid': int(m[2]), 'start': m[3], 'cmd': m[4]})
    return procs


def parse_lsof_pn(out):
    """`lsof -F pn` output -> {pid: [path, ...]} in output order."""
    res, pid = {}, None
    for line in out.splitlines():
        if line.startswith('p') and line[1:].isdigit():
            pid = int(line[1:]); res.setdefault(pid, [])
        elif line.startswith('n') and pid is not None:
            res[pid].append(line[1:])
    return res


def lsof_ok(r, what):
    """L-9: rc 1 with empty stderr means "nothing found"; any other stderr line is a failure, never an empty result."""
    bad = [l for l in r.stderr.splitlines() if l.strip() and not LSOF_BENIGN_RE.match(l.strip())]
    if bad or r.returncode not in (0, 1):
        raise Stop(f'{what} failed (rc {r.returncode}): {" | ".join(bad)[:200]}')


def under(child, parent):
    """child is parent or lies below it; realpaths, compared case-insensitively (APFS default)."""
    c = os.path.realpath(child).casefold()
    p = os.path.realpath(parent).casefold().rstrip('/')
    return c == p or c.startswith(p + '/')


class Ctx:
    """The real machine. Every system fact goes through a method here, so the fake context can replace it."""
    test = False

    def __init__(self, home, apps, zip_path, expect, root=None):
        self.root = root
        self.home = pathlib.Path(home)
        self.apps = pathlib.Path(apps)
        self.zip = pathlib.Path(zip_path)
        self.expect = expect
        self.app = self.apps / 'Paseo.app'
        self.beta2 = self.apps / 'Paseo-local-beta2.app'
        self.rollback_copy = self.home / ROLLBACK_COPY_REL
        self.paseo_home = self.home / '.paseo'
        self.userdata = self.home / 'Library/Application Support/Paseo'
        self.pending_dir = self.home / 'Library/Caches/@getpaseodesktop-updater/pending'
        self.shipit_dir = self.home / 'Library/Caches/sh.paseo.desktop.ShipIt'
        self.mainlog = self.home / 'Library/Logs/Paseo/main.log'
        self.daemonlog = self.paseo_home / 'daemon.log'
        self.diag_dirs = [self.home / 'Library/Logs/DiagnosticReports',
                          self.home / 'Library/Logs/DiagnosticReports/Retired']
        self.run_base = self.home / 'Library/Application Support/paseo-cutover'
        self.forbidden_run_roots = [self.home / '.local/state/agent-reports', self.home / '.local/state/paseo-rollback',
                                    self.home / 'src', self.home / 'ops', self.home / 's',
                                    self.paseo_home, self.userdata, self.apps]
        uid = 502 if root else os.getuid()
        self.shipit_label = f'gui/{uid}/sh.paseo.desktop.ShipIt'
        self.login_label = f'gui/{uid}/com.djbclark.paseo-desktop'
        self.environ = os.environ
        self.logf = None
        self.ignore = list(DEV_MARKS)

    @classmethod
    def real(cls):
        pw_home = pwd.getpwuid(os.getuid()).pw_dir
        env_home = os.environ.get('HOME', '')
        if not env_home or os.path.realpath(env_home) != os.path.realpath(pw_home):
            raise Refused(f'$HOME ({env_home or "unset"}) is not the account home {pw_home}; run from a plain login shell')
        return cls(pw_home, '/Applications', ZIP_REAL, dict(EXPECT_REAL))

    @classmethod
    def for_test(cls, root):
        return FakeCtx(root)

    def check_test_path(self, p):
        """Real context: nothing to check (the paths are fixed)."""

    # ---- system seams -------------------------------------------------------------------------------------------
    def ps(self):
        r = _run(['/bin/ps', '-axww', '-o', 'pid=,ppid=,lstart=,command='])
        if r.returncode != 0:
            raise Stop('ps failed')
        return parse_ps(r.stdout)

    def txt_map(self):
        """pid -> executable/mapped paths, one read-only `lsof -d txt` call."""
        r = _run(['/usr/sbin/lsof', '-nP', '-d', 'txt', '-Fpn'], timeout=120)
        m = parse_lsof_pn(r.stdout)
        if not m:
            raise Stop('lsof -d txt returned no processes')
        return m

    def open_holders(self, files):
        """pid -> paths among `files` that the process holds open (lsof, chunked). lsof selects by file identity and
        reports realpaths, so callers never compare the returned paths with the requested ones."""
        res = {}
        for i in range(0, len(files), LSOF_CHUNK):
            r = _run(['/usr/sbin/lsof', '-nP', '-Fpn', '--', *map(str, files[i:i + LSOF_CHUNK])], timeout=120)
            lsof_ok(r, 'lsof (open profile files)')
            for pid, paths in parse_lsof_pn(r.stdout).items():   # rc 1 with no output means no holder
                res.setdefault(pid, []).extend(paths)
        return res

    def listeners(self, port):
        r = _run(['/usr/sbin/lsof', '-nP', f'-iTCP:{port}', '-sTCP:LISTEN', '-Fp'])
        lsof_ok(r, f'lsof (listeners on {port})')
        return sorted(parse_lsof_pn(r.stdout))       # rc 1 with empty output means no listener

    def launchctl_print(self, label):
        r = _run(['/bin/launchctl', 'print', label])
        return r.returncode, r.stdout, r.stderr

    def codesign_ok(self, path):
        return _run(['/usr/bin/codesign', '--verify', '--deep', '--strict', str(path)], timeout=300).returncode == 0

    def cdhash(self, path):
        r = _run(['/usr/bin/codesign', '-dvvv', str(path)], timeout=120)
        m = re.search(r'^CDHash=([0-9a-f]+)$', r.stderr + r.stdout, re.M)
        return m[1] if m else None

    def team_identifier(self, path):
        r = _run(['/usr/bin/codesign', '-dvvv', str(path)], timeout=120)
        m = re.search(r'^TeamIdentifier=([A-Z0-9]+)$', r.stderr + r.stdout, re.M)
        return m[1] if m else None

    def signer_cn(self, path):
        r = _run(['/usr/bin/codesign', '-dvvv', str(path)], timeout=120)
        if r.returncode != 0:
            return None
        m = re.search(r'^Authority=(.+)$', r.stderr + r.stdout, re.M)
        return m[1].strip() if m and m[1].strip() else None

    def cert_sha256(self, path):
        tmp = pathlib.Path(tempfile.mkdtemp(prefix='paseo-cs-cert-'))
        try:
            prefix = str(tmp / 'cert-')
            r = _run(['/usr/bin/codesign', '-d', f'--extract-certificates={prefix}', str(path)], timeout=120)
            leaf = tmp / 'cert-0'
            if r.returncode != 0 or not leaf.is_file() or leaf.is_symlink():
                return None
            fp = _run(['/usr/bin/openssl', 'x509', '-inform', 'DER', '-in', str(leaf),
                       '-noout', '-fingerprint', '-sha256'], timeout=60)
            if fp.returncode != 0 or '=' not in fp.stdout:
                return None
            val = fp.stdout.strip().split('=', 1)[1].strip().replace(':', '').lower()
            return val if re.fullmatch(r'[0-9a-f]{64}', val) else None
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def quarantine(self, path):
        return _run(['/usr/bin/xattr', '-p', 'com.apple.quarantine', str(path)]).returncode == 0

    def clear_quarantine(self, path):
        return _run(['/usr/bin/xattr', '-dr', 'com.apple.quarantine', str(path)], timeout=60).returncode == 0

    def net_raw(self):
        return offline_helper().collect()

    def launch_argv(self):
        return [OPEN_BIN, str(self.app)]

    def launch_env(self):
        """L-4: what open-clean did, without running a file from an agent-writable repo: `open` hands its environment to
        the app, so the app gets only these names. L-D: CS runs under `env -i`, so TMPDIR and LANG reach this process
        only because the RUNBOOK's CS wrapper passes them; empty values are dropped (an empty TMPDIR is worse than none)."""
        env = {k: v for k, v in os.environ.items()
               if v and (k in ('USER', 'LOGNAME', 'LANG', 'TMPDIR') or k.startswith('LC_'))}
        env.update(HOME=str(self.home), PATH=CLEAN_PATH)
        return env

    def launch_hand_cmd(self):
        return (f'env -i HOME="$HOME" USER="$USER" LOGNAME="$LOGNAME" TMPDIR="$TMPDIR" LANG="$LANG" PATH={CLEAN_PATH} '
                f'{OPEN_BIN} {shlex.quote(str(self.app))}')

    # ---- operator-context & approval seams ----------------------------------------------------------------------
    def tty(self):
        return sys.stdin.isatty() and sys.stdout.isatty()

    def getppid(self):
        return os.getppid()

    def sudo_ask_path(self):
        return SUDO_ASK

    def sudo_ask_available(self):
        p = self.sudo_ask_path()
        return os.path.isfile(p) and os.access(p, os.X_OK)

    def run_approver(self, argv, env, timeout):
        return subprocess.run(argv, stdout=subprocess.DEVNULL, timeout=timeout, env=env)

    def run_paseo_cli(self, args, timeout=60):
        cli = self.app / 'Contents/Resources/bin/paseo'
        return subprocess.run([str(cli), *args], env=self.launch_env(), capture_output=True, text=True, timeout=timeout)

    def mono(self):
        return time.monotonic()

    def sleep(self, s):
        time.sleep(s)

    # ---- output and log -----------------------------------------------------------------------------------------
    def open_log(self, run_dir):
        if run_dir.is_dir() and self.logf is None:
            self.logf = open(run_dir / 'cutover-steps-log.jsonl', 'a', encoding='utf-8')
            os.chmod(run_dir / 'cutover-steps-log.jsonl', 0o600)

    def say(self, level, text, **facts):
        print(f'{level:<5}{text}' + (f'  {json.dumps(facts, default=str)}' if facts and level != 'OK' else ''))
        if self.logf:
            rec = {'utc': datetime.datetime.now(datetime.timezone.utc).isoformat(), 'level': level, 'text': text, **facts}
            self.logf.write(json.dumps(rec, default=str) + '\n'); self.logf.flush(); os.fsync(self.logf.fileno())

    def check(self, text, ok, **facts):
        self.say('OK' if ok else 'FAIL', text, **facts)
        return bool(ok)


class FakeCtx(Ctx):
    """Import-only test context: every fact comes from files under ROOT. Gates stay active (no TTY, an agent
    environment marker, an unknown parent and an empty confirmation by default); tests opt in to an operator."""
    test = True
    FAKE_PPID = 31337

    def __init__(self, root):
        main_file = getattr(sys.modules.get('__main__'), '__file__', None)
        if main_file and os.path.realpath(main_file) == os.path.realpath(__file__):
            raise Refused('the test context is import-only; it is never built when this file runs as a script')
        r = pathlib.Path(os.path.realpath(root))
        if str(r) == '/' or not (r / '.fake-root').is_file():
            raise Refused('a fake root needs a .fake-root marker file')
        fixture_defaults = {
            'old_team': None, 'new_team': None, 'old_signer_cn': None, 'old_cert_sha256': None,
            'old_fork_build': None, 'old_update_feed': False,
            'old_version': '0.18.1', 'new_version': '0.18.2',
            'pending_info_sha': None, 'verify_daemon_identity': False,
        }
        expect = {**EXPECT_REAL, **fixture_defaults, **json.loads((r / 'expect.json').read_text())}
        super().__init__(r / 'home', r / 'Applications', r / 'zip/Paseo-main-arm64.zip', expect, root=r)
        for p in (self.home, self.apps, self.app, self.beta2, self.rollback_copy,
                  self.paseo_home, self.userdata, self.zip, self.run_base):
            self.check_test_path(p)
        self.environ = {'CLAUDECODE': '1'}
        self.fake_tty = False
        self.fake_ppid = self.FAKE_PPID
        self.fake_sudo_ask_exists = True
        self.fake_approver = None
        self.approval_calls = []
        self.fake_paseo_cli = None
        self.cli_calls = []
        self.clock = 1000.0
        self.sleeps = 0
        self.on_sleep = None

    def check_test_path(self, p):
        p = pathlib.Path(os.path.abspath(p))
        try:
            rel = p.relative_to(self.root)
        except ValueError:
            raise Refused(f'test path {p} is not under the fake root')
        cur = self.root
        for part in rel.parts:
            cur = cur / part
            if os.path.islink(cur):
                raise Refused(f'symlink in a test path: {cur}')
        if not under(p, self.root):
            raise Refused(f'test path {p} resolves outside the fake root')

    def _read(self, name, default=''):
        f = self.root / name
        return f.read_text() if f.exists() else default

    def ps(self):
        return parse_ps(self._read('ps.txt'))

    def txt_map(self):
        return parse_lsof_pn(self._read('lsof-txt.txt'))

    def open_holders(self, files):
        """T-2: like lsof, select by file identity (realpath, case-insensitive like APFS), not by the exact string."""
        want = {os.path.realpath(f).casefold() for f in files}
        res = {}
        for pid, paths in parse_lsof_pn(self._read('lsof-open.txt')).items():
            hit = [x for x in paths if os.path.realpath(x).casefold() in want]
            if hit:
                res[pid] = hit
        return res

    def listeners(self, port):
        return sorted(parse_lsof_pn(self._read('lsof.txt')))

    def launchctl_print(self, label):
        is_shipit = 'ShipIt' in label
        if is_shipit and (self.root / 'launchctl-shipit.rc').exists():
            rc = int((self.root / 'launchctl-shipit.rc').read_text().strip())
            out = self._read('launchctl-shipit.txt', '')
            err = self._read('launchctl-shipit.err', '')
            return rc, out, err
        f = self.root / ('launchctl-shipit.txt' if is_shipit else 'launchctl-login.txt')
        if f.exists():
            return 0, f.read_text(), ''
        svc = label.rsplit('/', 1)[-1]
        return 113, '', f'Bad request.\nCould not find service "{svc}" in domain for user gui: 502\n'

    def codesign_ok(self, path):
        return int(self._read('codesign.rc', '1').strip()) == 0

    def team_identifier(self, path):
        exe = pathlib.Path(path) / 'Contents/MacOS/Paseo'
        return json.loads(self._read('teams-by-exe.json', '{}')).get(sha_file(exe)) if exe.is_file() else None

    def signer_cn(self, path):
        exe = pathlib.Path(path) / 'Contents/MacOS/Paseo'
        return json.loads(self._read('signer-cn-by-exe.json', '{}')).get(sha_file(exe)) if exe.is_file() else None

    def cert_sha256(self, path):
        exe = pathlib.Path(path) / 'Contents/MacOS/Paseo'
        return json.loads(self._read('cert-sha256-by-exe.json', '{}')).get(sha_file(exe)) if exe.is_file() else None

    def cdhash(self, path):
        p = pathlib.Path(path)
        by_path = self.root / 'cdhash-by-path.json'
        if by_path.exists():
            m = json.loads(by_path.read_text())
            rp = os.path.realpath(p)
            if rp in m:
                return m[rp]
        by_exe = self.root / 'cdhash-by-exe.json'
        exe = p / 'Contents/MacOS/Paseo'
        if by_exe.exists() and exe.is_file():
            m = json.loads(by_exe.read_text())
            es = sha_file(exe)
            if es in m:
                return m[es]
        return self._read('cdhash.txt').strip() or None

    def quarantine(self, path):
        return (self.root / 'quarantine.flag').exists()

    def clear_quarantine(self, path):
        if (self.root / 'quarantine-clear-fail.flag').exists():
            return False
        q = self.root / 'quarantine.flag'
        if q.exists():
            q.unlink()
        return True

    def net_raw(self):
        return json.loads(self._read('net.json', '{"probes": {"fixture": {"state": "connected"}}}'))

    def launch_argv(self):
        return [str(self.root / 'open-clean'), str(self.app)]

    def launch_env(self):
        return {'HOME': str(self.home), 'PATH': CLEAN_PATH}

    def launch_hand_cmd(self):
        return ' '.join(map(shlex.quote, self.launch_argv()))

    def tty(self):
        return self.fake_tty

    def getppid(self):
        return self.fake_ppid

    def sudo_ask_path(self):
        return str(self.root / 'fake-sudo-ask')

    def sudo_ask_available(self):
        return bool(self.fake_sudo_ask_exists)

    def run_approver(self, argv, env, timeout):
        """FakeCtx NEVER invokes the real sudo-ask or /usr/bin/sudo; defaults to refusing (rc=1)."""
        self.approval_calls.append((list(argv), dict(env), timeout))
        if self.fake_approver is not None:
            return self.fake_approver(argv, env, timeout)
        return subprocess.CompletedProcess(argv, 1, '', 'refused')

    def run_paseo_cli(self, args, timeout=60):
        """FakeCtx NEVER runs any real Paseo binary."""
        self.cli_calls.append((list(args), timeout))
        if self.fake_paseo_cli is not None:
            return self.fake_paseo_cli(args, timeout)
        if args and args[0] == 'ls':
            return subprocess.CompletedProcess(args, 0, '[{"id":"11111111-2222-3333-4444-555555555555"}]\n', '')
        if args[:2] == ['daemon', 'status']:
            version = plist_of(self.app).get('CFBundleShortVersionString')
            if self.expect['old_version'] != self.expect['new_version']:
                target = 'old' if version == self.expect['old_version'] else 'new'
            else:
                asar = self.app / 'Contents/Resources/app.asar'
                asar_sha = sha_file(asar) if asar.is_file() else None
                target = 'old' if asar_sha == self.expect['old_asar_sha'] else 'new'
            status = {'daemonVersion': version, 'forkBuild': self.expect[f'{target}_fork_build']}
            return subprocess.CompletedProcess(args, 0, json.dumps(status), '')
        if len(args) >= 2 and args[0] == 'daemon' and args[1] == 'stop':
            # Default fake stop clears Paseo processes and port listeners while keeping base launchd/dev procs
            keep = [l for l in self._read('ps.txt').splitlines() if '/sbin/launchd' in l or 'paseo-shift-drag-copy-wt' in l]
            (self.root / 'ps.txt').write_text('\n'.join(keep) + ('\n' if keep else ''))
            (self.root / 'lsof.txt').write_text('')
            return subprocess.CompletedProcess(args, 0, 'stopped\n', '')
        return subprocess.CompletedProcess(args, 1, '', f'unexpected fake cli args: {args}')

    def mono(self):
        return self.clock

    def sleep(self, s):
        self.clock += s
        self.sleeps += 1
        if self.on_sleep:
            self.on_sleep(self)


# ---- helpers ----------------------------------------------------------------------------------------------------
def sha_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def manifest(root):
    """Relative path -> record for every entry under root (not following links). Sockets/FIFOs/devices are recorded
    as type 'x' and are not copied by ditto, so comparisons ignore them."""
    root = pathlib.Path(root)
    out = {}

    def rec(p):
        st = p.lstat()
        m = st.st_mode
        if stat.S_ISLNK(m):
            return {'t': 'l', 'target': os.readlink(p)}
        if stat.S_ISDIR(m):
            return {'t': 'd', 'mode': oct(stat.S_IMODE(m))}
        if stat.S_ISREG(m):
            return {'t': 'f', 'mode': oct(stat.S_IMODE(m)), 'size': st.st_size, 'sha256': sha_file(p)}
        return {'t': 'x'}

    out['.'] = rec(root)
    for dp, dns, fns in os.walk(root, followlinks=False):
        dns.sort()
        for name in sorted(dns + fns):
            p = pathlib.Path(dp) / name
            out[str(p.relative_to(root))] = rec(p)
    return out


def diff_manifests(a, b):
    ka = {k for k, v in a.items() if v['t'] != 'x'}
    kb = {k for k, v in b.items() if v['t'] != 'x'}
    d = [f'only in first: {k}' for k in sorted(ka - kb)] + [f'only in second: {k}' for k in sorted(kb - ka)]
    d += [f'differs: {k}' for k in sorted(ka & kb) if a[k] != b[k]]
    return d


def tree_size(root):
    total = 0
    for dp, dns, fns in os.walk(root, followlinks=False):
        for n in fns:
            try:
                st = os.lstat(os.path.join(dp, n))
                if stat.S_ISREG(st.st_mode):
                    total += st.st_size
            except OSError:
                pass
    return total


def plist_of(app):
    return plistlib.loads((pathlib.Path(app) / 'Contents/Info.plist').read_bytes())


def has_update_disable_marker(app):
    marker = pathlib.Path(app) / 'Contents/Resources/disable-app-updates'
    try:
        return stat.S_ISREG(marker.lstat().st_mode)
    except OSError:
        return False


def bundle_identity_ok(ctx, app, target):
    """Verify pinned version, bundle ID, code signature identity, ASAR and update-feed state."""
    p = pathlib.Path(app)
    if not p.is_dir() or p.is_symlink():
        return False, {'exists': p.exists(), 'symlink': p.is_symlink()}
    info = plist_of(p) if (p / 'Contents/Info.plist').is_file() else {}
    ver = info.get('CFBundleShortVersionString')
    bid = info.get('CFBundleIdentifier')
    want_ver = ctx.expect['old_version' if target == 'old' else 'new_version']
    want_asar = ctx.expect['old_asar_sha' if target == 'old' else 'new_asar_sha']
    want_cd = ctx.expect['old_cdhash' if target == 'old' else 'new_cdhash']
    asar = p / 'Contents/Resources/app.asar'
    asar_sha = sha_file(asar) if asar.is_file() else None
    cd = ctx.cdhash(p)
    feed = p / 'Contents/Resources/app-update.yml'
    has_feed = feed.exists() or feed.is_symlink()
    expect_feed = target == 'old' and ctx.expect['old_update_feed']
    feed_ok = (feed.is_file() and not feed.is_symlink()) if expect_feed else not has_feed
    want_team = ctx.expect.get(f'{target}_team')
    team = ctx.team_identifier(p) if want_team else None
    want_signer_cn = ctx.expect.get(f'{target}_signer_cn')
    signer_cn = ctx.signer_cn(p) if want_signer_cn else None
    want_cert_sha256 = ctx.expect.get(f'{target}_cert_sha256')
    cert_sha256 = ctx.cert_sha256(p) if want_cert_sha256 else None
    ok = (ver == want_ver and bid == ctx.expect['bundle_id'] and asar_sha == want_asar
          and bool(cd) and bool(want_cd) and cd.lower() == want_cd.lower()
          and (want_team is None or team == want_team)
          and (want_signer_cn is None or signer_cn == want_signer_cn)
          and (want_cert_sha256 is None or (bool(cert_sha256) and cert_sha256.lower() == want_cert_sha256.lower()))
          and feed_ok)
    facts = {'version': ver, 'bundleId': bid, 'asarSha256': asar_sha, 'cdhash': cd,
             'team': team, 'signerCn': signer_cn, 'certSha256': cert_sha256,
             'hasUpdateFeed': has_feed, 'expectedUpdateFeed': expect_feed}
    return ok, facts


def start_epoch(p):
    return time.mktime(time.strptime(p['start'], '%a %b %d %H:%M:%S %Y'))


def proc_label(p, txt):
    """What output and logs may show of a process: its title or its executable's basename, never the command line."""
    for t in PASEO_TITLES:
        if p['cmd'].startswith(t):
            return t
    paths = txt.get(p['pid']) or []
    return os.path.basename(paths[0] if paths else p['cmd'].split(' ', 1)[0])


def brief(procs, txt):
    return [{'pid': p['pid'], 'start': p['start'], 'exe': proc_label(p, txt)} for p in procs]


def is_paseo(ctx, p, txt):
    c = p['cmd']
    paths = txt.get(p['pid'], [])
    if p['pid'] == os.getpid():
        return False
    if any(m in c for m in ctx.ignore):         # L-10: the dev exemption looks at the command line only, never at txt
        return False
    if c.startswith(PASEO_TITLES) or any(m in c for m in CMD_MARKS):
        return True
    return any(m in x for x in paths for m in TXT_MARKS)


def paseo_procs(ctx, procs, txt):
    return [p for p in procs if is_paseo(ctx, p, txt)]


def gui_procs(ctx, procs, txt, require_txt=False):
    exe = str(ctx.app / 'Contents/MacOS/Paseo')
    out = [p for p in procs if p['cmd'].split(' ', 1)[0] == exe]
    return [p for p in out if exe in txt.get(p['pid'], [])] if require_txt else out


def any_gui_procs(ctx, procs, txt):
    """Any non-dev Paseo GUI process from any bundle (/Applications/Paseo.app, beta2, aside, snapshot, rollback copy)."""
    out = []
    for p in procs:
        c = p['cmd']
        if p['pid'] == os.getpid() or any(m in c for m in ctx.ignore):
            continue
        argv0 = c.split(' ', 1)[0]
        if argv0.endswith(GUI_EXE_SUFFIX) or any(x.endswith(GUI_EXE_SUFFIX) for x in txt.get(p['pid'], [])):
            out.append(p)
    return out


def exe_in_bundle(app, pid, txt):
    """Every Paseo-bundle path the process maps lies inside `app`, and there is at least one."""
    prefix = str(app) + '/'
    marked = [x for x in txt.get(pid, []) if any(m in x for m in TXT_MARKS)]
    return bool(marked) and all(x.startswith(prefix) for x in marked)


def read_pidfile(ctx):
    f = ctx.paseo_home / SUPERVISOR_PID_NAME
    if not f.exists():
        return None
    try:
        d = json.loads(f.read_text())
        return {'pid': int(d['pid']), 'startedAt': d.get('startedAt')}      # only these two keys are ever read
    except (ValueError, KeyError, TypeError):
        return {'pid': None, 'unreadable': True}


def tail_bytes(path, offset):
    with open(path, 'rb') as f:
        f.seek(offset)
        return f.read().decode('utf-8', 'replace')


def log_rec(path):
    """M-1: where a log stands now: size, inode and time. The inode tells a rotation (a rename) from growth."""
    try:
        st = path.stat()
        return {'offset': st.st_size, 'ino': st.st_ino, 't': time.time()}
    except FileNotFoundError:
        return {'offset': 0, 'ino': None, 't': time.time()}


def rotated_siblings(path):
    """Rotated copies of `path`, oldest first. main.log -> main.old.log (electron-log renames, one slot);
    daemon.log -> <yyyymmdd-hhmm-nn>-daemon.log (rotating-file-stream renames; the name sorts by time)."""
    if path.name == 'daemon.log':
        return sorted(p for p in path.parent.glob('*-daemon.log') if ROTATED_DAEMON_RE.fullmatch(p.name))
    return [path.with_name(f'{path.stem}.old{path.suffix}')]


def read_since(path, rec):
    """M-1: every byte written to `path` since `rec`, across renames. Returns (text, problem). problem is None only
    when all of it was read; otherwise the caller records a FAIL ("log rotated, read by hand"), never a pass."""
    if not rec or 'ino' not in rec:
        return '', f'no inode recorded with the {path.name} offset'
    ino, off = rec['ino'], rec.get('offset', 0)
    cur = path.stat() if path.exists() else None
    sibs = [p for p in rotated_siblings(path) if p.exists()]
    if ino is None:                                          # the log did not exist at the record
        late = [p.name for p in sibs if p.stat().st_mtime >= rec.get('t', 0)]
        if late:
            return '', f'{path.name} was absent at the record and rotated since ({late[0]}): read by hand'
        return (tail_bytes(path, 0) if cur else ''), None
    if cur and cur.st_ino == ino:
        if cur.st_size >= off:
            return tail_bytes(path, off), None
        return '', f'{path.name} is shorter than the recorded offset (truncated in place): read by hand'
    hit = [i for i, p in enumerate(sibs) if p.stat().st_ino == ino]
    if not hit:
        return '', f'{path.name} was rotated and the rotated file cannot be identified (renamed twice or pruned): read by hand'
    first = sibs[hit[0]]
    if first.stat().st_size < off:
        return '', f'{first.name} is shorter than the recorded offset: read by hand'
    parts = [tail_bytes(first, off)] + [tail_bytes(p, 0) for p in sibs[hit[0] + 1:]] + [tail_bytes(path, 0) if cur else '']
    return '\n'.join(x.rstrip('\n') for x in parts if x) + '\n', None


def install_lines(path, rec):
    """quitAndInstall lines in main.log since rec: (count, problem); count is None when problem is set."""
    text, problem = read_since(path, rec)
    if problem:
        return None, problem
    return sum(INSTALL_MARK in l for l in text.splitlines()), None


def live_files(ctx):
    """Files a running daemon or GUI holds: databases, WAL/SHM/journal files, the pid file and the daemon log."""
    out = []
    for root in (ctx.paseo_home, ctx.userdata):
        if not root.is_dir():
            continue
        for dp, dns, fns in os.walk(root, followlinks=False):
            for n in fns:
                if LIVE_FILE_RE.search(n) and stat.S_ISREG(os.lstat(os.path.join(dp, n)).st_mode):
                    out.append(os.path.join(dp, n))
    return sorted(out)


def is_shipit(p, txt):
    """H-1: a ShipIt process by its executable (argv[0] or lsof txt), never by a substring of the command line, so a
    grep or tail whose arguments name ShipIt is not taken for it."""
    return (p['cmd'].split(' ', 1)[0].endswith(SHIPIT_MARK)
            or any(x.endswith(SHIPIT_MARK) for x in txt.get(p['pid'], [])))


def shipit_ok(ctx, gui_pids=(), procs=None, txt=None, expect_state_sha=None):
    """The 'ShipIt not armed' facts. Returns (ok, facts).
    Rev 20 (Lesson 7 / L8): launchctl print rc 113 ('Could not find service "<svc>"' with empty stdout)
    is accepted as unloaded ONLY when ShipItState.plist still matches want_sha, no update.* dir exists,
    and no ShipIt process is running."""
    procs = ctx.ps() if procs is None else procs
    txt = ctx.txt_map() if txt is None else txt
    rc, out, err = ctx.launchctl_print(ctx.shipit_label)
    svc = ctx.shipit_label.rsplit('/', 1)[-1]
    unloaded = (rc == 113 and not out.strip() and f'Could not find service "{svc}"' in err)
    facts = {'launchctlRc': rc}
    if rc == 0:
        st = re.search(r'^\s*state = (.+)$', out, re.M)
        sub = re.search(r'path = \(submitted by Paseo\[(\d+)\]\)', out)
        le = re.search(r'last exit code = (-?\d+)', out)
        ep = re.search(r'endpoints = \{(.*?)\n\t\}', out, re.S)
        act = [int(x) for x in re.findall(r'active = (\d+)', ep[1])] if ep else []
        facts.update(state=st[1].strip() if st else None, lastExit=int(le[1]) if le else None, endpointActive=act,
                     submitter=int(sub[1]) if sub else None)
        ok = (facts['state'] == 'not running' and facts['lastExit'] == 0 and bool(act) and all(x == 0 for x in act)
              and not (sub and int(sub[1]) in gui_pids))
    elif unloaded:
        facts['state'] = 'unloaded'
        ok = True
    else:
        if err.strip():
            facts['launchctlErr'] = err.strip().splitlines()[-1][:200]
        ok = False
    sf = ctx.shipit_dir / 'ShipItState.plist'
    facts['stateSha256'] = sha_file(sf) if sf.exists() else None
    staged = sorted(p.name for p in ctx.shipit_dir.glob('update.*')) if ctx.shipit_dir.exists() else []
    running = [p['pid'] for p in procs if is_shipit(p, txt)]
    facts.update(staged=staged, shipitPids=running)
    want_sha = ctx.expect['shipit_state_sha'] if expect_state_sha is None else expect_state_sha
    ok = ok and facts['stateSha256'] == want_sha and not staged and not running
    return ok, facts


def pending_facts(ctx):
    z = ctx.pending_dir / ctx.expect['pending_name']
    names = sorted([p.name, p.stat().st_size] for p in ctx.pending_dir.iterdir()) if ctx.pending_dir.is_dir() else []
    info = ctx.pending_dir / 'update-info.json'
    return {'names': names, 'zipSha256': sha_file(z) if z.is_file() and not z.is_symlink() else None,
            'infoSha256': sha_file(info) if info.is_file() and not info.is_symlink() else None,
            'extraSha256': {
                name: sha_file(path) if path.is_file() and not path.is_symlink() else None
                for name in ctx.expect['pending_extra_sha256']
                for path in (ctx.pending_dir / name,)
            }}


def pending_matches_expected(ctx, pf):
    """L4 / M3.1: pin both the pending ZIP SHA-256 and the exact list of entry names in the pending dir."""
    want_names = ctx.expect.get('pending_names')
    got_names = [n for n, _ in pf['names']]
    names_ok = True if want_names is None else (got_names == sorted(want_names))
    want_info = ctx.expect['pending_info_sha']
    return (pf['zipSha256'] == ctx.expect['pending_sha'] and names_ok
            and (want_info is None or pf['infoSha256'] == want_info)
            and pf['extraSha256'] == ctx.expect['pending_extra_sha256'])


def offline_helper():
    return pinned_helper(OFFLINE_HELPER, OFFLINE_HELPER_SHA256, 'offline connectivity')


def offline_status(raw):
    return offline_helper().status(raw)


def offline_ok(raw):
    return offline_status(raw) == 'offline'


def common_checks(ctx, installed):
    """Preconditions shared by every step. installed: 'old' | 'new' | None (skip the installed-app check)."""
    ok = True
    zip_ok = (ctx.zip.is_file()
              and (ctx.expect.get('zip_size') is None or ctx.zip.stat().st_size == ctx.expect['zip_size'])
              and sha_file(ctx.zip) == ctx.expect['zip_sha'])
    ok &= ctx.check('v0.21.1 fork 14 ZIP re-hashes to the bound SHA and size', zip_ok,
                    size=ctx.zip.stat().st_size if ctx.zip.is_file() else None)
    if installed:
        label = 'pinned vendor (version, app.asar SHA, CDHash, expected update feed)' if installed == 'old' else \
                'fork 14 (0.21.1) (version, app.asar SHA, CDHash, no app-update.yml)'
        iok, ifacts = bundle_identity_ok(ctx, ctx.app, installed)
        ok &= ctx.check(f'installed app is {label}', iok, **ifacts)
    rok, rfacts = bundle_identity_ok(ctx, ctx.rollback_copy, 'old')
    ok &= ctx.check(f'rollback copy at {ctx.rollback_copy} is verified pinned vendor (version, app.asar SHA, CDHash, expected update feed)',
                    rok, **rfacts)
    if (ctx.beta2 / 'Contents/Info.plist').is_file():
        bv = plist_of(ctx.beta2).get('CFBundleShortVersionString')
        ctx.say('NOTE', f'beta2 bundle present ({bv}); not required for this cutover')
    pf = pending_facts(ctx)
    ok &= ctx.check(f"pending updater dir ({ctx.expect['pending_name']} and entry names) matches recorded state",
                    pending_matches_expected(ctx, pf), **pf)
    procs, txt = ctx.ps(), ctx.txt_map()
    sok, sf = shipit_ok(ctx, [p['pid'] for p in any_gui_procs(ctx, procs, txt)], procs, txt)
    ok &= ctx.check('ShipIt not armed or running (post-install state unchanged, no update.* dir)', sok, **sf)
    rc, _, _ = ctx.launchctl_print(ctx.login_label)
    ctx.say('NOTE', 'login LaunchAgent com.djbclark.paseo-desktop '
            + ('is loaded: do NOT log out or in until the cutover ends; verify KeepAlive is absent/false before starting'
               if rc == 0 else 'is not loaded'))
    return bool(ok)


def _stopped_blockers(ctx, port):
    """Quiet probe of stopped-state blockers without logging."""
    procs, txt = ctx.ps(), ctx.txt_map()
    pp = paseo_procs(ctx, procs, txt)
    guis_any = any_gui_procs(ctx, procs, txt)
    pf = read_pidfile(ctx)
    pid_alive = bool(pf and pf.get('pid') and any(p['pid'] == pf['pid'] for p in procs))
    files = live_files(ctx)
    holders = {pid: v for pid, v in (ctx.open_holders(files) if files else {}).items() if pid != os.getpid()}
    ls = ctx.listeners(port)
    return pp, guis_any, pid_alive, holders, ls


def _is_only_transient_helpers(pp, guis_any, pid_alive, holders, ls):
    """True when the sole blocker is one or more non-daemon Paseo Helper processes exiting."""
    return (not guis_any and not pid_alive and not holders and not ls and bool(pp)
            and all(not p['cmd'].startswith(PASEO_TITLES) and 'Paseo Helper' in p['cmd'] for p in pp))


def _wait_for_stopped_settle(ctx, port, max_sec, only_helpers=False):
    """Poll quietly until stopped blockers clear or max_sec elapses. Never waits if a GUI is present.
    When only_helpers=True (launch --apply lesson 2), waits only while solely Paseo Helper processes remain."""
    if max_sec <= 0:
        return
    t_end = ctx.mono() + max_sec
    waited = False
    while True:
        pp, guis_any, pid_alive, holders, ls = _stopped_blockers(ctx, port)
        if not (pp or guis_any or pid_alive or holders or ls):
            if waited:
                ctx.say('NOTE', 'transient Paseo process(es) exited during settle wait')
            return
        if guis_any:
            return
        if only_helpers and not _is_only_transient_helpers(pp, guis_any, pid_alive, holders, ls):
            return
        rem = t_end - ctx.mono()
        if rem <= 0:
            return
        if not waited:
            ctx.say('NOTE', f'waiting up to {max_sec} s for transient Paseo process(es) to finish exiting')
            waited = True
        ctx.sleep(min(POLL_SEC, rem))


def stopped_checks(ctx, port, run=None, rollback=False, for_launch=False):
    """No Paseo process (by title, bundle path or mapped executable), no Paseo GUI from any bundle (L2), the pid
    file's pid is dead, no process holds a profile database/WAL/pid/log file open, and nothing listens on the daemon
    port. run/rollback only pick the text printed when the installed GUI is back (M-A)."""
    procs, txt = ctx.ps(), ctx.txt_map()
    pp = paseo_procs(ctx, procs, txt)
    ok = ctx.check('no Paseo process is running (titles, bundle paths, lsof txt; dev Electron ignored)', not pp,
                   procs=brief(pp, txt))
    guis_any = any_gui_procs(ctx, procs, txt)
    ok &= ctx.check('no Paseo GUI process from any bundle is running (including aside/snapshot/rollback copies)',
                    not guis_any, guis=brief(guis_any, txt))
    gui_reappeared(ctx, procs, txt, run, rollback)
    pf = read_pidfile(ctx)
    pid_alive = bool(pf and pf.get('pid') and any(p['pid'] == pf['pid'] for p in procs))
    if pf and pf.get('pid'):
        ok &= ctx.check('daemon pid file names a dead pid', not pid_alive, pid=pf['pid'])
    files = live_files(ctx)
    holders = {pid: v for pid, v in (ctx.open_holders(files) if files else {}).items() if pid != os.getpid()}
    ok &= ctx.check(f'no process holds a profile database, WAL/SHM/journal, pid or daemon log file open ({len(files)} files)',
                    not holders, holders=[{'pid': pid, 'files': sorted({os.path.basename(x) for x in v})[:5]}
                                          for pid, v in sorted(holders.items())])
    ls = ctx.listeners(port)
    ok &= ctx.check(f'nothing listens on port {port}', not ls, listeners=ls)
    if for_launch and (pp or guis_any or pid_alive or ls):
        ctx.say('STOP', 'A Paseo daemon or process is still running. Launch refuses while any Paseo process is live '
                        '(launching the fork 14 (0.21.1) GUI against a running desktop-managed daemon is refused; '
                        'if only a transient Paseo Helper is exiting, retry in a few seconds). '
                        'Stop the daemon first (RUNBOOK step 4: CS stop --run-dir "$RUN" --apply).')
    return bool(ok)


GUI_BACK_OLD = ('The installed pinned vendor Paseo GUI is running with the network on; do NOT quit it online '
                'without an explicit operator ruling. Do not open Paseo from the Dock, Spotlight or a notification '
                'until the launch step.')
BACK_NO_SNAP = ('quit it offline using RUNBOOK section IV (CS quit-gate --run-dir "$RUN" --target old --phase before, '
                'Cmd-Q, then --phase after), then repeat from step 3.')
BACK_SNAP = ('this run dir already holds a snapshot, and it is now stale (the reopened pinned vendor GUI and its daemon '
             'may have written to the profile). Never swap or roll back against it. Quit it offline with '
             'CS quit-gate --run-dir "$RUN" --target old --phase before, Cmd-Q, and then the after gate. '
             'Follow RUNBOOK "Fresh run dir", case b, and redo from step 1.')
GUI_BACK_NEW = ('A Paseo GUI from the swapped-in fork 14 (0.21.1) bundle is running before the launch step. Do NOT quit it '
                'online. Keep it running, change nothing, and call the lead.')
GUI_BACK_NEW_ROLLBACK = ('A Paseo GUI from the fork 14 (0.21.1) bundle is still running. Do NOT roll back while it runs '
                         'and do NOT quit it online. Quit it offline first using RUNBOOK section IV '
                         '(CS quit-gate --run-dir "$RUN" --phase before, Cmd-Q, then --phase after), then redo '
                         'steps 11 and 12 (stop its daemon if running, then rollback).')


def gui_back_text(ctx, run=None, rollback=False):
    is_old, _ = bundle_identity_ok(ctx, ctx.app, 'old')
    if not is_old:
        return GUI_BACK_NEW_ROLLBACK if rollback else GUI_BACK_NEW
    if rollback:
        return GUI_BACK_OLD + ' Do not roll back while it runs: keep it running, change nothing, and call the lead.'
    if run is None:
        return (GUI_BACK_OLD + ' If "$RUN/snapshot" does not exist yet: ' + BACK_NO_SNAP
                + ' If it exists: ' + BACK_SNAP)
    if (run / 'snapshot').exists() or done_marker(run, 'snapshot').exists():
        return GUI_BACK_OLD + ' Then: ' + BACK_SNAP
    return GUI_BACK_OLD + ' Then: ' + BACK_NO_SNAP


def gui_reappeared(ctx, procs, txt, run=None, rollback=False):
    """M-2: name the hazard when the offending process is a Paseo GUI."""
    if not any_gui_procs(ctx, procs, txt):
        return False
    ctx.say('STOP', gui_back_text(ctx, run, rollback))
    return True


def recheck_after_gate(ctx, port, run=None, rollback=False, for_launch=False):
    """L1: the live state may change while the approval dialog waits."""
    ctx.say('NOTE', 're-checking the stopped state after approval, before the first change')
    if not stopped_checks(ctx, port, run, rollback, for_launch=for_launch):
        raise Stop('a Paseo process, an open profile file or a listener appeared after the checks; nothing was changed')


def check_runbook_pin(ctx):
    """Rev 15: verify RUNBOOK.md next to this file matches the compiled-in RUNBOOK_SHA256 constant."""
    rb = sha_file(RUNBOOK) if RUNBOOK.is_file() else None
    want = ctx.expect['runbook_sha']
    if rb != want:
        raise Refused(f'{RUNBOOK.name} next to this file hashes to {rb}, expected pinned {want}')


def _log_approval(run, step, outcome):
    """Log each approval outcome (step, outcome, UTC) into $RUN/approvals.jsonl; never logs secrets."""
    if run is not None and run.is_dir():
        p = run / 'approvals.jsonl'
        rec = {'utc': utcnow(), 'step': step, 'outcome': outcome}
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, 'a', encoding='utf-8') as fh:
            fh.write(json.dumps(rec) + '\n'); fh.flush(); os.fsync(fh.fileno())
        os.chmod(p, 0o600)
        return True
    return False


def approve(ctx, step, lines, run=None):
    """Require a fresh Allow dialog even during a routine approval window."""
    body = lines if isinstance(lines, str) else ' '.join(str(x) for x in lines)
    if '\n' in body or '\r' in body:
        _log_approval(run, step, 'invalid-newlines')
        raise ApprovalDenied(f'{step}: approval dialog text must not contain newlines; nothing was changed')
    exe_sha = sha_file(pathlib.Path(__file__).resolve())[:12]
    rb_sha = (sha_file(RUNBOOK) if RUNBOOK.is_file() else 'missing')[:12]
    zip_sha = str(ctx.expect.get('zip_sha') or '')[:12]
    cd = str(ctx.expect.get('new_cdhash') or '')[:12]
    text = f'paseo-cutover {step}: {body} [zip={zip_sha} cd={cd} exe={exe_sha} rb={rb_sha}]'
    if len(text) > DIALOG_CHAR_MAX or _dialog_cost(text) > DIALOG_COST_MAX:
        _log_approval(run, step, 'overlong')
        raise ApprovalDenied(f'{step}: approval dialog text exceeds limit ({len(text)} chars, cost {_dialog_cost(text)}); '
                             'nothing was changed')
    if not ctx.sudo_ask_available():
        _log_approval(run, step, 'unavailable')
        raise ApprovalDenied(f'{step}: sudo-ask unavailable; nothing was changed')
    ctx.say('NOTE', f'requesting a fresh Allow dialog for {step}: {text}')
    argv = [ctx.sudo_ask_path(), '--no-window', '-k', PRINTF, '%s\\n', text]
    try:
        p = ctx.run_approver(argv, _auth_env(), AUTH_TIMEOUT)
    except subprocess.TimeoutExpired:
        _log_approval(run, step, 'timeout')
        raise ApprovalDenied(f'{step}: approval timed out; nothing was changed')
    except OSError as e:
        _log_approval(run, step, 'error')
        raise ApprovalDenied(f'{step}: approval helper failed ({type(e).__name__}); nothing was changed')
    if p.returncode != 0:
        _log_approval(run, step, 'refused')
        raise ApprovalDenied(f'{step}: operator did not approve or the helper rejected the command (rc={p.returncode}); nothing was changed')
    logged = _log_approval(run, step, 'approved')
    return text, logged


def refuse_operator_terminal(ctx, what):
    """M3.4: shared operator-terminal check (TTY, no agent env markers, no Paseo ancestry). Raises Refused (exit 2)."""
    if not ctx.tty():
        raise Refused(f'{what} needs an operator terminal (stdin and stdout must be a TTY)')
    marks = sorted(
        k for k in ctx.environ
        if (k.startswith(ENV_PREFIXES) and k not in ROLLOUT_CONTROL_ENV) or k in ENV_EXACT
    )
    if marks:
        raise Refused(f'refusing inside an agent context ({", ".join(marks)} set); run through the clean-shell wrapper '
                      'CS of RUNBOOK step 0 (env -i)')
    procs, txt = ctx.ps(), ctx.txt_map()
    by = {p['pid']: p for p in procs}
    pid, seen = ctx.getppid(), set()
    while pid > 1 and pid in by and pid not in seen:
        seen.add(pid)
        if 'paseo' in by[pid]['cmd'].lower() or is_paseo(ctx, by[pid], txt):
            raise Refused(f'refusing inside Paseo ancestry (pid {pid}, {proc_label(by[pid], txt)})')
        pid = by[pid]['ppid']


def refuse_apply_context(ctx, run, step, lines, what='--apply'):
    """The gate every mutating command passes: runbook pin (exit 2), operator terminal (exit 2), a fresh Allow dialog (exit 3)."""
    check_runbook_pin(ctx)
    refuse_operator_terminal(ctx, what)
    ctx.open_log(run)
    return approve(ctx, step, lines, run=run)


def done_marker(run_dir, name):
    return run_dir / f'{name}.done.json'


def need_done(ctx, run_dir, name):
    f = done_marker(run_dir, name)
    if not ctx.check(f'{name} step already done (marker {f.name})', f.exists()):
        raise Stop(f'run `{name}` first')
    return json.loads(f.read_text())


def utcnow():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def write_done(run_dir, name, data):
    f = done_marker(run_dir, name)
    fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as fh:
        json.dump({'utc': utcnow(), **data}, fh, indent=1, default=str)


def write_json_atomic(path, data):
    tmp = path.with_name(f'.{path.name}.{os.getpid()}.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as fh:
        json.dump(data, fh, indent=1, default=str); fh.flush(); os.fsync(fh.fileno())
    os.replace(tmp, path)


def _read_json_dict(path):
    """R4: read a JSON object safely; return None if missing, symlink, unreadable, empty, or corrupt."""
    try:
        if os.path.islink(path):
            return None
        d = json.loads(path.read_text())
        return d if isinstance(d, dict) else None
    except (OSError, ValueError):
        return None


def write_json_first_wins(path, data):
    """R4: atomic first-writer-wins via O_EXCL temp file + os.link (never replaces an existing file or symlink).
    Returns (created: bool, utc: str | None)."""
    tmp = path.with_name(f'.{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as fh:
            json.dump(data, fh, indent=1, default=str)
            fh.flush(); os.fsync(fh.fileno())
        try:
            os.link(tmp, path)
            return True, data.get('utc')
        except FileExistsError:
            rec = _read_json_dict(path)
            return False, (rec.get('utc') if rec else 'UNREADABLE')
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def same_volume(*paths):
    return len({os.stat(p).st_dev for p in paths}) == 1


def ditto(src, dst):
    r = subprocess.run(['/usr/bin/ditto', str(src), str(dst)], capture_output=True, text=True, timeout=3600)
    if r.returncode != 0:
        # ditto cannot copy a unix socket (found on a fake, 2026-11-20): rc 1 with 'Operation not supported on socket'
        # lines is tolerated ONLY when every error line is that; the per-file manifest comparison then proves the rest.
        lines = [l for l in r.stderr.splitlines() if l.strip()]
        if not lines or not all('on socket' in l for l in lines):
            raise Stop(f'ditto {src} failed: rc={r.returncode} {r.stderr.strip()[-200:]}')


def save_manifest(path, man):
    with open(path, 'x', encoding='utf-8') as f:
        json.dump(man, f, indent=0, sort_keys=True)
    os.chmod(path, 0o600)
    with open(str(path) + '.sha256', 'x', encoding='utf-8') as f:
        for k, v in sorted(man.items()):
            if v['t'] == 'f':
                f.write(f'{v["sha256"]}  {k}\n')
    os.chmod(str(path) + '.sha256', 0o600)


def _allowed_macosx_metadata(name, mode):
    """Allow ditto --sequesterRsrc AppleDouble entries strictly confined to Paseo.app."""
    parts = name.rstrip('/').split('/')
    if '' in parts or '.' in parts or '..' in parts:
        return False
    fmt = stat.S_IFMT(mode)
    if name in ('__MACOSX/', '__MACOSX/Paseo.app/'):
        return fmt in (0, stat.S_IFDIR)
    if name == '__MACOSX/._Paseo.app':
        return fmt in (0, stat.S_IFREG)
    if not name.startswith('__MACOSX/Paseo.app/'):
        return False
    if name.endswith('/'):
        return fmt in (0, stat.S_IFDIR)
    leaf = parts[-1]
    return leaf.startswith('._') and leaf[2:] not in ('', '.', '..') and fmt in (0, stat.S_IFREG)


def zip_entry_problems(path):
    """Require an archive tree confined to the app, including during extraction."""
    bad = []
    links = set()
    names = set()
    with zipfile.ZipFile(path) as z:
        for i in z.infolist():
            n = i.filename
            mode = i.external_attr >> 16
            in_app = n == 'Paseo.app/' or n.startswith('Paseo.app/')
            in_meta = n.startswith('__MACOSX/') and _allowed_macosx_metadata(n, mode)
            if n.startswith('/') or '\\' in n or '..' in n.split('/') or not (in_app or in_meta):
                bad.append(['name', n[:100]])
                continue
            key = unicodedata.normalize('NFD', n.rstrip('/')).casefold()
            if key in names:
                bad.append(['duplicate', n[:100]])
            names.add(key)
            if stat.S_ISLNK(mode):
                t = z.read(i).decode('utf-8', 'replace')
                links.add(key)
                if not t or t.startswith('/') or '\\' in t or '..' in t.split('/'):
                    bad.append(['symlink', n[:100]])
    for name in sorted(names):
        check_name = name[len('__macosx/'):] if name.startswith('__macosx/') else name
        if any(str(parent) in links for parent in pathlib.PurePosixPath(check_name).parents):
            bad.append(['symlink parent', name[:100]])
    return bad


def write_baseline(ctx, run, name, ready_target=None):
    b = {'utc': utcnow(), 'epoch': time.time(),
         'mainlog': log_rec(ctx.mainlog), 'daemonlog': log_rec(ctx.daemonlog),
         'pending': pending_facts(ctx),
         'diag': {str(d): sorted(p.name for p in d.iterdir()) for d in ctx.diag_dirs if d.is_dir()},
         'shipitState': sha_file(ctx.shipit_dir / 'ShipItState.plist') if (ctx.shipit_dir / 'ShipItState.plist').exists() else None}
    if ready_target is not None and not ctx.test:
        b['readiness'] = launch_readiness(ctx, run, ready_target)
    write_json_atomic(run / name, b)
    ctx.say('NOTE', f'recorded {name}')


def check_run_dir(ctx, run_arg):
    """L4/L10: RUN lives directly under ~/Library/Application Support/paseo-cutover (0700), never under the agent
    reports, rollback dir, a source tree or a snapshot source, no symlink in its path, on the /Applications volume."""
    ctx.check_test_path(run_arg)
    absr = os.path.abspath(run_arg)
    run = pathlib.Path(absr)
    if os.path.realpath(absr) != absr:
        raise Refused('the run dir path contains a symlink')
    for f in ctx.forbidden_run_roots:
        if under(run, f):
            raise Refused(f'the run dir must not lie under {f}')
    base = ctx.run_base
    if not base.is_dir() or base.is_symlink():
        raise Refused(f'create the run base first (RUNBOOK step 0): mkdir -m 700 {shlex.quote(str(base))}')
    if run.parent != base:
        raise Refused(f'the run dir must be a directory directly under {base}')
    st = base.stat()
    if stat.S_IMODE(st.st_mode) != 0o700 or st.st_uid != os.getuid():
        raise Refused(f'{base} must be mode 0700 and owned by you')
    if run.exists():
        st = run.lstat()
        if not stat.S_ISDIR(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o700 or st.st_uid != os.getuid():
            raise Refused('the run dir must be a directory, mode 0700, owned by you')
    if os.stat(run.parent).st_dev != os.stat(ctx.apps).st_dev:
        raise Refused('the run dir is not on the same volume as /Applications (renames would not be atomic)')
    return run


# ---- subcommands ------------------------------------------------------------------------------------------------
def print_version(ctx):
    """Rev 16: print live executor self-hash, RUNBOOK hash (and pin status), and pinned build constants."""
    exe = sha_file(pathlib.Path(__file__).resolve())
    rb = sha_file(RUNBOOK) if RUNBOOK.is_file() else None
    want_rb = ctx.expect['runbook_sha']
    ready = sha_file(READY_HELPER) if READY_HELPER.is_file() else None
    print('cutover_steps.py rev 43')
    print(f'executor_sha256: {exe}')
    print(f'runbook_sha256:  {rb} (pinned: {want_rb}, match: {rb == want_rb})')
    print(f'zip_sha256:      {ctx.expect["zip_sha"]}')
    print(f'new_cdhash:      {ctx.expect["new_cdhash"]}')
    print(f'ready_sha256:    {ready} (pinned: {READY_HELPER_SHA256}, match: {ready == READY_HELPER_SHA256})')
    return 0


def cmd_stop_check(ctx, a):
    exe_sha = sha_file(pathlib.Path(__file__).resolve())
    rb_sha = sha_file(RUNBOOK) if RUNBOOK.is_file() else None
    ctx.say('NOTE', f'self-hash executor={exe_sha} runbook={rb_sha}')
    ctx.say('NOTE', 'step 4 (`CS stop --run-dir "$RUN" --apply`) stops the live daemon after a fresh Allow dialog; '
                    'this subcommand only checks and prints.')
    ok = common_checks(ctx, 'old')
    run = getattr(a, 'run', None)
    if a.expect_stopped:
        ok &= stopped_checks(ctx, a.port, run)
        if ok:
            if run is not None and run.is_dir():
                write_json_atomic(run / 'stopped-state.json', {
                    'utc': utcnow(), 'source': 'stop-check --expect-stopped', 'port': a.port,
                })
                ctx.say('NOTE', 'recorded stopped-state.json in $RUN (satisfies snapshot stopped-state precondition)')
                print('\nSTOPPED. Next: CS snapshot --run-dir "$RUN"')
            else:
                print('\nSTOPPED. No marker recorded. Repeat with --run-dir "$RUN" before snapshot.')
        return 0 if ok else 1
    procs, txt = ctx.ps(), ctx.txt_map()
    guis = any_gui_procs(ctx, procs, txt)
    ok &= ctx.check('no Paseo GUI process is running (if a pinned vendor GUI is running, follow '
                    'RUNBOOK "A pinned vendor GUI is already running before step 4")',
                    not guis, guis=brief(guis, txt))
    if guis:
        gui_reappeared(ctx, procs, txt)
    # L5 / N4 / R4: when --run-dir is passed, report if missing; when checks pass, atomic first-writer-wins (temp + os.link)
    if run is not None:
        if not run.is_dir():
            ctx.say('NOTE', f'run dir {run} does not exist yet: pre-cutover-mainlog.json was NOT recorded '
                            '(create $RUN per RUNBOOK step 0 first)')
        elif ok:
            pc = run / 'pre-cutover-mainlog.json'
            created, kept_utc = write_json_first_wins(pc, {'utc': utcnow(), 'mainlog': log_rec(ctx.mainlog)})
            if created:
                ctx.say('NOTE', f'recorded pre-cutover-mainlog.json in $RUN (utc={kept_utc}; fallback baseline for any pre-cutover quit)')
            else:
                ctx.say('NOTE', f'pre-cutover-mainlog.json already exists in $RUN (first record kept, utc={kept_utc}; '
                                'never moved forward; if step 3 ran many hours earlier or the record is unreadable, '
                                'start a fresh run dir per RUNBOOK step 0)')
    # Record live daemon facts as found (live daemon is pinned vendor or already stopped)
    pf = read_pidfile(ctx)
    ctx.say('NOTE', f'daemon pid file (as found): {pf}')
    ver = None
    for lf in [ctx.daemonlog] + list(reversed(rotated_siblings(ctx.daemonlog))):     # M-1: newest rotated file next
        if lf.exists():
            sz = lf.stat().st_size
            vs = re.findall(r'daemonVersion"?\s*[:=]\s*"?([0-9][0-9A-Za-z.\-]*)', tail_bytes(lf, max(0, sz - 2_000_000)))
            if vs:
                ver = vs[-1]
                break
    ctx.say('NOTE', f'daemon version per log tail (as found): {ver or "unknown"}')
    pp = paseo_procs(ctx, procs, txt)
    ls = ctx.listeners(a.port)
    ctx.say('NOTE', f'live Paseo processes (as found): {len(pp)}, port {a.port} listeners: {ls}', procs=brief(pp, txt))
    if pp or ls:
        ctx.say('NOTE', 'IMPACT (definite): step 4 (`CS stop --run-dir "$RUN" --apply`) stops this daemon without '
                        '--keep-terminals. Every running agent inside Paseo, including the lead, stops mid-turn, and '
                        'every Paseo terminal closes. Nothing runs again until the fork 14 (0.21.1) app starts its own '
                        'daemon in step 8. Proceed only after the quiet gate (all leads idle).')
    print('\nNext (step 4, after the quiet gate; requires a fresh Allow dialog):')
    print('  1. check:  CS stop --run-dir "$RUN"')
    print('  2. apply:  CS stop --run-dir "$RUN" --apply')
    return 0 if ok else 1


def _write_text_atomic(path, text):
    tmp = path.with_name(f'.{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as fh:
        fh.write(text); fh.flush(); os.fsync(fh.fileno())
    os.replace(tmp, path)


def pinned_helper(path, digest, label):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise Refused(f'{label} helper must be a regular file')
        data = handle.read()
    if hashlib.sha256(data).hexdigest() != digest:
        raise Refused(f'{label} helper differs from its reviewed pin')
    from types import ModuleType
    helper = ModuleType(path.stem)
    exec(compile(data, str(path), 'exec'), helper.__dict__)
    return helper


def quiet_helper():
    return pinned_helper(QUIET_HELPER, QUIET_HELPER_SHA256, 'quiescence')


def ready_helper():
    return pinned_helper(READY_HELPER, READY_HELPER_SHA256, 'readiness')


def capture_path(run, target):
    return run / f'readiness-before-{target}.json'


def cmd_readiness_capture(ctx, a):
    refuse_operator_terminal(ctx, 'readiness-capture')
    check_runbook_pin(ctx)
    helper = ready_helper()
    try:
        captured = helper.capture(ctx.paseo_home, allow_stopped=a.target == 'old')
    except (helper.ReadinessError, OSError, ValueError, subprocess.SubprocessError) as error:
        raise Stop(f'readiness capture failed: {error}') from error
    captured['host_pin'] = ctx.expect['host_server_id_sha256']
    created, _ = write_json_first_wins(capture_path(a.run, a.target), captured)
    if not created:
        raise Refused('readiness capture already exists for this activation')
    ctx.open_log(a.run)
    ctx.say('NOTE', 'captured pre-activation Paseo supervisor', target=a.target,
            supervisor=captured['supervisor'], observed_worker_restarts=captured['observed_worker_restarts'])
    return 0


def launch_readiness(ctx, run, target):
    helper = ready_helper()
    try:
        before = helper.read_capture(capture_path(run, target))
        if before['host_pin'] != ctx.expect['host_server_id_sha256']:
            raise Refused('the pre-activation capture belongs to another Mac')
        return helper.arm(ctx.paseo_home, before)
    except (helper.ReadinessError, OSError, ValueError, KeyError, TypeError) as error:
        raise Refused(f'launch requires a usable pre-activation readiness capture: {error}') from error


def check_readiness(ctx, target, baseline):
    if target == 'old' and not offline_ok(ctx.net_raw()):
        raise Stop('vendor readiness must stay offline')
    helper = ready_helper()
    try:
        before = baseline['readiness']
        if before['host_pin'] != ctx.expect['host_server_id_sha256']:
            raise Refused('the launch baseline belongs to another Mac')
        ready = helper.wait_ready(ctx.paseo_home, before)
    except (helper.ReadinessError, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        ctx.say('STOP', f'READY STOP {error}', target=target)
        raise Stop('readiness failed; follow the runbook for this target') from error
    if target == 'old' and not offline_ok(ctx.net_raw()):
        raise Stop('vendor readiness lost its offline guard')
    if notice := helper.warning(ready):
        ctx.say('WARN', notice, target=target)
    ctx.say('OK', 'READY PASS supervisor published the worker endpoint', target=target, **ready)
    return ready


def cmd_readiness(ctx, a):
    refuse_operator_terminal(ctx, 'readiness')
    check_runbook_pin(ctx)
    ctx.open_log(a.run)
    name = 'launch-baseline.json' if a.target == 'new' else 'launch-baseline-old.json'
    baseline = json.loads((a.run / name).read_text())
    check_readiness(ctx, a.target, baseline)
    return 0


def quiet_approval_step(helper, receipt, mode):
    return f'quiet-{mode} {helper.receipt_binding(receipt)}'


def verify_quiet_approvals(helper, run, receipt):
    expected = {quiet_approval_step(helper, receipt, 'console')}
    if receipt['operator_proceed_sha256'] is not None:
        expected.add(quiet_approval_step(helper, receipt, 'override'))
    fd = os.open(run / 'approvals.jsonl', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'r', encoding='utf-8') as log:
        st = os.fstat(log.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
            raise helper.QuietGateError('quiescence approval log must be private and regular')
        approved = {record['step'] for record in map(json.loads, log) if record['outcome'] == 'approved'}
    if expected - approved:
        raise helper.QuietGateError('missing the fresh Allow approval bound to this quiescence receipt')


def quiet_listing(ctx):
    return ctx.run_paseo_cli(['ls', '-g', '--json', '--background', '--home', str(ctx.paseo_home)])


def quiet_evidence(ctx, run, *, live=False, fresh=False):
    helper = quiet_helper()
    host_id = ctx.expect['host_server_id_sha256']
    try:
        receipt = helper.verified_receipt(run, host_id, fresh=fresh)
        if not receipt.get('operator_console_sha256') or receipt.get('operator_message_id') is not None:
            raise helper.QuietGateError('missing Mac operator console approval')
        verify_quiet_approvals(helper, run, receipt)
        if live:
            current = helper.check_live(
                run, host_id, quiet_listing(ctx), mac=True,
                override=receipt['operator_proceed_sha256'] is not None, fresh=False,
            )
            helper.same_live_evidence(receipt, current)
        return receipt
    except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired) as error:
        raise Refused(f'quiescence gate failed: {error}') from error


def quiet_run(a):
    return a.run / 'rollback-quiescence' if a.recovery else a.run


def quiet_override_description(receipt):
    if receipt['operator_proceed_sha256'] is not None:
        return 'QUIESCENCE OVERRIDE: ' + quiet_helper().describe(receipt['readout']) + '. '
    return ''


def cmd_quiet_gate(ctx, a):
    refuse_operator_terminal(ctx, 'quiet-gate')
    check_runbook_pin(ctx)
    run = quiet_run(a)
    if not run.is_dir() or run.is_symlink() or run.stat().st_uid != os.getuid() or stat.S_IMODE(run.stat().st_mode) != 0o700:
        raise Refused('create the private run directory before the quiet gate')
    helper = quiet_helper()
    receipt_path = run / helper.RECEIPT
    if receipt_path.exists() or receipt_path.is_symlink():
        raise Refused('quiescence already recorded for this run; use quiet-check or begin a new private run while online')
    try:
        host_id = ctx.expect['host_server_id_sha256']
        receipt = helper.check_live(run, host_id, quiet_listing(ctx), mac=True, override=a.override)
        ctx.open_log(run)
        scope = f'Host {host_id[:12]}, run {helper.receipt_binding(receipt)}.'
        approve(
            ctx, quiet_approval_step(helper, receipt, 'console'),
            f'Confirm you are at this Mac console and will remain available while it is offline. {scope}',
            run=run,
        )
        if a.override:
            approve(
                ctx, quiet_approval_step(helper, receipt, 'override'),
                f'{quiet_override_description(receipt)}Permit cutover despite this activity. {scope}', run=run,
            )
        confirmed = helper.check_live(run, host_id, quiet_listing(ctx), mac=True, override=a.override, fresh=False)
        helper.same_live_evidence(receipt, confirmed)
        verify_quiet_approvals(helper, run, receipt)
        created, _ = write_json_first_wins(receipt_path, receipt)
        if not created:
            raise helper.QuietGateError('another quiescence receipt now exists; use a new run directory')
    except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired) as error:
        raise Refused(f'quiescence gate failed: {error}') from error
    ctx.say('NOTE', (quiet_override_description(receipt) or 'QUIET PASS. ') + 'Run the supervisor-aware drain next.')
    return 0


def cmd_quiet_check(ctx, a):
    refuse_operator_terminal(ctx, 'quiet-check')
    check_runbook_pin(ctx)
    receipt = quiet_evidence(ctx, quiet_run(a), live=True, fresh=True)
    ctx.say('NOTE', (quiet_override_description(receipt) or 'QUIET PASS. ')
            + 'Enter the offline interval only with the operator at the console.')
    return 0


def cmd_stop(ctx, a):
    """Rev 16: step 4 scripted daemon stop. Preconditions -> non-empty agent list (L2) -> a fresh Allow dialog ->
    daemon stop -> settle poll (L1) -> stopped checks -> stop.done.json."""
    run = a.run
    ok = common_checks(ctx, 'old')
    procs, txt = ctx.ps(), ctx.txt_map()
    guis = any_gui_procs(ctx, procs, txt)
    ok &= ctx.check('no Paseo GUI process from any bundle is running', not guis, guis=brief(guis, txt))
    if guis:
        gui_reappeared(ctx, procs, txt, run)
    ok &= ctx.check('stop not yet applied (no stop.done.json)', not done_marker(run, 'stop').exists())
    cli = ctx.app / 'Contents/Resources/bin/paseo'
    ok &= ctx.check(f'installed Paseo CLI exists at {cli}', cli.is_file() and not cli.is_symlink())
    if not ok:
        return 1
    if not a.apply:
        print(f'\nCHECK ONLY (nothing written). It would save the agent list to {run}/pre-stop-agents.json, '
              f'ask for a fresh Allow dialog, run `daemon stop --home {ctx.paseo_home}` (no --force, no --keep-terminals), '
              f'verify stopped checks, and write stop.done.json.')
        return 0
    check_runbook_pin(ctx)
    refuse_operator_terminal(ctx, '--apply')
    receipt = quiet_evidence(ctx, run, live=True)
    ctx.open_log(run)
    # (a) Save and validate non-empty JSON agent list BEFORE requesting a fresh Allow dialog (rev 15 L2)
    try:
        r_ls = ctx.run_paseo_cli(['ls', '-a', '-g', '--json', '--home', str(ctx.paseo_home)], timeout=60)
    except (subprocess.TimeoutExpired, OSError) as e:
        raise Stop(f'paseo ls failed ({type(e).__name__}); daemon was not stopped by this run')
    raw = (r_ls.stdout or '').strip()
    try:
        pre_stop_ids = parse_agent_ids(raw) if r_ls.returncode == 0 else set()
    except ValueError:
        pre_stop_ids = set()
    if not ctx.check('pre-stop agent list is a nonempty array of agent records',
                     bool(pre_stop_ids), rc=r_ls.returncode):
        raise Stop('failed to save a valid non-empty pre-stop agent list; daemon was not stopped by this run')
    agents_file = run / 'pre-stop-agents.json'
    _write_text_atomic(agents_file, raw + '\n')
    pre_quit_file = run / 'pre-stop-agents.pre-quit.json'
    if not pre_quit_file.exists() and not pre_quit_file.is_symlink():
        _write_text_atomic(pre_quit_file, raw + '\n')
    ctx.say('NOTE', f'saved {agents_file.name} ({len(raw)} bytes)')
    # (b) a fresh Allow dialog with plain-words consequence
    approve(ctx, 'stop', quiet_override_description(receipt) + DIALOG_LINES['stop'], run=run)
    # Re-check no Paseo GUI appeared while waiting for the Allow dialog
    procs2, txt2 = ctx.ps(), ctx.txt_map()
    if any_gui_procs(ctx, procs2, txt2):
        gui_reappeared(ctx, procs2, txt2, run)
        raise Stop('a Paseo GUI appeared while waiting for approval; daemon was NOT stopped')
    quiet_evidence(ctx, run, live=True)
    # (c) Stop the daemon (no --force, no --keep-terminals)
    try:
        r_stop = ctx.run_paseo_cli(['daemon', 'stop', '--home', str(ctx.paseo_home)], timeout=60)
    except (subprocess.TimeoutExpired, OSError) as e:
        raise Stop(f'daemon stop failed ({type(e).__name__}); check stopped state and do NOT start any daemon without snapshot.done.json')
    if not ctx.check('daemon stop exited 0', r_stop.returncode == 0,
                     rc=r_stop.returncode, err=(r_stop.stderr or '').strip()[-200:]):
        raise Stop('daemon stop returned non-zero; check stopped state and do NOT start any daemon without snapshot.done.json')
    # (d) Settle briefly for exiting Paseo Helper terminal workers / WAL handles (rev 15 L1), then verify stopped checks
    _wait_for_stopped_settle(ctx, a.port, STOP_SETTLE_SEC, only_helpers=False)
    if not stopped_checks(ctx, a.port, run):
        raise Stop('daemon stop ran, but stopped checks failed; wait a few seconds and run '
                   '`CS stop-check --run-dir "$RUN" --expect-stopped`; do NOT start any Paseo daemon until '
                   'snapshot.done.json exists')
    write_done(run, 'stop', {'agentsFile': str(agents_file)})
    print('\nSTOPPED. Next: CS snapshot --run-dir "$RUN"')
    return 0


def cmd_snapshot(ctx, a):
    run = a.run
    ok = common_checks(ctx, 'old')
    ok &= stopped_checks(ctx, a.port, run)
    has_stop_record = done_marker(run, 'stop').exists() or (run / 'stopped-state.json').exists()
    ok &= ctx.check('daemon stop recorded (stop.done.json or stopped-state.json from `stop-check --run-dir "$RUN" --expect-stopped`)',
                    has_stop_record)
    snap = run / 'snapshot'
    ok &= ctx.check('run dir has no snapshot yet', not snap.exists() and not done_marker(run, 'snapshot').exists())
    srcs = {'paseo-home': ctx.paseo_home, 'userdata': ctx.userdata, APP_SNAP_NAME: ctx.app}
    sizes = {k: tree_size(v) for k, v in srcs.items() if v.exists()}
    ok &= ctx.check('all three sources exist', len(sizes) == 3, missing=[k for k in srcs if k not in sizes])
    if ctx.app.is_dir() and ctx.rollback_copy.is_dir():
        rb_diffs = diff_manifests(manifest(ctx.app), manifest(ctx.rollback_copy))
        ok &= ctx.check('rollback copy matches installed pinned vendor bundle, per-file SHA-256',
                        not rb_diffs, diffs=rb_diffs[:10])
    need = 3 * sum(sizes.values())
    free = shutil.disk_usage(run if run.exists() else run.parent).free
    ok &= ctx.check('free disk >= 3 x (bundle + both profile roots)', free >= need, freeBytes=free, needBytes=need, sizes=sizes)
    ctx.say('NOTE', 'sockets, FIFOs and devices are recorded in the manifest but not copied')
    if not ok:
        return 1
    if not a.apply:
        print(f'\nCHECK ONLY (nothing written). It would copy {list(srcs)} into {snap} with ditto and hash both sides.')
        return 0
    _, logged = refuse_apply_context(ctx, run, 'snapshot', DIALOG_LINES['snapshot'])
    recheck_after_gate(ctx, a.port, run)
    run.mkdir(mode=0o700, exist_ok=True)
    if not logged:
        _log_approval(run, 'snapshot', 'approved')
    ctx.open_log(run)
    snap.mkdir(mode=0o700)
    result = {}
    for name, src in srcs.items():
        pre = manifest(src)
        dst = snap / name
        ditto(src, dst)
        post_src = manifest(src)
        copy = manifest(dst)
        if not ctx.check(f'{name}: source unchanged during the copy', not diff_manifests(pre, post_src)):
            raise Stop(f'{name}: source changed while copying; the daemon is not stopped')
        d = diff_manifests(pre, copy)
        if not ctx.check(f'{name}: copy matches the source, per-file SHA-256', not d, diffs=d[:10]):
            raise Stop(f'{name}: copy differs')
        save_manifest(run / f'manifest-{name}.json', copy)
        result[name] = {'files': sum(1 for v in copy.values() if v['t'] == 'f'), 'bytes': sizes[name],
                        'skippedNonRegular': sorted(k for k, v in pre.items() if v['t'] == 'x')}
    if not stopped_checks(ctx, a.port, run):
        raise Stop('a Paseo process, open profile file or listener appeared during the copy')
    write_done(run, 'snapshot', result)
    print(f'\nSNAPSHOT OK in {snap}. Next: stage')
    return 0


def cmd_stage(ctx, a):
    run = a.run
    need_done(ctx, run, 'snapshot')
    ok = common_checks(ctx, 'old')
    ok &= stopped_checks(ctx, a.port, run)
    stage, zcopy = run / 'stage', run / STAGE_ZIP_NAME
    ok &= ctx.check('no stage dir or ZIP copy yet', not stage.exists() and not zcopy.exists()
                    and not done_marker(run, 'stage').exists())
    if not ok:
        return 1
    if not a.apply:
        print(f'\nCHECK ONLY (nothing written). It would copy the ZIP to {zcopy}, re-hash the copy, check its entry names, '
              f'run `ditto -x -k` on the copy into {stage}, then verify bundle id, version, app.asar SHA, codesign, '
              f'pinned CDHash ({ctx.expect["new_cdhash"]}) and absence of app-update.yml.')
        return 0
    refuse_apply_context(ctx, run, 'stage', DIALOG_LINES['stage'])
    recheck_after_gate(ctx, a.port, run)
    ctx.open_log(run)
    with open(ctx.zip, 'rb') as src, os.fdopen(os.open(zcopy, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as dst:
        shutil.copyfileobj(src, dst, 1 << 20)
        dst.flush(); os.fsync(dst.fileno())
    csha = sha_file(zcopy)
    csize = zcopy.stat().st_size
    size_ok = ctx.expect.get('zip_size') is None or csize == ctx.expect['zip_size']
    if not ctx.check('the ZIP copy in RUN hashes to the bound SHA and size',
                     csha == ctx.expect['zip_sha'] and size_ok, copySha256=csha, copySize=csize):
        raise Stop('the ZIP copy differs from the bound SHA or size; nothing was extracted')
    bad = zip_entry_problems(zcopy)
    if not ctx.check('ZIP entries all under Paseo.app/, no "..", no absolute name, no symlink out of the bundle',
                     not bad, problems=bad[:5]):
        raise Stop('unsafe ZIP entry names; nothing was extracted')
    stage.mkdir(mode=0o700)
    r = subprocess.run(['/usr/bin/ditto', '-x', '-k', str(zcopy), str(stage)], capture_output=True, text=True, timeout=3600)
    if r.returncode != 0:
        raise Stop(f'ditto -x -k failed: {r.stderr.strip()[-200:]}')
    names = sorted(p.name for p in stage.iterdir())
    if not ctx.check('stage holds exactly Paseo.app', names == ['Paseo.app'], names=names):
        raise Stop('unexpected ZIP layout')
    app = stage / 'Paseo.app'
    info = plist_of(app)
    min_os = info.get('LSMinimumSystemVersion')
    min_os_ok = ctx.expect.get('min_os') is None or min_os is None or min_os == ctx.expect['min_os']
    ok = ctx.check('staged bundle id, version and minimum macOS version',
                   info.get('CFBundleIdentifier') == ctx.expect['bundle_id']
                   and info.get('CFBundleShortVersionString') == ctx.expect['new_version']
                   and min_os_ok,
                   version=info.get('CFBundleShortVersionString'), minOS=min_os)
    asar = app / 'Contents/Resources/app.asar'
    asar_sha = sha_file(asar) if asar.is_file() else None
    ok &= ctx.check('staged app.asar matches the recorded fork 14 (0.21.1) SHA',
                    asar_sha == ctx.expect['new_asar_sha'], asarSha256=asar_sha)
    ok &= ctx.check('codesign --verify --deep --strict on the staged bundle', ctx.codesign_ok(app))
    if ctx.expect.get('new_team'):
        team = ctx.team_identifier(app)
        ok &= ctx.check('staged bundle uses the pinned fork signing team',
                        team == ctx.expect['new_team'], team=team)
    if ctx.expect.get('new_signer_cn'):
        scn = ctx.signer_cn(app)
        ok &= ctx.check('staged bundle uses the pinned leaf Authority CN',
                        scn == ctx.expect['new_signer_cn'], signerCn=scn, expected=ctx.expect['new_signer_cn'])
    if ctx.expect.get('new_cert_sha256'):
        csha_cert = ctx.cert_sha256(app)
        ok &= ctx.check('staged bundle leaf certificate matches the pinned SHA-256',
                        bool(csha_cert) and csha_cert.lower() == ctx.expect['new_cert_sha256'].lower(),
                        certSha256=csha_cert, expected=ctx.expect['new_cert_sha256'])
    feed = app / 'Contents/Resources/app-update.yml'
    ok &= ctx.check('the staged bundle has no Contents/Resources/app-update.yml (publish: null, no update feed)',
                    not (feed.exists() or feed.is_symlink()))
    ok &= ctx.check('the staged bundle has a regular disable-app-updates marker',
                    has_update_disable_marker(app))
    cd = ctx.cdhash(app)
    ctx.say('NOTE', f'CDHash of the staged main executable (codesign -dvvv): {cd}')
    ok &= ctx.check('CDHash equals the pinned fork 14 (0.21.1) CDHash',
                    bool(cd) and cd.lower() == ctx.expect['new_cdhash'].lower(),
                    cdhash=cd, expected=ctx.expect['new_cdhash'])
    if a.expect_cdhash:
        ok &= ctx.check('CDHash equals --expect-cdhash', bool(cd) and cd.lower() == a.expect_cdhash.lower(), cdhash=cd)
    if not ok:
        raise Stop('staged bundle failed verification; nothing was moved')
    q_before = ctx.quarantine(app)
    q_cleared = False
    if q_before:
        cleared = ctx.clear_quarantine(app)
        q_after = ctx.quarantine(app)
        ok &= ctx.check('cleared com.apple.quarantine on verified staged bundle',
                        cleared and not q_after, cleared=cleared, quarantineAfter=q_after)
        ok &= ctx.check('codesign --verify --deep --strict still passes after clearing quarantine',
                        ctx.codesign_ok(app))
        q_cleared = cleared and not q_after
    else:
        ctx.say('NOTE', 'quarantine attribute on the staged bundle: absent')
    if not ok:
        raise Stop('staged bundle quarantine clearance failed; nothing was moved')
    man = manifest(app)
    save_manifest(run / 'manifest-stage.json', man)
    write_done(run, 'stage', {'files': sum(1 for v in man.values() if v['t'] == 'f'),
                              'quarantine': ctx.quarantine(app),
                              'quarantineWasPresent': q_before,
                              'quarantineCleared': q_cleared,
                              'zipCopySha256': csha, 'asarSha256': asar_sha, 'cdhash': cd})
    print('\nSTAGE OK. Next: swap')
    return 0


def profile_drift(ctx, run):
    """M-A: paseo-home and userdata against their snapshot manifests. Sockets/FIFOs (type 'x') and the names check 1c
    skips (pid, lock, socket, credential, daemon logs and their rotations) are ignored; any other change means a Paseo
    process wrote to the profile after the snapshot, so the snapshot is stale."""
    out = {}
    for name, root in (('paseo-home', ctx.paseo_home), ('userdata', ctx.userdata)):
        d = diff_manifests(json.loads((run / f'manifest-{name}.json').read_text()), manifest(root))
        d = [x for x in d if not PROFILE_SKIP_RE.search(x.split(': ', 1)[1].rsplit('/', 1)[-1])]
        if d:
            out[name] = d[:10]
    return out


def cmd_swap(ctx, a):
    run = a.run
    need_done(ctx, run, 'snapshot'); need_done(ctx, run, 'stage')
    if not ctx.check('swap not yet applied', not done_marker(run, 'swap').exists()):
        return 1
    ok = common_checks(ctx, 'old')
    ok &= stopped_checks(ctx, a.port, run)
    snap_app = json.loads((run / f'manifest-{APP_SNAP_NAME}.json').read_text())
    ok &= ctx.check('installed pinned vendor bundle still equals the snapshot copy, per-file SHA-256',
                    not diff_manifests(snap_app, manifest(ctx.app)))
    stage_app = run / 'stage/Paseo.app'
    stage_man = json.loads((run / 'manifest-stage.json').read_text())
    ok &= ctx.check('staged bundle still equals its manifest', not diff_manifests(stage_man, manifest(stage_app)))
    drift = profile_drift(ctx, run)
    ok &= ctx.check('paseo-home and userdata still equal their snapshot manifests (else the snapshot is stale: do not '
                    'swap; RUNBOOK "Fresh run dir", case b)', not drift, diffs=drift)
    old_dst = run / 'old' / APP_ASIDE_NAME
    ok &= ctx.check('aside destination free', not old_dst.exists())
    ok &= ctx.check('app, run and stage paths on one volume (renames are atomic)', same_volume(ctx.app, run, stage_app))
    print('\nBy hand, equivalent to --apply:')
    print(f'  mkdir -m 700 {shlex.quote(str(run / "old"))}')
    print(f'  mv {shlex.quote(str(ctx.app))} {shlex.quote(str(old_dst))}')
    print(f'  mv {shlex.quote(str(stage_app))} {shlex.quote(str(ctx.app))}')
    if not ok:
        return 1
    if not a.apply:
        print('\nCHECK ONLY (nothing written).')
        return 0
    quiet_evidence(ctx, run, fresh=False)
    refuse_apply_context(ctx, run, 'swap', DIALOG_LINES['swap'])
    quiet_evidence(ctx, run, fresh=False)
    recheck_after_gate(ctx, a.port, run)
    if diff_manifests(snap_app, manifest(ctx.app)) or diff_manifests(stage_man, manifest(stage_app)):
        raise Stop('installed or staged bundle changed while waiting for approval; no swap occurred')
    if profile_drift(ctx, run):
        raise Stop('profile changed while waiting for approval; no swap occurred')
    ctx.open_log(run)
    (run / 'old').mkdir(mode=0o700, exist_ok=True)
    os.rename(ctx.app, old_dst)
    try:
        os.rename(stage_app, ctx.app)
    except OSError as e:
        try:
            os.rename(old_dst, ctx.app)            # undo our own first rename only
        except OSError as e2:
            raise Stop(f'second rename failed ({e.strerror}) AND putting pinned vendor back failed ({e2.strerror}). '
                       f'{ctx.app} is MISSING. Run  ls -d {shlex.quote(str(ctx.app))}  and only if it reports nothing, '
                       f'by hand:  mv -n {shlex.quote(str(old_dst))} {shlex.quote(str(ctx.app))}  (L-G). Either way, '
                       f'then go to RUNBOOK step 12 (rollback, check first).')
        raise Stop(f'second rename failed ({e.strerror}); the pinned vendor bundle was put back at {ctx.app}; nothing else changed. '
                   f'RUNBOOK "Abort before the swap" (L-B).')
    ok = ctx.check('installed bundle now equals the staged manifest', not diff_manifests(stage_man, manifest(ctx.app)))
    new_ok, new_facts = bundle_identity_ok(ctx, ctx.app, 'new')
    ok &= ctx.check('installed bundle verifies as fork 14 (0.21.1) (app.asar SHA, CDHash, no app-update.yml)',
                    new_ok, **new_facts)
    ok &= ctx.check('aside pinned vendor bundle equals the snapshot copy', not diff_manifests(snap_app, manifest(old_dst)))
    write_done(run, 'swap', {'old': str(old_dst)})
    print('\nSWAP DONE. Next: launch' if ok else
          '\nSWAP DONE BUT A POST-CHECK FAILED: do not launch; go to RUNBOOK step 12 (rollback, check first).')
    return 0 if ok else 1


def cmd_launch(ctx, a):
    run = a.run
    if a.record_baseline and a.apply:
        raise Refused('--record-baseline is for a launch by hand; do not combine it with --apply')
    need_done(ctx, run, 'swap')
    ok = common_checks(ctx, 'new')
    ok &= stopped_checks(ctx, a.port, run, for_launch=True)
    stage_man = json.loads((run / 'manifest-stage.json').read_text())
    ok &= ctx.check('installed bundle equals the staged manifest', not diff_manifests(stage_man, manifest(ctx.app)))
    drift = profile_drift(ctx, run)
    ok &= ctx.check('paseo-home and userdata still equal their snapshot manifests (else: do not launch and call the lead; '
                    'a rollback would restore the older snapshot and keep the newer profile in RUN/failed)',
                    not drift, diffs=drift)
    ok &= ctx.check('no launch recorded yet (one launch only)', not done_marker(run, 'launch').exists())
    hand = ctx.launch_hand_cmd()
    print(f'\nOne launch only. By hand (instead of --apply):  CS launch --run-dir "$RUN" --record-baseline   then  {hand}')
    print('Then run CS readiness --run-dir "$RUN" --target new before the smoke listings.')
    if not ok:
        return 1
    if a.record_baseline:
        refuse_apply_context(ctx, run, 'launch-record-baseline', DIALOG_LINES['launch-record-baseline'], what='--record-baseline')
        ctx.open_log(run)
        write_baseline(ctx, run, 'launch-baseline.json', ready_target='new')
        write_done(run, 'launch', {'cmd': hand, 'manual': True})
        print(f'\nBASELINE RECORDED. Launch by hand now, once:  {hand}')
        return 0
    if not a.apply:
        print('\nCHECK ONLY (nothing written; the baseline is written by --apply right before the launch).')
        return 0
    refuse_apply_context(ctx, run, 'launch', DIALOG_LINES['launch'])
    # Lesson 2: if only a transient Paseo Helper is exiting after approval, wait briefly before recheck_after_gate
    _wait_for_stopped_settle(ctx, a.port, LAUNCH_HELPER_RETRY_SEC, only_helpers=True)
    try:
        recheck_after_gate(ctx, a.port, run, for_launch=True)
    except Stop as e:
        raise Stop(f'{e} (if only a transient Paseo Helper was exiting, retry in a few seconds)')
    # L3: re-verify installed bundle identity, staged manifest, and profile drift after the approval dialog waited
    re_id_ok, re_id_facts = bundle_identity_ok(ctx, ctx.app, 'new')
    if not ctx.check('post-approval: installed bundle still verifies as fork 14 (0.21.1)', re_id_ok, **re_id_facts):
        raise Stop('installed bundle identity changed while waiting for approval; nothing was launched')
    if not ctx.codesign_ok(ctx.app) or not has_update_disable_marker(ctx.app):
        raise Stop('installed signature or updater marker failed after approval; nothing was launched')
    if not ctx.check('post-approval: installed bundle still equals manifest-stage.json',
                     not diff_manifests(stage_man, manifest(ctx.app))):
        raise Stop('installed bundle changed while waiting for approval; nothing was launched')
    re_drift = profile_drift(ctx, run)
    if not ctx.check('post-approval: paseo-home and userdata still equal their snapshot manifests',
                     not re_drift, diffs=re_drift):
        raise Stop('profile changed while waiting for approval; nothing was launched')
    ctx.open_log(run)
    write_baseline(ctx, run, 'launch-baseline.json', ready_target='new')
    write_done(run, 'launch', {'cmd': hand})                # O_EXCL before opening the app, including if open fails
    r = subprocess.run(ctx.launch_argv(), env=ctx.launch_env(), capture_output=True, text=True, timeout=60)
    if not ctx.check('open returned 0', r.returncode == 0, rc=r.returncode, err=r.stderr.strip()[-200:]):
        return 1
    print('\nLAUNCHED once. Run readiness now.')
    return 0


def parse_agent_ids(raw):
    records = json.loads(raw)
    if not isinstance(records, list) or not records or any(
        not isinstance(record, dict) or not isinstance(record.get('id'), str) or not record['id']
        for record in records
    ):
        raise ValueError('expected a nonempty array of records with agent IDs')
    return {record['id'] for record in records}


def read_agent_ids(path):
    """Read IDs from the CLI's records, without interpreting labels as agents."""
    if not path:
        raise Refused('agent listing paths must be nonempty files')
    try:
        return parse_agent_ids(pathlib.Path(path).read_text())
    except (OSError, ValueError):
        raise Refused('each agent listing must be an existing JSON file with agent records') from None


def daemon_fatal(line):
    try:
        record = json.loads(line)
    except ValueError:
        return False
    return isinstance(record, dict) and record.get('level') in (60, 'fatal')


def cmd_smoke(ctx, a):
    run = a.run
    listings = a.agents_before is not None or a.agents_after is not None
    if listings and (a.agents_before is None or a.agents_after is None):
        raise Refused('provide both --agents-before and --agents-after together')
    before_ids, after_ids = (
        (read_agent_ids(a.agents_before), read_agent_ids(a.agents_after)) if listings else (set(), set())
    )
    ctx.open_log(run)
    bname = 'launch-baseline.json' if a.target == 'new' else 'launch-baseline-old.json'
    if not (run / bname).exists():
        raise Stop(f'no {bname} in the run dir: the baseline must be recorded before the launch')
    base = json.loads((run / bname).read_text())
    retryable = run / f'smoke-{a.target}-retryable.json'
    requested_retry = getattr(a, 'retry', False)
    ready = None
    if not ctx.test:
        check_runbook_pin(ctx)
        if not listings or not a.window_seen:
            raise Refused('smoke requires a rendered window and both full listings')
        if requested_retry and not retryable.is_file():
            raise Refused('no retryable smoke failure was recorded for this target')
        ready = check_readiness(ctx, a.target, base)
        attempt = 'retry' if requested_retry else 'first'
        created, _ = write_json_first_wins(run / f'smoke-{a.target}-{attempt}.json', {'utc': utcnow()})
        if not created:
            raise Refused('this smoke attempt was already used; follow the runbook')
    app = ctx.app
    gui_exe = str(app / 'Contents/MacOS/Paseo')
    man = json.loads((run / ('manifest-stage.json' if a.target == 'new' else f'manifest-{APP_SNAP_NAME}.json')).read_text())
    want_ver = ctx.expect['new_version' if a.target == 'new' else 'old_version']
    fails, pend, transient = [], [], set()

    def need(text, ok, tag, **facts):
        if not ctx.check(text, ok, **facts):
            fails.append(tag)

    gui_pids, sup_pids, daemon_pids, gui_bad_polls = set(), set(), set(), []
    polls, t_end = 0, ctx.mono() + a.seconds
    last_good_pidfile = None
    while True:
        polls += 1
        procs, txt = ctx.ps(), ctx.txt_map()
        guis = gui_procs(ctx, procs, txt)
        if len(guis) != 1:
            gui_bad_polls.append([polls, len(guis)])
        gui_pids.update(p['pid'] for p in guis)
        pf = read_pidfile(ctx)
        torn = bool(pf and pf.get('unreadable'))
        owner = pf.get('pid') if pf else None
        if ready and torn:
            # The heartbeat rewrites the lock in place. Prove the same two
            # processes below and keep the last complete lock for final checks.
            pf = last_good_pidfile
            owner = ready['supervisor_pid']
        elif pf and not torn:
            last_good_pidfile = pf
        sp = next((p for p in procs if p['pid'] == owner), None)
        if sp and sp['cmd'].startswith(SUPERVISOR_TITLE):
            sup_pids.add(sp['pid'])
        daemon_pids.update(p['pid'] for p in procs if p['ppid'] in sup_pids and p['cmd'].startswith(DAEMON_TITLE))
        if ready:
            supervisor = next((p for p in procs if p['pid'] == ready['supervisor_pid']), None)
            worker = next((p for p in procs if p['pid'] == ready['worker_pid']), None)
            if (not sp or supervisor != sp or start_epoch(sp) != ready['supervisor_start_epoch']
                    or not worker or worker['ppid'] != sp['pid'] or not worker['cmd'].startswith(DAEMON_TITLE)
                    or start_epoch(worker) != ready['worker_start_epoch']):
                raise Stop('the verified supervisor or worker changed during smoke')
        if ctx.mono() >= t_end:
            break
        ctx.sleep(min(POLL_SEC, max(0.0, t_end - ctx.mono())))
    # ---- 1a ---------------------------------------------------------------------------------------------------------
    need(f'1a. exactly one GUI from {gui_exe} in every poll ({polls} polls), one pid throughout',
         not gui_bad_polls and len(gui_pids) == 1, '1a GUI', badPolls=gui_bad_polls[:10], pids=sorted(gui_pids))
    gp = sorted(gui_pids)[0] if len(gui_pids) == 1 else None
    need('1a. the GUI maps the installed executable (lsof txt)', gp is not None and gui_exe in txt.get(gp, []), '1a GUI exe')
    info = plist_of(app)
    need(f'1a. version is {want_ver}', info.get('CFBundleShortVersionString') == want_ver, '1a version')
    id_ok, id_facts = bundle_identity_ok(ctx, app, a.target)
    need(f'1a. installed bundle identity matches target {a.target}', id_ok, '1a bundle identity', **id_facts)
    if a.target == 'new':
        need('1a. the installed bundle has a regular disable-app-updates marker',
             has_update_disable_marker(app), '1a updater disabled')
    if ctx.expect['verify_daemon_identity']:
        try:
            response = ctx.run_paseo_cli(['daemon', 'status', '--home', str(ctx.paseo_home), '--json'], timeout=20)
            status = json.loads(response.stdout) if response.returncode == 0 else {}
        except (ValueError, OSError, subprocess.TimeoutExpired):
            status = {}
        if not isinstance(status, dict):
            status = {}
        if not status:
            transient.add('1a daemon identity')
        fork = ctx.expect[f'{a.target}_fork_build']
        need('1a. daemon version and fork identity match the target',
             status.get('daemonVersion') == want_ver and status.get('forkBuild') == fork,
             '1a daemon identity', version=status.get('daemonVersion'), forkBuild=status.get('forkBuild'))
    if a.target == 'old':
        need('1a. vendor smoke stays offline', offline_ok(ctx.net_raw()), '1a vendor network')
    exe_rel = 'Contents/MacOS/Paseo'
    need('1a. GUI executable SHA equals the recorded manifest', sha_file(app / exe_rel) == man[exe_rel]['sha256'],
         '1a executable SHA')
    if a.window_seen:
        ctx.say('OK', '1a. operator attests the window rendered')
    else:
        pend.append('1a window rendered (rerun with --window-seen after looking)')
    # ---- 1b: supervisor from paseo.pid, workers are its children, the listener is one of the workers ---------------
    after_base = lambda p: start_epoch(p) >= base['epoch'] - 2
    sup = next((p for p in procs if pf and p['pid'] == pf.get('pid')), None)
    sup_ok = (sup is not None and sup['cmd'].startswith(SUPERVISOR_TITLE) and after_base(sup)
              and exe_in_bundle(app, sup['pid'], txt))
    if sup_ok and pf.get('startedAt'):
        try:
            sa = datetime.datetime.fromisoformat(str(pf['startedAt']).replace('Z', '+00:00')).timestamp()
            sup_ok = sa >= base['epoch'] - 2
        except ValueError:
            ctx.say('NOTE', 'paseo.pid startedAt is not ISO 8601; the ps start time is used alone')
    need(f'1b. supervisor = pid in paseo.pid, alive, titled {SUPERVISOR_TITLE}, started after the launch baseline, '
         f'executable inside {app.name}', sup_ok, '1b supervisor',
         pidfile=pf, supervisor=brief([sup], txt) if sup else None)
    need('1b. one supervisor pid over the whole window', len(sup_pids) == 1, '1b supervisor changed', pids=sorted(sup_pids))
    workers = [p for p in procs if sup and p['ppid'] == sup['pid'] and p['cmd'].startswith(WORKER_TITLES)]
    daemons = [p for p in workers if p['cmd'].startswith(DAEMON_TITLE)]
    need(f'1b. at least one {DAEMON_TITLE} child of the supervisor; every worker started after the baseline and runs '
         f'from inside {app.name}', bool(daemons) and all(after_base(p) and exe_in_bundle(app, p['pid'], txt) for p in workers),
         '1b workers', workers=brief(workers, txt))
    ls = ctx.listeners(a.port)
    lp = [p for p in procs if p['pid'] in ls]
    need(f'1b. every listener on {a.port} is one of those {DAEMON_TITLE} workers', bool(ls) and set(ls) <= {p['pid'] for p in daemons},
         '1b listener', listeners=brief(lp, txt), unknown=sorted(set(ls) - {p['pid'] for p in procs}))
    need('1b. the listener started after the launch baseline', bool(lp) and all(after_base(p) for p in lp),
         '1b stale listener', listeners=brief(lp, txt))
    need(f'1b. no worker respawn loop (<= 2 distinct {DAEMON_TITLE} pids over the window)', len(daemon_pids) <= 2,
         '1b respawn loop', pids=sorted(daemon_pids))
    # ---- 1c ---------------------------------------------------------------------------------------------------------
    if listings:
        try:
            live_listing = ctx.run_paseo_cli(['ls', '-a', '-g', '--json', '--home', str(ctx.paseo_home)], timeout=45)
            live_ids = parse_agent_ids(live_listing.stdout) if live_listing.returncode == 0 else set()
        except (OSError, ValueError, subprocess.TimeoutExpired):
            live_ids = set()
        need('1c. the selected local daemon returned a fresh full agent list', bool(live_ids), '1c live agent list')
        if not live_ids:
            transient.add('1c live agent list')
        missing_ids = sorted(before_ids - (after_ids & live_ids if live_ids else after_ids))
        extra_ids = sorted(after_ids - before_ids)
        need('1c. every pre-stop agent id is present after launch (pre subset of post)',
             not missing_ids, '1c agent ids',
             before=len(before_ids), after=len(after_ids), missing=missing_ids[:10], extraCount=len(extra_ids))
        if extra_ids:
            ctx.say('INFO', f'1c. {len(extra_ids)} extra agent id(s) present after launch (allowed)',
                    extras=extra_ids[:10])
    else:
        pend.append('1c agent ids: save `paseo ls -a -g --json` from the NEW CLI and pass --agents-before/--agents-after')
    miss = []
    for name, root in (('paseo-home', ctx.paseo_home), ('userdata', ctx.userdata)):
        sm = json.loads((run / f'manifest-{name}.json').read_text())
        for k in sm:
            if '/' not in k and k != '.' and not PROFILE_SKIP_RE.search(k) and not (root / k).exists():
                miss.append(f'{name}/{k}')
    need('1c. every top-level name from the snapshot (settings, plugins, skills, agents) still exists', not miss,
         '1c missing profile entries', missing=miss[:10])
    # ---- 1d / 1e ----------------------------------------------------------------------------------------------------
    new_diag = []
    for d in ctx.diag_dirs:
        if d.is_dir():
            known = set(base['diag'].get(str(d), []))
            new_diag += [p.name for p in d.iterdir() if p.name not in known and p.name.lower().startswith('paseo')]
    need('1d. no new Paseo crash report', not new_diag, '1d crash report', files=new_diag)
    local_sid_path = ctx.paseo_home / 'server-id'
    local_server_id = None
    if local_sid_path.is_file() and not local_sid_path.is_symlink():
        try:
            raw_sid = local_sid_path.read_text(encoding='utf-8').strip()
            if raw_sid:
                local_server_id = raw_sid
        except OSError:
            local_server_id = None
    for label, path, rec in (('main.log', ctx.mainlog, base.get('mainlog')), ('daemon.log', ctx.daemonlog, base.get('daemonlog'))):
        text, problem = read_since(path, rec)                 # M-1: across a rotation, or a FAIL; never a silent pass
        need(f'1d/1e. {label} since launch read in full (rotation followed by inode)', not problem,
             f'1d log {label} rotated, read by hand', problem=problem)
        hits, routine = [], []
        for n, line in enumerate(text.splitlines(), 1):
            fatal = main_fatal(line, local_server_id=local_server_id) if label == 'main.log' else daemon_fatal(line)
            if fatal:
                hits.append(('fatal', n))
            for pn, rx in BAD_LOG.items():
                if rx.search(line):
                    (routine if a.target == 'old' and pn in ROUTINE_OLD else hits).append((pn, n))
        need(f'1d/1e. no fatal, migration, schema, {INSTALL_MARK}'
             + (' line' if a.target == 'old' else ' or updater line') + f' in {label} since launch', not hits,
             f'1d log {label}', patterns_and_line_numbers_only=hits[:10])
        if routine:                                             # M-B
            ctx.say('NOTE', f'{label}: {len(routine)} routine updater line(s) (update available / downloaded) since the '
                            f'launch; not a failure for --target old.')
    need('1e. updater pending dir unchanged', pending_facts(ctx) == base['pending'], '1e pending changed')
    if a.target == 'new':
        sok, sf = shipit_ok(ctx, sorted(gui_pids), procs, txt)
        need('1e. ShipIt not running and its state unchanged', sok, '1e ShipIt', **sf)
    else:                                                       # M-B: judge --target old by "nothing armed"
        _, sf = shipit_ok(ctx, sorted(gui_pids), procs, txt, expect_state_sha=base.get('shipitState'))
        job_quiet = ((sf.get('launchctlRc') == 0 and sf.get('state') == 'not running')
                     or (sf.get('launchctlRc') == 113 and sf.get('state') == 'unloaded'))
        armed = (not job_quiet or bool(sf.get('shipitPids'))
                 or bool(sf.get('staged')) or sf.get('submitter') in gui_pids
                 or sf.get('stateSha256') != base.get('shipitState'))
        need('1e. ShipIt not armed: launchd state "not running" or unloaded (rc 113), no ShipIt process, no update.* '
             'dir, not submitted by this GUI, ShipItState.plist unchanged since the rollback baseline',
             not armed, '1e ShipIt armed', **sf)
    print()
    if fails:
        if not ctx.test and not requested_retry and set(fails) <= transient:
            write_json_first_wins(retryable, {'utc': utcnow(), 'checks': fails})
            print('SMOKE RETRY AVAILABLE: refresh the after listing, then repeat once with --retry.')
            return 1
        if a.target == 'new':
            print('ROLLBACK TRIGGER: ' + '; '.join(fails))
            print('  Do not start anything. Quit fork 14 (0.21.1) offline (RUNBOOK section IV, quit-gate), then roll back (section V).')
        else:                                                   # L-3
            print('VENDOR 0.19.1 FAILED AFTER THE ROLLBACK: ' + '; '.join(fails))
            print('  Keep it running, do not quit it online, start nothing, and call the lead.')
        return 1
    if pend:
        print('AUTOMATIC CHECKS PASSED, BUT NOT COMPLETE. Still open for the operator: ' + ' | '.join(pend))
        return 2
    print('SMOKE PASS. Scheduling stays frozen until the operator reviews these results.')
    return 0


def _quit_gate_files(target):
    if target == 'old':
        return 'quit-gate-old-before.json', 'quit-gate-old-after.json'
    return 'quit-gate-before.json', 'quit-gate-after.json'


def quit_gate_attempt(ctx, a, *, arm=True, guided=False):
    """H4 / M3: any offline quit of fork 14 (0.21.1) (--target new) or pinned vendor (--target old).
    before: check before Cmd-Q and record main.log position; after: check after the GUI is gone."""
    run = a.run
    target = a.target
    bf_name, af_name = _quit_gate_files(target)
    wf_win = 'new' if target == 'new' else 'vendor'
    target_flag = '' if target == 'new' else ' --target old'
    label = 'fork 14 (0.21.1)' if target == 'new' else 'pinned vendor'
    # M3.4: require operator terminal (TTY, clean env, no Paseo ancestry) before writing quit-gate records
    refuse_operator_terminal(ctx, 'quit-gate')
    if not run.is_dir():
        raise Stop(f'no run dir {run}: create $RUN first (RUNBOOK step 0)')
    quiet_receipt = None
    quiet_dir = run

    ctx.open_log(run)
    base, man = None, None
    if target == 'new':
        for f in ('launch-baseline.json', 'manifest-stage.json'):
            if not (run / f).exists():
                raise Stop(f'no {f} in the run dir: quit-gate --target new needs the fork 14 (0.21.1) launch baseline and staged manifest')
        base = json.loads((run / 'launch-baseline.json').read_text())
        man = json.loads((run / 'manifest-stage.json').read_text())
    else:
        if (run / 'launch-baseline-old.json').exists():
            base = json.loads((run / 'launch-baseline-old.json').read_text())
        if (run / f'manifest-{APP_SNAP_NAME}.json').exists():
            man = json.loads((run / f'manifest-{APP_SNAP_NAME}.json').read_text())
    procs, txt = ctx.ps(), ctx.txt_map()
    guis = gui_procs(ctx, procs, txt)
    if a.phase == 'before' and target == 'old' and not done_marker(run, 'rollback').exists():
        quiet_receipt = quiet_evidence(ctx, run, live=True, fresh=guided)
    if a.phase == 'before' and target == 'new':
        quiet_dir = run / 'rollback-quiescence'
        daemon_processes = [p for p in procs if p['cmd'].startswith(PASEO_TITLES)]
        listeners = ctx.listeners(a.port)
        if daemon_processes and not listeners:
            ctx.say('STOP', 'Fork daemon processes are still running without a listener',
                    processes=brief(daemon_processes, txt))
            raise Refused('rollback quiescence cannot be verified; hold this Mac and contact the lead')
        if listeners:
            quiet_receipt = quiet_evidence(ctx, quiet_dir, live=True, fresh=guided)
        else:
            ctx.say('NOTE', 'No fork supervisor, daemon worker or listener remains; recovering without a live quiescence listing.')
    ok = True
    if guided:
        if not ctx.test:
            require_pinned_host(ctx, a)
        ok &= common_checks(ctx, None)
    # M3.2: in the after phase, include the quitting GUI pid(s) recorded by --phase before when checking ShipIt submitter
    sub_pids = [p['pid'] for p in guis]
    if a.phase == 'after':
        qb = run / bf_name
        if qb.exists():
            try:
                sub_pids = sorted(set(sub_pids) | {int(x) for x in json.loads(qb.read_text()).get('guiPids', [])})
            except (ValueError, TypeError):
                pass
    if a.phase == 'before':
        ok &= ctx.check(f'exactly one GUI whose executable is {ctx.app}/Contents/MacOS/Paseo (ps and lsof txt agree)',
                        len(guis) == 1 and len(gui_procs(ctx, procs, txt, require_txt=True)) == 1, guis=brief(guis, txt))
    else:
        ok &= ctx.check(f'no GUI from {ctx.app} is running', not guis, guis=brief(guis, txt))
    expect_shipit = base.get('shipitState') if (target == 'old' and base) else None
    sok, sf = shipit_ok(ctx, sub_pids, procs, txt, expect_state_sha=expect_shipit)
    ok &= ctx.check('ShipIt not armed or running, no update.* dir', sok, **sf)
    pf = pending_facts(ctx)
    if target == 'new':
        ok &= ctx.check('updater pending dir equals the launch baseline', pf == base['pending'], **pf)
        ok &= ctx.check('installed bundle still equals manifest-stage.json', (ctx.app / 'Contents').is_dir()
                        and not diff_manifests(man, manifest(ctx.app)))
        id_ok, id_facts = bundle_identity_ok(ctx, ctx.app, 'new')
        ok &= ctx.check('installed bundle still verifies as fork 14 (0.21.1) (no app-update.yml)', id_ok, **id_facts)
    else:
        # M3.1: check pending dir for pinned vendor too (before rollback: expect SHA + names; after rollback: baseline)
        if base is not None:
            ok &= ctx.check('updater pending dir equals the rollback launch baseline', pf == base.get('pending'), **pf)
        else:
            ok &= ctx.check(f"updater pending dir ({ctx.expect['pending_name']} and entry names) matches recorded state",
                            pending_matches_expected(ctx, pf), **pf)
        id_ok, id_facts = bundle_identity_ok(ctx, ctx.app, 'old')
        ok &= ctx.check('installed bundle still verifies as pinned vendor (app.asar SHA, CDHash, expected update feed)', id_ok, **id_facts)
        if man is not None:
            ok &= ctx.check(f'installed bundle still equals manifest-{APP_SNAP_NAME}.json',
                            (ctx.app / 'Contents').is_dir() and not diff_manifests(man, manifest(ctx.app)))
    if a.phase == 'after':
        rec, src = quit_log_rec(run, target)
        n, problem = install_lines(ctx.mainlog, rec)
        ok &= ctx.check(f'no {INSTALL_MARK} line in main.log since {src} (rotation followed by inode)',
                        n == 0, lines=n, problem=problem)
    raw = ctx.net_raw()
    network = offline_status(raw)
    if ok and network == 'offline' and a.phase == 'before' and arm and quiet_receipt and quiet_receipt['operator_proceed_sha256'] is not None:
        approve(ctx, 'quit-override',
                quiet_override_description(quiet_receipt) + 'Allow the offline GUI quit, which can stop the daemon.',
                run=quiet_dir)
        quiet_evidence(ctx, quiet_dir, live=True, fresh=guided)
        raw = ctx.net_raw()
        network = offline_status(raw)
    for name, result in raw.get('probes', {}).items():
        if result.get('state') == 'connected':
            interface = result.get('routeInterface') or result.get('pathInterface') or 'unavailable'
            ctx.say('NOTE', f'Connectivity detected by {name} (interface {interface})', **result)
    ctx.check('offline connectivity probes', network == 'offline', outcome=network, **raw)
    if guided and quiet_receipt:
        # A slow probe must not authorize Quit after its evidence deadline.
        quiet_evidence(ctx, quiet_dir, fresh=True)
    non_network_ok = bool(ok)
    clean = non_network_ok and network == 'offline'
    if a.phase == 'after':
        write_json_atomic(run / af_name, {'utc': utcnow(), 'ok': clean, 'mainlog': log_rec(ctx.mainlog)})
    elif arm or not clean:
        write_json_atomic(run / bf_name, {'utc': utcnow(), 'ok': clean, 'mainlog': log_rec(ctx.mainlog),
                                          'guiPids': [p['pid'] for p in guis]})
    if not arm and clean:
        return 0
    if guided and non_network_ok and network == 'connected':
        return 4
    ok = clean
    print()
    if a.phase == 'before':
        print(f'QUIT GATE (before) OK. Keep the network DOWN. Now switch to Paseo ({label}), press Cmd-Q (menu Paseo > Quit), '
              f'wait for the window to close, then run:  CS quit-gate --run-dir "$RUN"{target_flag} --phase after' if ok else
              'QUIT GATE (before) FAILED: do NOT press Cmd-Q, and do not choose Quit in a quit dialog (choose Cancel if '
              f'one is open). Keep the network down. Run:  CS window-facts --run-dir "$RUN" --window {wf_win}  and act on its '
              'row (only row 2a lets you try the quit again).')
    else:
        print(f'All quit-gate checks passed. The {label} GUI is gone without an install. Use the RUNBOOK reconnection point.'
              if ok else f'QUIT GATE (after) FAILED: keep the network DOWN. Run:  CS window-facts --run-dir "$RUN" --window {wf_win}')
    return 0 if clean else 1


def cmd_quit_gate(ctx, a):
    if not a.retry_network:
        return quit_gate_attempt(ctx, a)
    if a.phase != 'before':
        raise Refused('--retry-network is for the before gate only')
    check_runbook_pin(ctx)
    arm = False
    for attempt in range(1, 11):
        ctx.say('NOTE', f'offline attempt {attempt}/10')
        rc = quit_gate_attempt(ctx, a, arm=arm, guided=True)
        if rc == 0 and arm:
            return 0
        if rc not in (0, 4):
            return rc
        if attempt == 10:
            raise Refused('offline attempt limit reached; keep the GUI open and contact the lead')
        arm = rc == 0
        prompt = ('Connectivity probes passed. Keep the app open. Confirm with the lead, then press Return for '
                  'the final probe. Quit manually immediately after the final OK.' if arm else
                  'A connectivity probe got through. Keep the app open. After removing connectivity, press Return '
                  'to retry the full check.')
        try:
            response = input(prompt + ' Type hold and press Return to stop: ')
        except EOFError as exc:
            raise Refused('operator console input ended; keep the GUI open') from exc
        if response != '':
            raise Refused('operator held the offline gate; keep the GUI open')
    raise AssertionError('unreachable offline retry limit')


def quit_gate_logged(ctx, run):
    """H4: a rollback after a fork 14 (0.21.1) launch needs a logged OK `quit-gate --phase after` newer than that launch."""
    lm, lb = done_marker(run, 'launch'), run / 'launch-baseline.json'
    if not lm.exists() and not lb.exists():
        ctx.say('NOTE', 'no fork 14 (0.21.1) launch recorded in this run dir: no quit-gate record is needed')
        return True
    t_launch = max(datetime.datetime.fromisoformat(json.loads(f.read_text())['utc']) for f in (lm, lb) if f.exists())
    qf, qb = run / 'quit-gate-after.json', run / 'quit-gate-before.json'
    rec = json.loads(qf.read_text()) if qf.exists() else {}
    ok = rec.get('ok') is True and datetime.datetime.fromisoformat(rec['utc']) > t_launch
    if ok and qb.exists():          # L-8: the after record belongs to the newest quit attempt
        ok = datetime.datetime.fromisoformat(json.loads(qb.read_text())['utc']) < datetime.datetime.fromisoformat(rec['utc'])
    ok = ctx.check('`quit-gate --phase after` logged OK after the fork 14 (0.21.1) launch and after the newest `--phase before`',
                   ok, record={k: rec[k] for k in ('utc', 'ok') if k in rec} or None)
    if ok:
        text, problem = read_since(ctx.mainlog, rec.get('mainlog'))
        ok = ctx.check('main.log has not grown since that record (the fork 14 (0.21.1) GUI did not run again; else quit it '
                       'offline through quit-gate again)', not problem and not text.strip(), problem=problem, newBytes=len(text.strip()))
    return ok


def quit_log_rec(run, target='new'):
    """The main.log record a quit is judged from: the newest OK `quit-gate --phase before`, else the launch baseline,
    else (L5/R4, for pre-cutover quits) `pre-cutover-mainlog.json` recorded by `stop-check --run-dir`.
    Any unreadable/corrupt file is treated as missing (doubt -> row 4), never raising JSONDecodeError."""
    bf_name, _ = _quit_gate_files(target)
    r = _read_json_dict(run / bf_name)
    if r and r.get('ok') and isinstance(r.get('mainlog'), dict):
        return r['mainlog'], f'`quit-gate{" --target old" if target == "old" else ""} --phase before`'
    bname = 'launch-baseline.json' if target == 'new' else 'launch-baseline-old.json'
    b = _read_json_dict(run / bname)
    if b and isinstance(b.get('mainlog'), dict):
        return b['mainlog'], f'{bname}'
    if target == 'old':
        pc = _read_json_dict(run / 'pre-cutover-mainlog.json')
        if pc and isinstance(pc.get('mainlog'), dict):
            return pc['mainlog'], 'pre-cutover-mainlog.json'
    return None, f'missing or unreadable {bf_name}'


ROW_TEXT = {
    '1': 'ROW 1: the GUI is gone and every install fact is clean. Use the after gate and the RUNBOOK reconnection point.',
    # H-A: only 2a may lead to a quit, and only through a guarded run that watches it.
    '2a-vendor': ('ROW 2a: the GUI is still running; every connectivity probe found no connection, no install fact and nothing unknown. STAY OFFLINE. Run  CS quit-gate --run-dir '
                        '"$RUN" --target old --phase before  again, and press Cmd-Q (or answer an open quit dialog with Quit) '
                        'only after it prints QUIT GATE (before) OK. Still running 5 minutes later: stay offline and contact the lead.'),
    '2a-new': ('ROW 2a: the GUI is still running; every connectivity probe found no connection, no install fact and nothing unknown. STAY OFFLINE. Run  CS quit-gate --run-dir '
               '"$RUN" --phase before  again, and press Cmd-Q (or answer an open quit dialog with Quit) only after it '
               'prints QUIT GATE (before) OK.'),
    '2b': ('ROW 2b: the GUI is still running, and the machine is not confirmed offline, or an install fact or an unknown '
           'is listed above. Do NOT press Cmd-Q, and do not choose Quit in a quit dialog (choose Cancel if one is open). '
           'Leave Paseo running and restore nothing.'),
    '2b-online': ('Offline connectivity could not be verified. Remove connectivity by any means, then run window-facts again.'),
    '2b-install': ('An install is armed: the GUI must stay running, because a quit now installs the update even offline. '
                   'Stay offline, change nothing, and obtain a lead ruling outside Paseo. Record it in this run directory. No '
                   'row lets you quit while this fact stands.'),
    '2b-doubt': ('Something is unknown or changed: run window-facts again in a minute. If it stays at row 2b, stay '
                 'offline, leave Paseo running and contact the lead.'),
    '4': ('ROW 4: the GUI is gone, but a fact above is unknown or changed. STAY OFFLINE. Run window-facts again in a '
          'minute. If it stays at row 4, read the named files, remain offline, and contact the lead.'),
}
ROW3_NOSNAP = ('ROW 3: the GUI is gone and an install was requested or is running (facts above). Being offline no longer '
               'stops it: the update is a local file. There is NO snapshot yet, so there is NO rollback. Do not open Paseo, '
               'do not stop the daemon, do not run snapshot. Stay offline until window-facts shows no ShipIt process and '
               'ShipIt state "not running". Record the lead ruling before reconnecting. Call the lead '
               'before anything else.')
ROW3_SNAP = ('ROW 3: the GUI is gone and an install was requested or is running (facts above). Being offline no longer '
             'stops it. Do not open Paseo. Stay offline until window-facts shows no ShipIt process and ShipIt state '
             '"not running". Record the lead ruling before reconnecting. Call the lead: a rollback after '
             'this needs the lead\'s ruling (`rollback` refuses until quit-gate and the ShipIt facts are clean).')


def cmd_window_facts(ctx, a):
    """H-1: the facts of the offline-window decision table, from the same code quit-gate and smoke use, and the row
    they select. Read-only: writes nothing, not even a log."""
    run = a.run
    if not run.is_dir():
        raise Refused(f'no run dir {run}')
    procs, txt = ctx.ps(), ctx.txt_map()
    guis = gui_procs(ctx, procs, txt)
    guis_txt = gui_procs(ctx, procs, txt, require_txt=True)
    exe = ctx.app / 'Contents/MacOS/Paseo'
    install, doubt, sub_pids = [], [], [p['pid'] for p in guis]
    expect_shipit = ctx.expect['shipit_state_sha']
    if a.window == 'vendor':
        rec, src = quit_log_rec(run, 'old')
        if rec is None:
            doubt.append(f'no main.log record with an inode ({src})')
        qb = _read_json_dict(run / 'quit-gate-old-before.json')
        if qb:
            try:
                sub_pids += [int(x) for x in qb.get('guiPids', [])]
            except (ValueError, TypeError):
                pass
        lbo_path = run / 'launch-baseline-old.json'
        lbo = _read_json_dict(lbo_path)
        if lbo is not None:
            expect_shipit = lbo.get('shipitState')
        elif lbo_path.exists() or lbo_path.is_symlink():
            doubt.append('launch-baseline-old.json is unreadable')
        same, id_facts = bundle_identity_ok(ctx, ctx.app, 'old')
        ctx.say('FACT', f'installed app: version {id_facts.get("version")}, '
                        f'pinned vendor identity {"unchanged" if same else "CHANGED"}', **id_facts)
        if not same:
            install.append('the installed app is no longer the recorded pinned vendor')
        # R5(a): also compare manifest-app-vendor-before.json when present so window-facts agrees with quit-gate --target old
        snap_man_file = run / f'manifest-{APP_SNAP_NAME}.json'
        if snap_man_file.exists():
            snap_man = json.loads(snap_man_file.read_text())
            man_same = (ctx.app / 'Contents').is_dir() and not diff_manifests(snap_man, manifest(ctx.app))
            ctx.say('FACT', f'installed bundle {"equals" if man_same else "DIFFERS FROM"} manifest-{APP_SNAP_NAME}.json')
            if not man_same:
                install.append(f'the installed bundle no longer equals manifest-{APP_SNAP_NAME}.json')
    else:
        for f in ('launch-baseline.json', 'manifest-stage.json'):
            if not (run / f).exists():
                raise Refused(f'no {f} in the run dir: window-facts --window new needs a fork 14 (0.21.1) launch')
        rec, src = quit_log_rec(run, 'new')
        if rec is None:
            doubt.append(f'no main.log record in {src}')
        qb = _read_json_dict(run / 'quit-gate-before.json')
        if qb:
            try:
                sub_pids += [int(x) for x in qb.get('guiPids', [])]
            except (ValueError, TypeError):
                pass
        man = json.loads((run / 'manifest-stage.json').read_text())
        same = (ctx.app / 'Contents').is_dir() and not diff_manifests(man, manifest(ctx.app))
        ctx.say('FACT', f'installed bundle {"equals" if same else "DIFFERS FROM"} manifest-stage.json')
        if not same:
            install.append('the installed bundle no longer equals the staged fork 14 (0.21.1)')
    ctx.say('FACT', f'GUI {exe}: ' + (f'RUNNING ({len(guis)})' if guis else 'gone'), guis=brief(guis, txt))
    n, problem = install_lines(ctx.mainlog, rec) if rec else (None, None)
    ctx.say('FACT', f'{INSTALL_MARK} lines in main.log since {src}: ' + (str(n) if n is not None else 'UNKNOWN'),
            problem=problem)
    if problem:
        doubt.append(problem)
    if n:
        install.append(f'{n} {INSTALL_MARK} line(s) in main.log')
    _, sf = shipit_ok(ctx, sub_pids, procs, txt, expect_state_sha=expect_shipit)
    ctx.say('FACT', 'ShipIt', **sf)
    job_unloaded = (sf.get('launchctlRc') == 113 and sf.get('state') == 'unloaded')
    if sf.get('launchctlRc') != 0 and not job_unloaded:
        doubt.append('launchctl print of the ShipIt job failed')
    if sf.get('state') not in (None, 'not running') and not job_unloaded:
        install.append(f'ShipIt launchd state = {sf["state"]}')
    if sf.get('submitter') is not None and sf['submitter'] in sub_pids:
        install.append(f'ShipIt was submitted by the GUI (pid {sf["submitter"]})')
    if sf.get('shipitPids'):
        install.append(f'ShipIt process running (pids {sf["shipitPids"]})')
    if sf.get('staged'):
        install.append(f'update dir(s) in the ShipIt cache: {sf["staged"]}')
    if sf.get('stateSha256') != expect_shipit:
        doubt.append('ShipItState.plist differs from the recorded one')
    if sf.get('lastExit') not in (None, 0) or any(sf.get('endpointActive') or []):
        doubt.append('ShipIt last exit code or endpoint state is not clean')
    if len(guis) > 1:
        doubt.append(f'{len(guis)} GUI processes from {exe}')
    if len(guis_txt) != len(guis):                              # R5(b): ps and lsof txt disagree (matches quit-gate require_txt)
        doubt.append(f'GUI ps and lsof txt disagree ({len(guis)} in ps, {len(guis_txt)} mapping {exe})')
    pf = pending_facts(ctx)
    if a.window == 'vendor':
        if lbo is not None:
            # N3: post-rollback, agree with quit-gate --target old by flagging pending drift against launch-baseline-old.json
            if pf != lbo.get('pending'):
                doubt.append('the updater pending dir differs from the pinned vendor rollback launch baseline')
        elif not pending_matches_expected(ctx, pf):
            doubt.append('the updater pending dir differs from the recorded state')
    elif pf != json.loads((run / 'launch-baseline.json').read_text()).get('pending'):
        doubt.append('the updater pending dir differs from the fork 14 (0.21.1) launch baseline')
    raw = ctx.net_raw()
    outcome = offline_status(raw)
    offline = outcome == 'offline'
    ctx.say('FACT', 'network: ' + outcome, **raw)
    if guis:                                                    # H-A
        row = '2a' if offline and not install and not doubt else '2b'
    else:
        row = '3' if install else '4' if doubt else '1'
    print()
    for x in install:
        print(f'  install fact: {x}')
    for x in doubt:
        print(f'  unknown or changed: {x}')
    if row == '3':
        has_snap = (run / 'snapshot').exists() or done_marker(run, 'snapshot').exists()
        print(ROW3_SNAP if (a.window == 'new' or has_snap) else ROW3_NOSNAP)
    elif row == '2a':
        print(ROW_TEXT[f'2a-{a.window}'])
    elif row == '2b':
        print(ROW_TEXT['2b'])
        if not offline:
            print(ROW_TEXT['2b-online'])
        if install:
            print(ROW_TEXT['2b-install'])
        elif doubt:
            print(ROW_TEXT['2b-doubt'])
    else:
        print(ROW_TEXT[row])
    if row == '1':
        if a.window == 'vendor':
            # L7: after a rollback, neither step 3 nor step 12 applies
            if (run / 'launch-baseline-old.json').exists() or done_marker(run, 'rollback').exists():
                print('Keep the restored pinned vendor GUI closed post-rollback while reconnecting. See RUNBOOK step 13.')
            else:
                print('Then continue with step 3.')
        else:
            print('Then continue with section V only if you are rolling back; otherwise fork 14 (0.21.1) stays quit.')
    return 0 if row == '1' else 1


def rollback_items(ctx, run, ts):
    return [('paseo-home', ctx.paseo_home, 'paseo-home', ctx.home / f'.paseo.restore-{ts}'),
            ('userdata', ctx.userdata, 'userdata', ctx.userdata.parent / f'.Paseo.restore-{ts}'),
            (APP_SNAP_NAME, ctx.app, 'app-installed', ctx.apps / f'.Paseo.restore-{ts}.app')]


def restore_one(ctx, run, label, live, failed_name, tmp, man, old_dst):
    """M3: one idempotent tree restore. Live tree -> RUN/failed, snapshot -> temp sibling, verify, rename in."""
    marker = run / f'restored-{label}.json'
    failed = run / 'failed'
    if marker.exists():
        if not ctx.check(f'{label}: already restored, still equals the snapshot manifest', not diff_manifests(man, manifest(live))):
            raise Stop(f'{label} was restored before but no longer matches the snapshot: call the lead')
        return
    fdst = failed / failed_name
    if not fdst.exists() and (live.exists() or live.is_symlink()):
        os.rename(live, fdst)
        ctx.say('NOTE', f'{label}: moved the live tree to {fdst}')
    if live.exists() or live.is_symlink():
        if not diff_manifests(man, manifest(live)):       # renamed in by an interrupted run, marker not yet written
            write_json_atomic(marker, {'utc': utcnow()})
            ctx.say('OK', f'{label}: the live tree already equals the snapshot (an earlier run renamed it in)')
            return
        raise Stop(f'{live} exists, is not the snapshot, and {fdst} is already taken: call the lead')
    if label == APP_SNAP_NAME and old_dst.exists() and not diff_manifests(man, manifest(old_dst)):
        os.rename(old_dst, live)
        ctx.say('NOTE', f'{label}: renamed the aside pinned vendor bundle back into place')
    else:
        if tmp.exists() or tmp.is_symlink():
            k = 1
            while (failed / f'partial-{label}-{k}').exists():
                k += 1
            os.rename(tmp, failed / f'partial-{label}-{k}')
            ctx.say('NOTE', f'{label}: moved a partial temp copy from an interrupted run to failed/partial-{label}-{k}')
        ditto(run / 'snapshot' / label, tmp)
        d = diff_manifests(man, manifest(tmp))
        if not ctx.check(f'{label}: temp copy {tmp.name} equals the snapshot manifest', not d, diffs=d[:10]):
            raise Stop(f'{label}: the restored temp copy differs; nothing was renamed into place; re-run rollback or call the lead')
        os.rename(tmp, live)
    d = diff_manifests(man, manifest(live))
    if not ctx.check(f'restored {label} equals the snapshot manifest', not d, diffs=d[:10]):
        raise Stop(f'{label}: restored tree differs after the rename: call the lead')
    write_json_atomic(marker, {'utc': utcnow()})


def cmd_rollback(ctx, a):
    run = a.run
    if a.apply:
        ctx.open_log(run)
    need_done(ctx, run, 'snapshot')
    ok = ctx.check('the run is not rolled back already (no rollback marker)', not done_marker(run, 'rollback').exists())
    failed = run / 'failed'
    if failed.exists():
        ctx.say('NOTE', 'RUN/failed exists and there is no rollback marker: this is a re-run; finished sub-steps are skipped')
    ok &= stopped_checks(ctx, a.port, rollback=True)
    ok &= quit_gate_logged(ctx, run)
    procs, txt = ctx.ps(), ctx.txt_map()
    sok, sf = shipit_ok(ctx, [], procs, txt)
    ok &= ctx.check('ShipIt not armed or running (else: stop, the lead decides)', sok, **sf)
    snap = run / 'snapshot'
    mans = {}
    for name in ('paseo-home', 'userdata', APP_SNAP_NAME):
        mans[name] = json.loads((run / f'manifest-{name}.json').read_text())
        ok &= ctx.check(f'snapshot copy {name} still matches its manifest', not diff_manifests(mans[name], manifest(snap / name)))
    rb_ok, rb_facts = bundle_identity_ok(ctx, ctx.rollback_copy, 'old')
    rb_match = rb_ok and not diff_manifests(mans[APP_SNAP_NAME], manifest(ctx.rollback_copy))
    ctx.say('NOTE', f'external rollback copy {ctx.rollback_copy} intact and matches snapshot: {rb_match}', **rb_facts)
    old_dst = run / 'old' / APP_ASIDE_NAME
    have_old = old_dst.exists() and not diff_manifests(mans[APP_SNAP_NAME], manifest(old_dst))
    if old_dst.exists():
        ctx.check('the aside pinned vendor bundle matches the snapshot copy (else the snapshot copy is used)', have_old)
    ctx.say('NOTE', f'swap marker: {done_marker(run, "swap").exists()}; aside bundle usable: {have_old}')
    st_file = run / 'rollback-state.json'
    ts = json.loads(st_file.read_text())['ts'] if st_file.exists() else datetime.datetime.now().strftime('%Y%m%d-%H%M%S')
    need = 0
    for label, live, _, _ in rollback_items(ctx, run, ts):
        if (run / f'restored-{label}.json').exists() or (label == APP_SNAP_NAME and have_old):
            continue
        need += tree_size(snap / label)
    need = int(need * 1.1)
    free = shutil.disk_usage(ctx.home).free
    ok &= ctx.check('free disk >= 1.1 x the trees still to copy back', free >= need, freeBytes=free, needBytes=need)
    ok &= ctx.check('run dir and live paths on one volume', same_volume(run, ctx.apps, ctx.home, ctx.userdata.parent))
    print('\nWhat --apply does, per tree, each sub-step skipped once done (nothing is deleted):')
    print(f'  1. rename the live tree into {failed}/ (paseo-home, userdata, app-installed)')
    print(f'  2. ditto the snapshot copy into a temp sibling (~/.paseo.restore-{ts}, '
          f'~/Library/Application Support/.Paseo.restore-{ts}, /Applications/.Paseo.restore-{ts}.app), '
          f'verify it per file against the snapshot manifest, rename it into place')
    print(f'     (the app uses the aside bundle RUN/old/{APP_ASIDE_NAME} by rename when it matches the snapshot)')
    print('  3. write the restored profile baseline and rollback marker. Follow the offline launch procedure in RUNBOOK step 13.')
    print('  If it stops or is interrupted: run `rollback` again (check, then --apply); finished trees are skipped.')
    if not ok:
        return 1
    if not a.apply:
        print('\nCHECK ONLY (nothing written).')
        return 0
    refuse_apply_context(ctx, run, 'rollback', DIALOG_LINES['rollback'])
    recheck_after_gate(ctx, a.port, rollback=True)
    if not st_file.exists():
        write_json_atomic(st_file, {'ts': ts, 'utc': utcnow()})
    failed.mkdir(mode=0o700, exist_ok=True)
    for label, live, failed_name, tmp in rollback_items(ctx, run, ts):
        restore_one(ctx, run, label, live, failed_name, tmp, mans[label], old_dst)
    id_ok, id_facts = bundle_identity_ok(ctx, ctx.app, 'old')
    if not ctx.check('restored /Applications/Paseo.app verifies as pinned vendor (app.asar SHA, CDHash, expected update feed)', id_ok, **id_facts):
        raise Stop('restored app failed pinned vendor identity check: call the lead')
    write_baseline(ctx, run, 'launch-baseline-old.json')
    write_done(run, 'rollback', {'ts': ts})
    print('\nROLLBACK DONE')
    print('Next: CS launch-old --run-dir "$RUN" (check, then --apply while offline), then old smoke. '
          'Keep the vendor GUI offline through the guarded quit in RUNBOOK step 13.')
    return 0


def old_launch_ready(ctx):
    id_ok, facts = bundle_identity_ok(ctx, ctx.app, 'old')
    ok = ctx.check('restored vendor app identity', id_ok, **facts)
    ok &= ctx.check('vendor launch requires all connectivity probes to fail to connect', offline_ok(ctx.net_raw()))
    pending = pending_facts(ctx)
    ok &= ctx.check('vendor launch preserves the pinned updater cache', pending_matches_expected(ctx, pending), **pending)
    shipit, facts = shipit_ok(ctx)
    ok &= ctx.check('vendor launch requires inactive ShipIt', shipit, **facts)
    return bool(ok)


def cmd_launch_old(ctx, a):
    run = a.run
    need_done(ctx, run, 'rollback')
    ok = old_launch_ready(ctx)
    ok &= stopped_checks(ctx, a.port, run, rollback=True, for_launch=True)
    ok &= ctx.check('no old launch recorded yet', not done_marker(run, 'launch-old').exists())
    if not ok or not a.apply:
        return 0 if ok else 1
    refuse_apply_context(ctx, run, 'launch-old', DIALOG_LINES['launch-old'])
    recheck_after_gate(ctx, a.port, run, rollback=True, for_launch=True)
    if not old_launch_ready(ctx):
        raise Stop('vendor launch preflight changed after approval; nothing was launched')
    ctx.open_log(run)
    write_baseline(ctx, run, 'launch-baseline-old.json', ready_target='old')
    write_done(run, 'launch-old', {})
    response = subprocess.run(ctx.launch_argv(), env=ctx.launch_env(), capture_output=True, text=True, timeout=60)
    if not ctx.check('offline vendor launch returned 0', response.returncode == 0, rc=response.returncode):
        return 1
    print('Vendor launched once offline. Run readiness, then old smoke and the guarded old quit while offline.')
    return 0


def hex_cdhash(s):
    if not re.fullmatch(r'[0-9a-fA-F]{40,64}', s):
        raise argparse.ArgumentTypeError('a hex CDHash (40 to 64 hex digits) is expected')
    return s.lower()


def build_parser():
    ap = argparse.ArgumentParser(prog='cutover_steps.py')
    ap.add_argument('--host', choices=('bigmac', 'mac'), default='bigmac')
    ap.add_argument('--version', action='store_true', help='print live executor and runbook SHA-256 hashes and exit 0')
    sub = ap.add_subparsers(dest='cmd')
    for name in ('quiet-gate', 'quiet-check', 'readiness-capture', 'readiness', 'stop-check', 'stop', 'snapshot', 'stage', 'swap', 'launch', 'launch-old', 'smoke', 'quit-gate', 'window-facts', 'rollback'):
        p = sub.add_parser(name)
        p.add_argument('--port', type=int, default=7263)
        if name == 'stop-check':
            p.add_argument('--expect-stopped', action='store_true')
            p.add_argument('--run-dir')
        else:
            p.add_argument('--run-dir', required=True)
        if name in ('stop', 'snapshot', 'stage', 'swap', 'launch', 'launch-old', 'rollback'):
            p.add_argument('--apply', action='store_true')
        if name in ('quiet-gate', 'quiet-check'):
            p.add_argument('--recovery', action='store_true')
        if name == 'quiet-gate':
            p.add_argument('--override', action='store_true')
        if name == 'stage':
            p.add_argument('--expect-cdhash', type=hex_cdhash)
        if name == 'launch':
            p.add_argument('--record-baseline', action='store_true')
        if name in ('readiness-capture', 'readiness', 'smoke'):
            p.add_argument('--target', choices=('new', 'old'), default='new')
        if name == 'smoke':
            p.add_argument('--retry', action='store_true')
            p.add_argument('--seconds', type=int, default=60)
            p.add_argument('--agents-before')
            p.add_argument('--agents-after')
            p.add_argument('--window-seen', action='store_true')
        if name == 'quit-gate':
            p.add_argument('--target', choices=('new', 'old'), default='new')
            p.add_argument('--phase', choices=('before', 'after'), required=True)
            p.add_argument('--retry-network', action='store_true')
        if name == 'window-facts':
            p.add_argument('--window', choices=('new', 'vendor'), required=True)
    return ap


ABORT_HINT_NO_SNAP = (
    'No stopped snapshot exists ($RUN/snapshot.done.json is absent). '
    'If you have NOT run step 4 yet, change nothing: step 4 (`CS stop --run-dir "$RUN" --apply`) runs only after the quiet gate. '
    'If you HAVE run step 4 (the daemon may be down, even if a leftover Paseo Helper, stale paseo.pid or foreign '
    'listener on 7263 remains): do NOT start any Paseo daemon until `$RUN/snapshot.done.json` exists — the snapshot '
    'is the only stopped copy of your profile before the swap, and starting the daemon writes to it with no stopped '
    'copy on disk; wait a few seconds and run `CS stop-check --run-dir "$RUN" --expect-stopped`, or follow RUNBOOK '
    '"Abort before the swap" case 1 (take a snapshot after fixing the FAIL, or make a manual `ditto` copy of '
    '`~/.paseo` and `~/Library/Application Support/Paseo` into `$RUN/manual-<ts>`, then call the lead). '
    'A STOP that names a Paseo GUI comes first: follow that line.'
)
ABORT_HINT_WITH_SNAP = (
    'Abort before the swap, case 2: a stopped snapshot exists and the vendor bundle may still be installed. Do not start anything yet. '
    'Have the lead review this failure outside Paseo. Record the authorization in $RUN/lead-ruling-<utc>.txt. '
    'Only after that ruling, use the vendor CLI recovery command (daemon start --home) from RUNBOOK "Abort before the swap", case 2. '
    'A STOP that names a Paseo GUI, or a stale-profile FAIL, comes first: follow that line.'
)
ABORT_HINT_FALLBACK = (
    'Do NOT start the daemon unless the snapshot is verified and the lead authorizes it. See RUNBOOK "Abort before the swap".'
)
OFFLINE_CRASH_TAIL = (
    ' KEEP THE NETWORK DOWN and run window-facts '
    '(CS window-facts --run-dir "$RUN" --window new|vendor).'
)


def abort_hint(ctx, a, rc):
    """L-B / M1 / R1 / R2 / R3: state-light and conservative. Never guesses whether step 4 ran and never claims
    'nothing has been stopped'. Wrapped in try/except so any error falls back to ABORT_HINT_FALLBACK."""
    try:
        run = getattr(a, 'run', None)
        if run is None:
            return
        if rc in (2, 3) and a.cmd in ('stop', 'quit-gate'):
            print('Check the offline recovery section of the RUNBOOK. If Quit has not run, do not quit. '
                  'If the vendor is closed, keep the GUI closed and verify the after gate before reconnecting.')
        if rc != 1:
            return
        if not (a.cmd in ('stop', 'snapshot', 'stage') or (
                a.cmd == 'swap' and not done_marker(run, 'swap').exists() and (ctx.app / 'Contents').is_dir())):
            return
        print(ABORT_HINT_WITH_SNAP if done_marker(run, 'snapshot').exists() else ABORT_HINT_NO_SNAP)
    except Exception:
        print(ABORT_HINT_FALLBACK)


def require_pinned_host(ctx, a):
    identity = ctx.paseo_home / 'server-id'
    if (a.cmd == 'rollback' and not identity.exists() and not identity.is_symlink()
            and _read_json_dict(a.run / 'rollback-state.json') is not None):
        # A rollback interrupted between renames can recover from its verified snapshot.
        identity = a.run / 'snapshot/paseo-home/server-id'
    if (not identity.is_file() or identity.is_symlink()
            or sha_file(identity) != ctx.expect['host_server_id_sha256']):
        raise Refused('the local Paseo profile does not match the host server-ID pin')


def require_kit_manifest_for_apply(ctx, a):
    """Enforce whole-kit external manifest (+ mandatory .sha256) before EVERY mutating
    action on mac, bigmac, and recovery/rollback — independent of forward admission."""
    is_mutating = (
        (a.cmd in ALL_MUTATING_CMDS and getattr(a, 'apply', False))
        or (a.cmd == 'launch' and getattr(a, 'record_baseline', False))
    )
    if not is_mutating:
        return
    env = ctx.environ
    kit_env = (env.get('PASEO_ROLLOUT_KIT_MANIFEST') or '').strip()
    if ctx.test and not getattr(ctx, 'enforce_kit_manifest', False) and not getattr(ctx, 'enforce_admission', False) and not kit_env:
        return
    if not kit_env:
        raise Refused(
            f'{a.host} mutating {a.cmd} requires PASEO_ROLLOUT_KIT_MANIFEST (external kit-manifest.json + .sha256)'
        )
    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))
    import mac_canary_receipt as mcr
    repo_root = getattr(ctx, 'admission_repo_root', None) or HERE.parents[1]
    try:
        mcr.verify_kit_manifest(
            repo_root=repo_root,
            manifest_path=pathlib.Path(kit_env),
        )
    except ValueError as exc:
        raise Refused(f'external kit manifest check failed before {a.cmd}: {exc}') from None


def require_downstream_forward_admission(ctx, a):
    """Enforce external kit manifest + fresh controller state + mac canary PASS receipt
    before any forward apply mutation on bigmac. Never gates mac canary, rollback, or launch-old."""
    if a.host != 'bigmac' or a.cmd not in FORWARD_APPLY_CMDS or not getattr(a, 'apply', False):
        return
    env = ctx.environ
    has_any = any((env.get(k) or '').strip() for k in ROLLOUT_CONTROL_ENV)
    if ctx.test and not getattr(ctx, 'enforce_admission', False) and not has_any:
        return
    missing = [k for k in sorted(ROLLOUT_CONTROL_ENV) if not (env.get(k) or '').strip()]
    if missing:
        raise Refused(
            f'bigmac forward {a.cmd} --apply requires rollout control env vars: {", ".join(missing)}'
        )
    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))
    import mac_canary_receipt as mcr
    try:
        mcr.verify_downstream_admission(
            host='bigmac',
            receipt_path=pathlib.Path(env['PASEO_ROLLOUT_CANARY_RECEIPT']),
            pins_file=pathlib.Path(env['PASEO_ROLLOUT_PINS_FILE']),
            control_state_path=pathlib.Path(env['PASEO_ROLLOUT_CONTROL_STATE']),
            kit_manifest_path=pathlib.Path(env['PASEO_ROLLOUT_KIT_MANIFEST']),
            repo_root=getattr(ctx, 'admission_repo_root', None),
            require_offline_handoff=True,
            now=getattr(ctx, 'admission_now', None),
        )
    except ValueError as exc:
        raise Refused(f'downstream admission gate failed before {a.cmd} --apply: {exc}') from None


def main(argv=None, _ctx=None):
    """_ctx is the import-only test hook (Ctx.for_test); the command line has no way to set it."""
    ap = build_parser()
    a = ap.parse_args(argv)
    ctx = None
    try:
        ctx = _ctx if _ctx is not None else Ctx.real()
        if a.host == 'mac':
            ctx.expect.update(EXPECT_MAC)
        elif not ctx.test:
            ctx.rollback_copy = ctx.home / BIGMAC_ROLLBACK_COPY_REL
        if a.version:
            return print_version(ctx)
        if not a.cmd:
            ap.error('a subcommand or --version is required')
        required_pins = ('runbook_sha', 'zip_sha', 'zip_size', 'new_cdhash', 'new_asar_sha', 'host_server_id_sha256')
        if not ctx.test and any(not ctx.expect[pin] for pin in required_pins):
            raise Refused('rev 43 is awaiting the qualified signed artifact and runbook pins')
        if getattr(a, 'run_dir', None) is not None:
            a.run = check_run_dir(ctx, a.run_dir)
        if not ctx.test:
            require_pinned_host(ctx, a)
            if a.cmd == 'smoke':
                a.seconds = max(30, a.seconds)
        require_kit_manifest_for_apply(ctx, a)
        require_downstream_forward_admission(ctx, a)
        fn = {'quiet-gate': cmd_quiet_gate, 'quiet-check': cmd_quiet_check, 'stop-check': cmd_stop_check, 'stop': cmd_stop, 'snapshot': cmd_snapshot, 'stage': cmd_stage,
              'readiness-capture': cmd_readiness_capture, 'readiness': cmd_readiness,
              'swap': cmd_swap, 'launch': cmd_launch, 'launch-old': cmd_launch_old, 'smoke': cmd_smoke, 'quit-gate': cmd_quit_gate,
              'window-facts': cmd_window_facts, 'rollback': cmd_rollback}[a.cmd]
        rc = fn(ctx, a)
        abort_hint(ctx, a, rc)
        return rc
    except Stop as e:
        if ctx:
            ctx.say('STOP', str(e))
        else:
            print(f'STOP {e}')
        rc = 3 if isinstance(e, ApprovalDenied) else 2 if isinstance(e, Refused) else 1
        if ctx:
            abort_hint(ctx, a, rc)
        return rc
    except KeyboardInterrupt:
        if a.cmd in ('snapshot', 'stage'):                      # L-7
            msg = (f'interrupted. Nothing more was done; the sources are unchanged, but this run dir now refuses a second '
                   f'{a.cmd}. Start a fresh run dir (RUNBOOK "Fresh run dir", case a: carry '
                   f'pre-stop-agents.json into it) and redo from snapshot.')
        elif a.cmd in ('quit-gate', 'window-facts'):            # M3.5 / L11
            msg = 'interrupted inside the offline window.' + OFFLINE_CRASH_TAIL
        else:
            msg = ('interrupted. Nothing more was done. Re-run the same subcommand check-only first; for rollback, '
                   're-run `rollback` (check, then --apply): finished sub-steps are skipped.')
        if ctx:
            ctx.say('STOP', msg)
        else:
            print(f'STOP {msg}')
        return 1
    except Exception as e:      # fail closed on any surprise
        msg = f'unexpected {type(e).__name__}: {e}'
        if a.cmd in ('quit-gate', 'window-facts'):              # M3.5 / L11
            msg += '.' + OFFLINE_CRASH_TAIL
        if ctx:
            ctx.say('STOP', msg)
            abort_hint(ctx, a, 1)                               # R3: still print conservative abort hint
        else:
            print(f'STOP {msg}')
        return 1


if __name__ == '__main__':
    sys.exit(main())
