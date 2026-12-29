# Fakes-only tests for cutover_steps.py rev 36. Never touches /Applications, ~/.paseo, real sudo-ask, or any
# real process: every path lives under a private temp dir (TEST_SCRATCH), the fake context comes from Ctx.for_test(root)
# (import-only), and the fake process table uses the real shapes: titles `Paseo Supervisor` / `Paseo Daemon` / `Paseo Voice`
# with no bundle path, plus `Paseo Helper` workers, executables only through a fake `lsof -d txt`. Run through bgrun:
#   TEST_SCRATCH=<private dir> /Users/djbclark/ops/site-private-djbclark/bin/bgrun /Users/djbclark/.local/bin/python3 -I -B THIS_FILE
import contextlib, datetime, errno, hashlib, importlib.util, io, json, os, pathlib, plistlib, pwd, re, shlex, shutil, socket, stat, subprocess, sys, tempfile, time, types, unittest, zipfile
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('cutover_steps', HERE / 'cutover_steps.py')
cs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cs)

SCRATCH = pathlib.Path(os.environ.get('TEST_SCRATCH') or tempfile.gettempdir())
OLD_START = 'Sat Nov 21 20:05:13 2026'
SHIPIT_TMP = '/private/var/folders/1q/hftc9my55r5dgp7vhcl_997m0000gp/T/sh.paseo.desktop.ShipIt.uoo8iTwc/Paseo.app'
HELPER_REL = 'Contents/Frameworks/Paseo Helper.app/Contents/MacOS/Paseo Helper'
SECRET_ARG = 'SECRETARG-never-printed'


def sha(b):
    return hashlib.sha256(b).hexdigest()


def lstart(epoch):
    return time.strftime('%a %b %e %H:%M:%S %Y', time.localtime(epoch))


def make_app(path, version, asar, exe_bytes, bundle_id='sh.paseo.desktop', with_feed=False, min_os='13.0.0'):
    c = path / 'Contents'
    (c / 'MacOS').mkdir(parents=True)
    (c / 'Resources/bin').mkdir(parents=True)
    plist = {'CFBundleShortVersionString': version, 'CFBundleIdentifier': bundle_id}
    if min_os is not None:
        plist['LSMinimumSystemVersion'] = min_os
    (c / 'Info.plist').write_bytes(plistlib.dumps(plist))
    (c / 'MacOS/Paseo').write_bytes(exe_bytes)
    os.chmod(c / 'MacOS/Paseo', 0o755)
    (c / 'Resources/app.asar').write_bytes(asar)
    (c / 'Resources/bin/paseo').write_text('#!/bin/sh\n')
    if with_feed:
        (c / 'Resources/app-update.yml').write_text('provider: github\n')
    os.symlink('Resources/app.asar', c / 'asar-link')


class P:
    """A fake process: pid, ppid, ps command (a title for daemon processes), lstart, and lsof txt paths."""
    def __init__(self, pid, ppid, cmd, start=OLD_START, txt=()):
        self.pid, self.ppid, self.cmd, self.start, self.txt = pid, ppid, cmd, start, list(txt)


class Fake:
    """A complete fake machine under a private directory matching the 2026-11-21 post-ShipIt state."""
    def __init__(self, vendor=False):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix='cutover-fake-', dir=SCRATCH)).resolve()
        r = self.root = self.tmp / 'root'
        r.mkdir(); (r / '.fake-root').write_text('x')
        self.home = r / 'home'; self.apps = r / 'Applications'
        self.app = self.apps / 'Paseo.app'
        self.old_asar = b'VENDOR-0.17.1-ASAR' * 500
        self.old_exe = b'exe-vendor-0.17.1'
        self.old_cdhash = 'ef' * 20
        self.vendor = vendor
        self.old_version = '0.19.1' if vendor else '0.18.1'
        self.new_version = '0.19.3' if vendor else '0.18.2'
        self.new_asar = b'CUSTOM-0.17.1-ASAR' * 500
        self.new_exe = b'exe-custom-0.17.1'
        self.new_cdhash = '83' * 20
        make_app(self.app, self.old_version, self.old_asar, self.old_exe, with_feed=vendor)
        self.rollback_copy = self.home / cs.ROLLBACK_COPY_REL
        self.rollback_copy.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(['/usr/bin/ditto', str(self.app), str(self.rollback_copy)], check=True)
        make_app(self.apps / 'Paseo-local-beta2.app', '0.16.0-beta.2', b'beta2', b'exe-beta2')
        h = self.home
        self.paseo_home = h / '.paseo'
        (h / '.paseo/agents/p').mkdir(parents=True); (h / '.paseo/agents/p/a1.json').write_text('{"id":"a1"}')
        (h / '.paseo/config.json').write_text('{"listen":"127.0.0.1:7263"}')
        (h / '.paseo/db.sqlite').write_bytes(b'SQLite format 3\x00')
        (h / '.paseo/db.sqlite-wal').write_bytes(b'wal')
        self.set_pidfile(44424, None)
        (h / '.paseo/daemon.log').write_text('{"daemonVersion":"0.18.1"}\n')
        (h / '.paseo/20261121-1900-01-daemon.log').write_text('{"msg":"rotated earlier"}\n')
        cwd = os.getcwd(); os.chdir(h / '.paseo')                   # a unix socket path is limited to ~104 bytes
        try:
            s = socket.socket(socket.AF_UNIX); s.bind('test.sock'); s.close()
        finally:
            os.chdir(cwd)
        self.userdata = h / 'Library/Application Support/Paseo'
        self.userdata.mkdir(parents=True)
        (self.userdata / 'desktop-settings.json').write_text('{"settings":{}}')
        (self.userdata / 'Cookies-journal').write_bytes(b'j')
        self.base = h / 'Library/Application Support/paseo-cutover'
        self.base.mkdir(mode=0o700); os.chmod(self.base, 0o700)
        self.run_dir = self.base / '20261121-2100'
        pend = h / 'Library/Caches/@getpaseodesktop-updater/pending'; pend.mkdir(parents=True)
        self.pending_bytes = b'VENDOR-0.17.1-PENDING'
        (pend / cs.PENDING_NAME).write_bytes(self.pending_bytes)
        if not vendor:
            (pend / 'current.blockmap').write_bytes(b'BM')
        (pend / 'update-info.json').write_text('{"fileName":"Paseo-0.17.1-arm64.zip"}')
        sh = h / 'Library/Caches/sh.paseo.desktop.ShipIt'; sh.mkdir(parents=True)
        self.state_bytes = b'{"launchAfterInstallation":false,"bundleIdentifier":"sh.paseo.desktop"}'
        if not vendor:
            (sh / 'ShipItState.plist').write_bytes(self.state_bytes)
        (h / 'Library/Logs/Paseo').mkdir(parents=True)
        (h / 'Library/Logs/Paseo/main.log').write_text(
            '[2026-11-21 20:09:52.744] [info]  [auto-updater] quitAndInstall (historical)\n'
        )
        (h / 'Library/Logs/DiagnosticReports/Retired').mkdir(parents=True)
        new = self.tmp / 'zipsrc/Paseo.app'; (self.tmp / 'zipsrc').mkdir()
        make_app(new, self.new_version, self.new_asar, self.new_exe, with_feed=False)
        (new / 'Contents/Resources/disable-app-updates').touch()
        (r / 'zip').mkdir()
        self.zip = r / 'zip/Paseo-main-arm64.zip'
        subprocess.run(['/usr/bin/ditto', '-c', '-k', '--keepParent', str(new), str(self.zip)], check=True)
        self.write_expect()
        (r / 'codesign.rc').write_text('0')
        self.write_cdhashes()
        (r / 'lsof.txt').write_text('')
        (r / 'lsof-open.txt').write_text('')
        (r / 'signer-cn-by-exe.json').write_text(json.dumps({
            sha(self.old_exe): cs.EXPECT_REAL['old_signer_cn'],
            sha(self.new_exe): cs.EXPECT_REAL['new_signer_cn'],
        }))
        (r / 'cert-sha256-by-exe.json').write_text(json.dumps({
            sha(self.old_exe): cs.EXPECT_REAL['old_cert_sha256'],
            sha(self.new_exe): cs.EXPECT_REAL['new_cert_sha256'],
        }))
        if vendor:
            (r / 'teams-by-exe.json').write_text(json.dumps({
                sha(self.old_exe): cs.EXPECT_REAL['old_team'], sha(self.new_exe): cs.EXPECT_REAL['new_team'],
            }))
        else:
            (r / 'launchctl-shipit.txt').write_text(self.shipit_text())
        oc = r / 'open-clean'
        oc.write_text(f'#!/bin/sh\necho "$@" >> {shlex.quote(str(r))}/launched.txt\n'); os.chmod(oc, 0o755)
        self.set_procs(self.daemon_procs())

    def write_cdhashes(self, by_exe=None, by_path=None):
        m = {sha(self.old_exe): self.old_cdhash, sha(self.new_exe): self.new_cdhash}
        if by_exe:
            m.update(by_exe)
        (self.root / 'cdhash-by-exe.json').write_text(json.dumps(m))
        bp = self.root / 'cdhash-by-path.json'
        if by_path is not None:
            bp.write_text(json.dumps(by_path))
        elif bp.exists():
            bp.unlink()

    def write_expect(self, **over):
        pend = self.home / 'Library/Caches/@getpaseodesktop-updater/pending'
        e = {
            'zip_sha': sha(self.zip.read_bytes()),
            'zip_size': self.zip.stat().st_size,
            'old_asar_sha': sha(self.old_asar),
            'old_cdhash': self.old_cdhash,
            'new_asar_sha': sha(self.new_asar),
            'new_cdhash': self.new_cdhash,
            'pending_sha': sha(self.pending_bytes),
            'pending_names': sorted(p.name for p in pend.iterdir()),
            'pending_extra_sha256': {},
            'pending_info_sha': None,
            'shipit_state_sha': sha(self.state_bytes),
        }
        if self.vendor:
            e.update(
                old_version=self.old_version, new_version=self.new_version, old_update_feed=True,
                old_team=cs.EXPECT_REAL['old_team'], new_team=cs.EXPECT_REAL['new_team'],
                old_signer_cn=cs.EXPECT_REAL['old_signer_cn'], new_signer_cn=cs.EXPECT_REAL['new_signer_cn'],
                old_cert_sha256=cs.EXPECT_REAL['old_cert_sha256'], new_cert_sha256=cs.EXPECT_REAL['new_cert_sha256'],
                pending_info_sha=cs.sha_file(pend / 'update-info.json'), shipit_state_sha=None,
                verify_daemon_identity=True,
            )
        e.update(over)
        (self.root / 'expect.json').write_text(json.dumps(e))

    def set_pidfile(self, pid, started_epoch):
        sa = (datetime.datetime.fromtimestamp(started_epoch, datetime.timezone.utc).isoformat().replace('+00:00', 'Z')
              if started_epoch else '2026-11-22T01:05:13.638Z')
        (self.paseo_home / 'paseo.pid').write_text(json.dumps({'pid': pid, 'startedAt': sa, 'secret': 'never-printed'}))

    @staticmethod
    def shipit_text(state='not running', active=0, last=0, submitter=44300):
        return (f'gui/502/sh.paseo.desktop.ShipIt = {{\n\tstate = {state}\n\tpath = (submitted by Paseo[{submitter}])\n'
                f'\tlast exit code = {last}\n\tendpoints = {{\n\t\t"x" = {{\n\t\t\tactive = {active}\n\t\t}}\n\t}}\n}}\n')

    # ---- process shapes as they are on the real machine --------------------------------------------------------
    def base_procs(self):
        dev = '/Users/x/src/paseo-shift-drag-copy-wt/node_modules/electron/dist/Electron.app/Contents/MacOS/Electron'
        return [P(1, 0, '/sbin/launchd', txt=['/sbin/launchd']), P(777, 1, dev, txt=[dev])]

    def daemon_procs(self):
        exe = f'{SHIPIT_TMP}/{HELPER_REL}'
        return [
            P(44424, 1, 'Paseo Supervisor', txt=[exe, '/usr/lib/dyld']),
            P(44430, 44424, 'Paseo Daemon', txt=[exe]),
            P(46288, 44430, f'/Applications/Paseo.app/{HELPER_REL} --x={SECRET_ARG}', txt=[exe]),
        ]

    def gui_vendor_procs(self, pid=900, txt=True):
        exe = str(self.app / 'Contents/MacOS/Paseo')
        rend = str(self.app / 'Contents/Frameworks/Paseo Helper (Renderer).app/Contents/MacOS/Paseo Helper (Renderer)')
        return [P(pid, 1, exe, txt=[exe] if txt else []), P(pid + 1, pid, f'{rend} --type=renderer --x={SECRET_ARG}', txt=[rend])]

    def new_procs(self, base, gui=True, sup=5001, daemon=5002, sup_start=None, daemon_start=None, sup_txt=None):
        app = str(self.app); helper = f'{app}/{HELPER_REL}'
        out = [P(5000, 1, f'{app}/Contents/MacOS/Paseo', lstart(base + 1), [f'{app}/Contents/MacOS/Paseo'])] if gui else []
        if sup:
            out.append(P(sup, 5000, 'Paseo Supervisor', sup_start or lstart(base + 2), sup_txt or [helper]))
        if daemon:
            out.append(P(daemon, sup or 1, 'Paseo Daemon', daemon_start or lstart(base + 3), [helper]))
        out.append(P(5003, sup or 1, 'Paseo Voice', lstart(base + 3), [helper]))
        return out

    def set_procs(self, procs):
        procs = self.base_procs() + list(procs)
        def ps_line(p):
            padding = '    ' if p.cmd in cs.PASEO_TITLES else ''
            return f'{p.pid:>6} {p.ppid:>6} {p.start} {p.cmd}{padding}\n'
        (self.root / 'ps.txt').write_text(''.join(ps_line(p) for p in procs))
        (self.root / 'lsof-txt.txt').write_text(''.join(f'p{p.pid}\n' + ''.join(f'ftxt\nn{x}\n' for x in p.txt) for p in procs))

    def healthy(self, base, **kw):
        self.set_procs(self.new_procs(base, **kw))
        self.set_pidfile(kw.get('sup', 5001) or 5001, base + 2)
        (self.root / 'lsof.txt').write_text(f'p{kw.get("daemon", 5002)}\nf20\n')

    def set_net(self, offline=True, canary_rc=6):
        state = 'no-connection' if offline and canary_rc else 'connected'
        raw = {'routes': {'IPv4': {'rc': 0, 'interface': 'utun4'}},
               'reach': [('0x00000007', 'Reachable')], 'proxyOn': ['HTTPSEnable'],
               'probes': {'fixture': {'state': state}}}
        (self.root / 'net.json').write_text(json.dumps(raw))

    def tree_manifest(self):
        return cs.manifest(self.root)


def as_operator(ctx, approved=False):
    ctx.environ = {}
    ctx.fake_tty = True
    if approved:
        ctx.fake_approver = lambda argv, env, timeout: subprocess.CompletedProcess(argv, 0, '', '')


def private_write(path, value):
    path.write_text(json.dumps(value))
    path.chmod(0o600)


def seed_quiescence(run_dir, host_id, *, record=True):
    run_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    for mode in ('broadcast', 'quiet'):
        directory = run_dir / mode
        directory.mkdir(mode=0o700, exist_ok=True)
        private_write(directory / 'latest.json', {
            'mode': mode, 'kind': 'complete', 'interval_seconds': 180, 'max_reports': 3,
            'plan': [], 'running': [], 'pending': [], 'caller_owned': [],
            'acknowledged': [], 'local_tui_processes_without_paseo_id': [],
        })
    private_write(run_dir / 'operator-console.json', {
        'host_server_id_sha256': host_id, 'phase': 'console', 'operator': 'djbclark',
        'authorization': 'Operator confirms the test console.', 'utc': cs.utcnow(),
    })
    if record:
        helper = cs.quiet_helper()
        result = subprocess.CompletedProcess([], 0, '[]', '')
        receipt = helper.check_live(run_dir, host_id, result, mac=True)
        private_write(run_dir / helper.RECEIPT, receipt)
        cs._log_approval(run_dir, cs.quiet_approval_step(helper, receipt, 'console'), 'approved')


def run(fake, *args, operator=False, approved=False, hook=None, seed=True):
    ctx = cs.Ctx.for_test(fake.root)
    if operator:
        as_operator(ctx, approved=approved)
    if hook:
        hook(ctx)
    if seed and operator and '--run-dir' in args:
        run_dir = pathlib.Path(args[args.index('--run-dir') + 1])
        guarded = (args[0] in ('stop', 'swap', 'rollback') and '--apply' in args
                   or args[0] == 'quit-gate' and args[args.index('--phase') + 1] == 'before')
        if guarded and (run_dir.is_dir() or (args[0] == 'stop' and approved)) and not (run_dir / 'quiet-gate.json').exists():
            seed_quiescence(run_dir, ctx.expect['host_server_id_sha256'])
        if args[0] == 'quit-gate' and ('--target' not in args or args[args.index('--target') + 1] == 'new'):
            recovery = run_dir / 'rollback-quiescence'
            if run_dir.is_dir() and not (recovery / 'quiet-gate.json').exists():
                seed_quiescence(recovery, ctx.expect['host_server_id_sha256'])
        if guarded:
            original = ctx.run_paseo_cli
            def with_quiet_inventory(argv, timeout=60):
                if argv[:3] == ['ls', '-g', '--json']:
                    return subprocess.CompletedProcess(argv, 0, '[]', '')
                return original(argv, timeout)
            ctx.run_paseo_cli = with_quiet_inventory
    out = io.StringIO()
    try:
        with contextlib.redirect_stdout(out):
            rc = cs.main(list(args), _ctx=ctx)
    finally:
        if ctx.logf:
            ctx.logf.close()
    return rc, out.getvalue()


def no_quit_order(tc, out, label=''):
    """H-A / T-A: in the row text (everything from "ROW "), every sentence that names Cmd-Q or Quit forbids it."""
    tail = out[out.index('ROW '):] if 'ROW ' in out else out
    for sent in re.split(r'(?<=[.;:])\s+|\n', tail):
        if 'Cmd-Q' in sent or re.search(r'\bQuit\b', sent):
            tc.assertRegex(sent, r'\bnot\b|\bNOT\b', f'{label}: a quit order in {sent!r}')


class T(unittest.TestCase):
    def setUp(self):
        self.f = Fake()
        self.addCleanup(shutil.rmtree, self.f.tmp, ignore_errors=True)
        self.run_dir = self.f.run_dir

    def record_stopped(self):
        self.run_dir.mkdir(mode=0o700, exist_ok=True); os.chmod(self.run_dir, 0o700)
        self.ok(run(self.f, 'stop-check', '--run-dir', str(self.run_dir), '--expect-stopped'))

    def apply(self, step, *extra, hook=None):
        return run(self.f, step, '--run-dir', str(self.run_dir), *extra, '--apply', operator=True, approved=True, hook=hook)

    def ok(self, res, msg=''):
        self.assertEqual(res[0], 0, f'{msg}\n{res[1]}')
        return res[1]

    def launched(self):
        f = self.f; f.set_procs([])
        self.record_stopped()
        for s in ('snapshot', 'stage', 'swap', 'launch'):
            self.ok(self.apply(s), s)
        base = json.loads((self.run_dir / 'launch-baseline.json').read_text())['epoch']
        f.healthy(base)
        return base

    def smoke_args(self, seconds=4):
        ag = self.f.tmp / 'agents.json'; ag.write_text('[{"id":"11111111-2222-3333-4444-555555555555"}]')
        return ('smoke', '--run-dir', str(self.run_dir), '--seconds', str(seconds), '--agents-before', str(ag),
                '--agents-after', str(ag), '--window-seen')

    # ---- Rev 16 pinned constants, --version self-hash, RUNBOOK pin, and sudo-ask approval gate -----------------
    def test_real_constants_bind_vendor_and_fork_pins(self):
        pins = cs.EXPECT_REAL
        self.assertEqual(cs.RUNBOOK_SHA256, cs.sha_file(cs.RUNBOOK))
        self.assertEqual(pins['runbook_sha'], cs.RUNBOOK_SHA256)
        self.assertEqual(pins['old_cdhash'], 'bc0e3209205ea58384755f71f1f8de4a5fa079a8')
        self.assertEqual(pins['old_asar_sha'], 'eca2b5693ef5f746186c230bfb2cdd394b2737080418d2fe19aeb638a1ea9d45')
        self.assertEqual((pins['old_version'], pins['new_version']), ('0.21.1', '0.21.1'))
        self.assertEqual(pins['old_team'], 'XWZC8G497C')
        self.assertEqual(pins['old_signer_cn'], 'Apple Development: djbclark@gmail.com (R7NDWQV585)')
        self.assertEqual(pins['old_cert_sha256'], '7cdc6e2f47d3b6c1299a44e24f3329ba68359e28958402bf0613d49d8edb2150')
        self.assertEqual(pins['new_team'], 'XWZC8G497C')
        self.assertEqual(pins['new_signer_cn'], 'Apple Development: djbclark@gmail.com (R7NDWQV585)')
        self.assertEqual(pins['new_cert_sha256'], '7cdc6e2f47d3b6c1299a44e24f3329ba68359e28958402bf0613d49d8edb2150')
        self.assertEqual(pins['old_fork_build'], 'djbclark fork 13')
        self.assertEqual(pins['new_fork_build'], 'djbclark fork 15')
        self.assertFalse(pins['old_update_feed'])
        self.assertEqual(pins['shipit_state_sha'], '2bae296b3f81743826cfd94a0431314f1ceda576d1b9e49d96d91fa0ae5208b5')
        # Fork 15 macOS r8 artifact pins are intentionally unset while Actions is disabled (Option 1)
        self.assertIsNone(pins['zip_sha'])
        self.assertIsNone(pins['zip_size'])
        self.assertIsNone(pins['new_asar_sha'])
        self.assertIsNone(pins['new_cdhash'])
        self.assertEqual(pins['pending_names'], [])
        self.assertIsNone(pins['pending_sha'])
        self.assertIsNone(pins['pending_info_sha'])
        self.assertEqual(pins['pending_extra_sha256'], {})
        self.assertEqual(cs.ROLLBACK_COPY_REL, pathlib.Path('.local/state/paseo-rollback/20261218-fork13-0.21.1/Paseo.app'))
        self.assertNotIn(cs.sha_file(HERE / 'cutover_steps.py'), cs.RUNBOOK.read_text())

    def test_real_modes_bind_the_correct_vendor_and_rollback_copy(self):
        hosts = (
            ('bigmac', '0.21.1', cs.BIGMAC_ROLLBACK_COPY_REL),
            ('mac', '0.21.1', cs.ROLLBACK_COPY_REL),
        )
        for host, vendor_version, rollback in hosts:
            with self.subTest(host=host):
                ctx = cs.Ctx.for_test(self.f.root)
                ctx.test = False
                ctx.expect = dict(cs.EXPECT_REAL)
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(cs.main(['--host', host, '--version'], _ctx=ctx), 0)
                self.assertEqual(ctx.expect['old_version'], vendor_version)
                self.assertEqual(ctx.expect['new_version'], '0.21.1')
                self.assertEqual(ctx.rollback_copy, ctx.home / rollback)
                self.assertEqual(ctx.expect['pending_name'], 'Paseo-0.19.3-arm64.zip')
                self.assertEqual(ctx.expect['pending_names'], [])
                self.assertIsNone(ctx.expect['pending_sha'])
                self.assertIsNone(ctx.expect['pending_info_sha'])
                self.assertEqual(ctx.expect['pending_extra_sha256'], {})
        self.assertNotEqual(cs.EXPECT_REAL['host_server_id_sha256'], cs.EXPECT_MAC['host_server_id_sha256'])
        self.assertNotEqual(cs.EXPECT_REAL['shipit_state_sha'], cs.EXPECT_MAC['shipit_state_sha'])

    def test_runbook_stage_uses_the_pinned_artifact(self):
        if cs.EXPECT_REAL['zip_sha'] is None:
            self.skipTest('qualified signed artifact pins are unset')
        runbook = cs.RUNBOOK.read_text()
        stage = runbook.split('### Step 6. Stage the Signed Archive', 1)[1].split('### Step 7.', 1)[0]
        self.assertIn(str(cs.ZIP_REAL), stage)
        for key in ('zip_sha', 'zip_size', 'new_asar_sha', 'new_cdhash', 'new_team', 'new_cert_sha256'):
            self.assertIn(str(cs.EXPECT_REAL[key]), stage)

    def test_runbook_online_smoke_uses_a_separate_directory_directly_under_the_run_base(self):
        runbook = cs.RUNBOOK.read_text()
        online_smoke = runbook.split('#### Step 9b.', 1)[1].split('### Abort before the swap', 1)[0]
        self.assertIn('ONLINE_RUN="$B/', online_smoke)
        self.assertIn('CS quiet-gate --run-dir "$ONLINE_RUN"', online_smoke)
        self.assertIn('CS quiet-check --run-dir "$ONLINE_RUN"', online_smoke)
        self.assertIn('Never pass `--recovery` for step 9b.', online_smoke)
        ctx = cs.Ctx.for_test(self.f.root)
        self._run_dir()
        sibling = ctx.run_base / 'fixture-online-smoke'
        sibling.mkdir(mode=0o700)
        self.assertEqual(cs.check_run_dir(ctx, sibling), sibling)
        with self.assertRaisesRegex(cs.Refused, 'directly under'):
            cs.check_run_dir(ctx, self.run_dir / 'fixture-online-smoke')

    def test_mac_profile_pins_its_own_cache_and_blocks_drift(self):
        ctx = cs.Ctx.for_test(self.f.root)
        ctx.expect.update(cs.EXPECT_REAL)
        ctx.expect.update(cs.EXPECT_MAC)
        for entry in ctx.pending_dir.iterdir():
            entry.unlink()
        self.assertTrue(cs.pending_matches_expected(ctx, cs.pending_facts(ctx)))
        (ctx.pending_dir / 'unexpected.zip').write_bytes(b'drift')
        self.assertFalse(cs.pending_matches_expected(ctx, cs.pending_facts(ctx)))
        (ctx.pending_dir / 'unexpected.zip').unlink()
        expected = {
            ctx.expect["pending_name"]: b"mac pending",
            "current.blockmap": b"mac map",
            "update-info.json": b"mac metadata",
        }
        for name, content in expected.items():
            (ctx.pending_dir / name).write_bytes(content)
        ctx.expect["pending_names"] = sorted(expected)
        ctx.expect["pending_sha"] = sha(expected[ctx.expect["pending_name"]])
        ctx.expect["pending_info_sha"] = sha(expected["update-info.json"])
        ctx.expect["pending_extra_sha256"] = {"current.blockmap": sha(expected["current.blockmap"])}
        self.assertTrue(cs.pending_matches_expected(ctx, cs.pending_facts(ctx)))
        (ctx.pending_dir / "current.blockmap").write_bytes(b"wrong map")
        self.assertFalse(cs.pending_matches_expected(ctx, cs.pending_facts(ctx)))
        self.assertNotEqual(cs.EXPECT_MAC["host_server_id_sha256"], cs.EXPECT_REAL["host_server_id_sha256"])

    def test_real_mode_locks_all_commands_without_artifact_pins(self):
        def unpinned(ctx):
            ctx.test = False
            ctx.expect['zip_sha'] = None
        rc, out = run(self.f, 'stage', '--run-dir', str(self.run_dir), '--apply', hook=unpinned)
        self.assertEqual(rc, 2, out)
        self.assertIn('awaiting the qualified signed artifact', out)
        self.assertFalse(self.run_dir.exists())

    def test_rev15_version_prints_live_self_hash_and_runbook_pin(self):
        before = self.f.tree_manifest()
        out = self.ok(run(self.f, '--version'))
        self.assertIn(f'executor_sha256: {cs.sha_file(HERE / "cutover_steps.py")}', out)
        self.assertIn(f'runbook_sha256:  {cs.sha_file(cs.RUNBOOK)}', out)
        self.assertIn('match: True', out)
        self.assertEqual(before, self.f.tree_manifest(), '--version writes nothing')

    def test_rev15_runbook_sha_constant_mismatch_refuses_every_apply(self):
        f = self.f
        bad_rb = f.tmp / 'RUNBOOK-modified.md'
        bad_rb.write_text(cs.RUNBOOK.read_text() + '\n# tampered\n')
        approver_called = []
        def spy_approver(argv, env, timeout):
            approver_called.append(argv)
            return subprocess.CompletedProcess(argv, 0, '', '')
        with mock.patch.object(cs, 'RUNBOOK', bad_rb):
            # stop --apply refuses exit 2 BEFORE calling approver
            rc, out = run(f, 'stop', '--run-dir', str(self.run_dir), '--apply', operator=True,
                          hook=lambda c: setattr(c, 'fake_approver', spy_approver))
            self.assertEqual(rc, 2, out); self.assertIn('expected pinned', out)
            self.assertEqual(approver_called, [])
            # snapshot --apply refuses exit 2 BEFORE calling approver
            f.set_procs([]); self.record_stopped()
            rc, out = run(f, 'snapshot', '--run-dir', str(self.run_dir), '--apply', operator=True,
                          hook=lambda c: setattr(c, 'fake_approver', spy_approver))
            self.assertEqual(rc, 2, out); self.assertIn('expected pinned', out)
            self.assertEqual(approver_called, [])
        # Also test launch --record-baseline with mismatched RUNBOOK
        self.run_dir = f.base / '20261121-2155'
        f.set_procs([]); self.record_stopped()
        for s in ('snapshot', 'stage', 'swap'):
            self.ok(self.apply(s), s)
        with mock.patch.object(cs, 'RUNBOOK', bad_rb):
            rc, out = run(f, 'launch', '--run-dir', str(self.run_dir), '--record-baseline', operator=True,
                          hook=lambda c: setattr(c, 'fake_approver', spy_approver))
            self.assertEqual(rc, 2, out); self.assertIn('expected pinned', out)
            self.assertEqual(approver_called, [])

    def test_rev15_every_apply_refuses_without_approval_and_runs_with_fake_approver(self):
        """Rev 15: every mutating command refuses (exit 3) without approval / on timeout / on error / on overlong text,
        uses sudo-ask with live short hashes (<700 chars) or /usr/bin/sudo fallback when missing, and logs approvals."""
        f = self.f
        exe12 = cs.sha_file(HERE / 'cutover_steps.py')[:12]
        rb12 = cs.sha_file(cs.RUNBOOK)[:12]
        exp = json.loads((f.root / 'expect.json').read_text())
        zip12, cd12 = exp['zip_sha'][:12], exp['new_cdhash'][:12]

        # Real SUDO_ASK resolves from pwd, never $HOME
        pw_home = pwd.getpwuid(os.getuid()).pw_dir
        with mock.patch.dict(os.environ, {'HOME': '/tmp/fake-home', 'BASH_ENV': '/tmp/evil.sh', 'CLAUDECODE': '1'}):
            self.assertTrue(cs.SUDO_ASK.startswith(pw_home + '/'))
            aenv = cs._auth_env()
            self.assertEqual(aenv['HOME'], pw_home)
            self.assertNotIn('BASH_ENV', aenv); self.assertNotIn('CLAUDECODE', aenv)

        # Overlong dialog text and newlines fail closed with ApprovalDenied WITHOUT invoking run_approver
        ctx_chk = cs.Ctx.for_test(f.root)
        with self.assertRaises(cs.ApprovalDenied):
            cs.approve(ctx_chk, 'stop', 'line1\nline2')
        with self.assertRaises(cs.ApprovalDenied):
            cs.approve(ctx_chk, 'stop', 'A' * 650)
        self.assertEqual(ctx_chk.approval_calls, [])

        # Missing sudo-ask must never approve through a NOPASSWD fallback.
        ctx_fb = cs.Ctx.for_test(f.root)
        ctx_fb.fake_sudo_ask_exists = False
        ctx_fb.fake_approver = lambda argv, env, timeout: subprocess.CompletedProcess(argv, 0, '', '')
        with self.assertRaisesRegex(cs.ApprovalDenied, 'sudo-ask unavailable'):
            cs.approve(ctx_fb, 'snapshot', cs.DIALOG_LINES['snapshot'])
        self.assertEqual(ctx_fb.approval_calls, [])

        # Helper to assert refusal (default, timeout, OSError) and then approve and inspect dialog text
        seen_texts = {}
        def check_gate(step, args, check_unchanged):
            # 1. Default FakeCtx approver refuses -> exit 3
            rc, out = run(f, *args, operator=True, approved=False)
            self.assertEqual(rc, 3, f'{step} default refuse: {out}')
            check_unchanged()
            # 2. Timeout -> exit 3
            def raise_to(argv, env, timeout):
                raise subprocess.TimeoutExpired(argv, timeout)
            rc, out = run(f, *args, operator=True, hook=lambda c: setattr(c, 'fake_approver', raise_to))
            self.assertEqual(rc, 3, f'{step} timeout: {out}')
            check_unchanged()
            # 3. OSError -> exit 3
            def raise_os(argv, env, timeout):
                raise OSError('missing')
            rc, out = run(f, *args, operator=True, hook=lambda c: setattr(c, 'fake_approver', raise_os))
            self.assertEqual(rc, 3, f'{step} oserror: {out}')
            check_unchanged()
            # 4. Approving fake -> exit 0, capture argv/text/env
            calls = []
            def ok_app(argv, env, timeout):
                calls.append((argv, env, timeout))
                return subprocess.CompletedProcess(argv, 0, '', '')
            out = self.ok(run(f, *args, operator=True, hook=lambda c: setattr(c, 'fake_approver', ok_app)), f'{step} approve')
            self.assertEqual(len(calls), 1, step)
            argv, env, timeout = calls[0]
            self.assertEqual(argv[:5], [str(f.root / 'fake-sudo-ask'), '--no-window', '-k', '/usr/bin/printf', '%s\\n'])
            text = argv[5]
            self.assertLessEqual(len(text), 700, f'{step}: len={len(text)}')
            self.assertLessEqual(cs._dialog_cost(text), cs.DIALOG_COST_MAX, f'{step}: cost')
            self.assertNotIn('\n', text); self.assertNotIn('\r', text)
            self.assertIn(step, text)
            for tok in (f'zip={zip12}', f'cd={cd12}', f'exe={exe12}', f'rb={rb12}'):
                self.assertIn(tok, text, f'{step}: missing {tok} in {text}')
            self.assertNotIn('BASH_ENV', env); self.assertEqual(timeout, cs.AUTH_TIMEOUT)
            seen_texts[step] = text
            return out

        self._run_dir()
        # 1. stop --apply
        check_gate('stop', ('stop', '--run-dir', str(self.run_dir), '--apply'),
                   lambda: self.assertFalse((self.run_dir / 'stop.done.json').exists()))
        self.assertIn('Stops the Paseo daemon: every agent, including the lead, stops mid-turn and every Paseo terminal closes; nothing runs again until the new app starts in step 8', seen_texts['stop'])
        # 2. snapshot --apply
        check_gate('snapshot', ('snapshot', '--run-dir', str(self.run_dir), '--apply'),
                   lambda: self.assertFalse((self.run_dir / 'snapshot').exists()))
        # 3. stage --apply
        check_gate('stage', ('stage', '--run-dir', str(self.run_dir), '--apply'),
                   lambda: self.assertFalse((self.run_dir / 'stage').exists()))
        # 4. swap --apply
        check_gate('swap', ('swap', '--run-dir', str(self.run_dir), '--apply'),
                   lambda: self.assertFalse((self.run_dir / 'swap.done.json').exists()))
        # 5. launch --record-baseline
        check_gate('launch-record-baseline', ('launch', '--run-dir', str(self.run_dir), '--record-baseline'),
                   lambda: self.assertFalse((self.run_dir / 'launch-baseline.json').exists()))
        self.assertEqual(self.apply('launch')[0], 1, 'manual reservation bars a second launch')
        # Reset the fake launch reservation to exercise the alternative apply path.
        (self.run_dir / 'launch.done.json').unlink()
        # 6. launch --apply
        check_gate('launch', ('launch', '--run-dir', str(self.run_dir), '--apply'),
                   lambda: self.assertFalse((f.root / 'launched.txt').exists()))
        # Prepare for rollback (offline quit custom 0.17.1)
        base = json.loads((self.run_dir / 'launch-baseline.json').read_text())['epoch']
        f.healthy(base); f.set_net(offline=True)
        self.ok(run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--phase', 'before', operator=True))
        f.healthy(base, gui=False)
        self.ok(run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--phase', 'after', operator=True))
        f.set_procs([]); (f.root / 'lsof.txt').write_text('')
        # 7. rollback --apply
        check_gate('rollback', ('rollback', '--run-dir', str(self.run_dir), '--apply'),
                   lambda: self.assertFalse((self.run_dir / 'rollback.done.json').exists()))
        # Verify approvals.jsonl logged all outcomes (mode 0600, utc/step/outcome, no secrets)
        ap_log = self.run_dir / 'approvals.jsonl'
        self.assertTrue(ap_log.is_file())
        self.assertEqual(stat.S_IMODE(ap_log.stat().st_mode), 0o600)
        recs = [json.loads(l) for l in ap_log.read_text().splitlines()]
        approved_steps = {r['step'] for r in recs if r['outcome'] == 'approved' and not r['step'].startswith('quiet-')}
        self.assertEqual(approved_steps, {'stop', 'snapshot', 'stage', 'swap', 'launch-record-baseline', 'launch', 'rollback'})
        self.assertIn('refused', {r['outcome'] for r in recs})
        self.assertIn('timeout', {r['outcome'] for r in recs})
        self.assertIn('error', {r['outcome'] for r in recs})

    def test_rev15_stop_apply_order_dialog_and_snapshot_stop_record_requirement(self):
        """Rev 15: verifies exact stop --apply order (ls -> approve -> daemon stop -> stopped_checks -> marker),
        no --force/--keep-terminals, abort hint on post-stop FAIL, and snapshot stop-record gate."""
        f = self.f
        self._run_dir()
        # Check-only stop writes nothing and calls neither approver nor CLI
        before_root = f.tree_manifest()
        out_chk = self.ok(run(f, 'stop', '--run-dir', str(self.run_dir)))
        self.assertIn('CHECK ONLY', out_chk)
        self.assertEqual(before_root, f.tree_manifest())
        # Trace exact order during stop --apply
        events = []
        def fake_cli(args, timeout):
            if args[0] == 'ls':
                events.append(('ls', list(args)))
                return subprocess.CompletedProcess(args, 0, '[{"id":"11111111-2222-3333-4444-555555555555"}]\n', '')
            if args[:2] == ['daemon', 'stop']:
                events.append(('daemon-stop', list(args)))
                self.assertNotIn('--force', args)
                self.assertNotIn('--keep-terminals', args)
                f.set_procs([]); (f.root / 'lsof.txt').write_text('')
                return subprocess.CompletedProcess(args, 0, 'stopped\n', '')
            raise AssertionError(f'unexpected cli args: {args}')
        def fake_app(argv, env, timeout):
            events.append(('approve', argv[4]))
            # Agent list must ALREADY exist before approval dialog appears
            self.assertTrue((self.run_dir / 'pre-stop-agents.json').is_file())
            self.assertTrue((self.run_dir / 'pre-stop-agents.pre-quit.json').is_file())
            return subprocess.CompletedProcess(argv, 0, '', '')
        def hook(c):
            c.fake_paseo_cli = fake_cli
            c.fake_approver = fake_app
        out_stop = self.ok(self.apply('stop', hook=hook))
        self.assertIn('STOPPED.', out_stop)
        self.assertEqual([e[0] for e in events], ['ls', 'approve', 'daemon-stop'])
        self.assertTrue((self.run_dir / 'stop.done.json').is_file())
        # With stop.done.json, snapshot --apply succeeds
        self.ok(self.apply('snapshot'))

        # Post-stop failure (leftover Paseo Helper after daemon stop) -> exit 1, no stop.done.json, prints ABORT_HINT_NO_SNAP
        self.run_dir = f.base / '20261121-2160'
        self._run_dir()
        f.set_procs(f.daemon_procs())
        def stop_leaves_helper(args, timeout):
            if args[0] == 'ls':
                return subprocess.CompletedProcess(args, 0, '[{"id":"a1"}]\n', '')
            f.set_procs([P(46288, 1, f'/Applications/Paseo.app/{HELPER_REL}', txt=[f'{SHIPIT_TMP}/{HELPER_REL}'])])
            return subprocess.CompletedProcess(args, 0, 'stopped\n', '')
        rc, out_fail = self.apply('stop', hook=lambda c: setattr(c, 'fake_paseo_cli', stop_leaves_helper))
        self.assertEqual(rc, 1, out_fail)
        self.assertFalse((self.run_dir / 'stop.done.json').exists())
        self.assertIn('do NOT start', out_fail)
        self.assertNotIn('nothing has been stopped', out_fail)

        # snapshot --apply REFUSES without stop.done.json OR stopped-state.json, then SUCCEEDS with stopped-state.json
        self.run_dir = f.base / '20261121-2161'
        self._run_dir()
        f.set_procs([])
        rc, out_nos = self.apply('snapshot')
        self.assertEqual(rc, 1, out_nos)
        self.assertIn('FAIL daemon stop recorded', out_nos)
        self.assertFalse((self.run_dir / 'snapshot').exists())
        # Recording stopped-state via stop-check --run-dir --expect-stopped (GUI-quit-stopped-daemon branch) lets snapshot pass
        self.record_stopped()
        self.assertTrue((self.run_dir / 'stopped-state.json').is_file())
        self.ok(self.apply('snapshot'))

    def test_rev15_no_remaining_legacy_approval_or_typed_confirm_machinery_anywhere(self):
        """Rev 15: asserts removed machinery does not exist in code, RUNBOOK, tests, or printed outputs."""
        self.assertFalse(hasattr(cs, 'G' + 'O_RE'))
        self.assertFalse(hasattr(cs, 'check' + '_go'))
        self.assertFalse(hasattr(cs, 'read' + '_confirm'))
        # Old flag rejected by argparse (exit 2)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
            cs.main(['snapshot', '--run-dir', str(self.run_dir), '--' + 'go', 'x'], _ctx=cs.Ctx.for_test(self.f.root))
        self.assertEqual(cm.exception.code, 2)
        forbidden = re.compile(
            r'--' + 'go' + r'\b'
            + r'|' + 'G' + 'O_RE'
            + r'|' + 'check' + '_go'
            + r'|' + 'read' + '_confirm'
            + r'|' + 'fake' + '_confirm'
            + r'|/' + 'dev/tty'
            + r'|' + 'APPLY-' + '(?:SWAP|SNAPSHOT|STAGE|LAUNCH|ROLLBACK)'
            + r'|' + 'G' + 'O ' + '(?:line|v0171|window|quiet)'
            + r'|' + 'quiet' + ' window'
            + r'|' + 'every-agent-and-' + 'terminal-stops-accepted'
            + r'|' + 'daemon-stop-and-' + 'restart-accepted'
            + r'|\b' + 'G' + r'O\b'
        )
        for path in (HERE / 'cutover_steps.py', cs.RUNBOOK, HERE / 'test_cutover_steps.py'):
            txt = path.read_text()
            m = forbidden.search(txt)
            self.assertIsNone(m, f'forbidden legacy text in {path.name}: {m and m.group(0)!r}')
        # Also verify printed outputs of key commands
        f = self.f
        self._run_dir()
        for label, argv in (
            ('version', ('--version',)),
            ('stop-check', ('stop-check', '--run-dir', str(self.run_dir))),
            ('stop check', ('stop', '--run-dir', str(self.run_dir))),
            ('snapshot fail abort_hint', ('snapshot', '--run-dir', str(self.run_dir))),
        ):
            _, out = run(f, *argv)
            m = forbidden.search(out)
            self.assertIsNone(m, f'forbidden legacy text in printed {label}: {m and m.group(0)!r}')

    # ---- M1 / R1 / R2 / R3 / TG-a / TG-b: state-light conservative abort_hint -----------------------------------
    def test_m1_abort_hint_splits_on_snapshot_marker(self):
        """R1 / R2 / TG-a / TG-b: without snapshot.done.json, abort_hint NEVER claims 'nothing has been stopped' and
        ALWAYS prints 'do NOT start' + both pre-step-4 and post-step-4 clauses (no daemon start). With snapshot.done.json,
        prints case 2 with daemon start."""
        f = self.f
        self.assertFalse(hasattr(cs, 'daemon_is_live'), 'R1: daemon_is_live liveness guessing removed')

        def assert_no_snap_hint(out, label):
            self.assertNotIn('nothing has been stopped', out, label)
            self.assertIn('do NOT start', out, label)
            self.assertIn('If you have NOT run step 4 yet, change nothing', out, label)
            self.assertIn('A STOP that names a Paseo GUI comes first', out, label)
            self.assertNotIn('daemon start --home', out, label)
            self.assertNotIn('finish step 4', out, label)

        # 1. Pre-step-4 live daemon (check-only snapshot and stage, no pre-stop-agents.json)
        f.set_procs(f.daemon_procs())
        for step in ('snapshot', 'stage'):
            rc, out = run(f, step, '--run-dir', str(self.run_dir))
            self.assertEqual(rc, 1, f'{step}: {out}')
            assert_no_snap_hint(out, f'live daemon {step}')

        # Prepare $RUN with pre-stop-agents.json for post-step-4 leftover scenarios (R1 / TG-a / TG-b)
        self.run_dir.mkdir(mode=0o700); os.chmod(self.run_dir, 0o700)
        (self.run_dir / 'pre-stop-agents.json').write_text('[]')

        # 2. R1 / TG-b: leftover Paseo Helper with ppid 1 only + pre-stop-agents.json present
        helper = P(46288, 1, f'/Applications/Paseo.app/{HELPER_REL}', txt=[f'{SHIPIT_TMP}/{HELPER_REL}'])
        f.set_procs([helper]); (f.root / 'lsof.txt').write_text('')
        rc, out = run(f, 'snapshot', '--run-dir', str(self.run_dir))
        self.assertEqual(rc, 1, out)
        assert_no_snap_hint(out, 'leftover Helper ppid 1 check-only')
        rc, out = self.apply('snapshot')
        self.assertEqual(rc, 1, out)
        assert_no_snap_hint(out, 'leftover Helper ppid 1 apply')

        # 3. TG-a: stale paseo.pid-only (pid 44424 reused by unrelated binary, no Paseo procs)
        f.set_procs([P(44424, 1, '/usr/bin/whatever', txt=['/usr/bin/whatever'])])
        rc, out = run(f, 'snapshot', '--run-dir', str(self.run_dir))
        self.assertEqual(rc, 1, out)
        assert_no_snap_hint(out, 'pid-file-only')

        # 4. TG-a: foreign listener-only on port 7263 (no Paseo procs, dead pidfile)
        f.set_procs([]); (f.root / 'lsof.txt').write_text('p9999\n')
        rc, out = run(f, 'snapshot', '--run-dir', str(self.run_dir))
        self.assertEqual(rc, 1, out)
        assert_no_snap_hint(out, 'listener-only')
        (f.root / 'lsof.txt').write_text('')

        # 5. TG-a: GUI-only (vendor GUI running)
        f.set_procs(f.gui_vendor_procs())
        rc, out = run(f, 'snapshot', '--run-dir', str(self.run_dir))
        self.assertEqual(rc, 1, out)
        assert_no_snap_hint(out, 'GUI-only')
        self.assertIn('do NOT quit it online', out)

        # 6. R2: daemon stopped without snapshot — BOTH with and without pre-stop-agents.json (check-only and --apply)
        f.set_procs([])
        self.record_stopped()
        with mock.patch.object(cs.shutil, 'disk_usage', return_value=mock.Mock(free=10)):
            rc, out = run(f, 'snapshot', '--run-dir', str(self.run_dir))
        self.assertEqual(rc, 1, out)
        assert_no_snap_hint(out, 'stopped no-snap with pre-stop-agents.json')

        (self.run_dir / 'pre-stop-agents.json').unlink()
        with mock.patch.object(cs.shutil, 'disk_usage', return_value=mock.Mock(free=10)):
            rc, out = run(f, 'snapshot', '--run-dir', str(self.run_dir))
        self.assertEqual(rc, 1, out)
        assert_no_snap_hint(out, 'R2 stopped no-snap check-only without pre-stop-agents.json')

        with mock.patch.object(cs, 'ditto', side_effect=cs.Stop('ditto boom')):
            rc, out = self.apply('snapshot')
        self.assertEqual(rc, 1, out)
        assert_no_snap_hint(out, 'stopped no-snap apply ditto Stop')

        # 7. Once snapshot.done.json exists, a stage FAIL prints case 2 with daemon start
        self.run_dir = f.base / '20261121-2102'
        self.record_stopped()
        self.ok(self.apply('snapshot'))
        zb = f.zip.read_bytes(); f.zip.write_bytes(zb + b'bad')
        rc, out = run(f, 'stage', '--run-dir', str(self.run_dir))
        f.zip.write_bytes(zb)
        self.assertEqual(rc, 1, out)
        self.assertIn('case 2: a stopped snapshot exists', out)
        self.assertIn('daemon start --home', out)
        self.assertNotIn('No stopped snapshot exists', out)
        self.assertNotIn('nothing has been stopped', out)

    def test_r3_abort_hint_on_unexpected_exception_and_hint_error_fallback(self):
        """R3: unexpected Exception still calls abort_hint; an error inside abort_hint falls back cleanly without traceback."""
        f = self.f; f.set_procs([])
        self.record_stopped()
        # (a) PermissionError from manifest during snapshot --apply -> STOP unexpected + ABORT_HINT_NO_SNAP
        with mock.patch.object(cs, 'manifest', side_effect=PermissionError('denied')):
            rc, out = self.apply('snapshot')
        self.assertEqual(rc, 1, out)
        self.assertIn('STOP unexpected PermissionError', out)
        self.assertIn('do NOT start', out)
        self.assertIn('No stopped snapshot exists', out)
        self.assertNotIn('daemon start --home', out)
        # (b) Error raised inside abort_hint itself -> falls back to ABORT_HINT_FALLBACK, returns 1 with no traceback
        self.run_dir = f.base / '20261121-2103'
        self.record_stopped()
        with mock.patch.object(cs, 'ditto', side_effect=cs.Stop('ditto boom')):
            real_dm = cs.done_marker
            calls = [0]
            def flaky_dm(run_dir, name):
                calls[0] += 1
                if calls[0] >= 3:
                    raise OSError('stat failed inside abort_hint')
                return real_dm(run_dir, name)
            with mock.patch.object(cs, 'done_marker', flaky_dm):
                rc, out = self.apply('snapshot')
        self.assertEqual(rc, 1, out)
        self.assertIn('Do NOT start the daemon unless', out)
        self.assertIn('Abort before the swap', out)
        self.assertNotIn('Traceback', out)

    def test_tg3_txt_marks_catch_aside_and_snapshot_non_gui_processes(self):
        """TG3: non-GUI process mapping a path inside aside/snapshot bundle (any_gui_procs empty) caught by TXT_MARKS."""
        f = self.f
        for label, mapped in (
            ('aside bundle', f'{self.run_dir}/old/{cs.APP_ASIDE_NAME}/Contents/Frameworks/Electron Framework'),
            ('snapshot bundle', f'{self.run_dir}/snapshot/{cs.APP_SNAP_NAME}/Contents/Frameworks/Electron Framework'),
        ):
            f.set_procs([P(7200, 1, 'node /tmp/helper.js', txt=[mapped])])
            rc, out = run(f, 'stop-check', '--expect-stopped')
            self.assertEqual(rc, 1, f'{label}: {out}')
            self.assertIn('FAIL no Paseo process is running', out, label)
            self.assertIn('OK   no Paseo GUI process from any bundle', out, label)
        f.set_procs([])
        self.ok(run(f, 'stop-check', '--expect-stopped'))

    # ---- L2: renamed-bundle GUI is a hard FAIL in stopped_checks ------------------------------------------------
    def test_l2_renamed_bundle_gui_is_hard_fail_in_stopped_checks(self):
        """L2: a GUI from aside/snapshot/rollback bundle with NO Helper children still fails stopped_checks."""
        f = self.f
        for label, exe in (
            ('aside bundle', f'{self.run_dir}/old/{cs.APP_ASIDE_NAME}/Contents/MacOS/Paseo'),
            ('snapshot bundle', f'{self.run_dir}/snapshot/{cs.APP_SNAP_NAME}/Contents/MacOS/Paseo'),
            ('arbitrary renamed bundle', '/tmp/RandomCopy.app/Contents/MacOS/Paseo'),
        ):
            f.set_procs([P(7100, 1, exe, txt=[exe])])
            rc, out = run(f, 'stop-check', '--expect-stopped')
            self.assertEqual(rc, 1, f'{label}: {out}')
            self.assertIn('FAIL no Paseo GUI process from any bundle', out, label)
        f.set_procs([])
        self.ok(run(f, 'stop-check', '--expect-stopped'))

    # ---- T2 & T5: direct unit tests of bundle_identity_ok (no-feed and symlink refusal) -------------------------
    def test_t2_bundle_identity_new_refuses_app_update_yml_directly(self):
        """T2: bundle_identity_ok(ctx, app, 'new') directly rejects app-update.yml (file or symlink)."""
        f = self.f
        ctx = cs.Ctx.for_test(f.root)
        custom = f.tmp / 'zipsrc/Paseo.app'
        ok, facts = cs.bundle_identity_ok(ctx, custom, 'new')
        self.assertTrue(ok, facts); self.assertFalse(facts['hasUpdateFeed'])
        feed = custom / 'Contents/Resources/app-update.yml'
        feed.write_text('provider: github\n')
        ok, facts = cs.bundle_identity_ok(ctx, custom, 'new')
        self.assertFalse(ok, facts); self.assertTrue(facts['hasUpdateFeed'])
        feed.unlink()
        os.symlink('Info.plist', feed)
        ok, facts = cs.bundle_identity_ok(ctx, custom, 'new')
        self.assertFalse(ok, facts); self.assertTrue(facts['hasUpdateFeed'])
        feed.unlink()

    def test_t5_bundle_identity_refuses_symlinked_bundle(self):
        """T5: bundle_identity_ok rejects a symlinked rollback copy directly (bypassing FakeCtx.check_test_path)."""
        f = self.f
        ctx = cs.Ctx.for_test(f.root)
        link = f.tmp / 'rollback-link.app'
        os.symlink(f.app, link)
        ok, facts = cs.bundle_identity_ok(ctx, link, 'old')
        self.assertFalse(ok, facts); self.assertTrue(facts['symlink'])

    # ---- stop-check: GUI-absent precondition, daemon facts, L4 pending names, L5 pre-cutover main.log -----------
    def test_stop_check_records_daemon_facts_and_l5_pre_cutover_mainlog(self):
        out = self.ok(run(self.f, 'stop-check'))
        self.assertIn('OK   no Paseo GUI process is running', out)
        self.assertIn('daemon version per log tail (as found): 0.18.1', out)
        self.assertIn('self-hash executor=', out)
        self.assertIn('CS stop --run-dir "$RUN" --apply', out)
        self.assertIn('IMPACT (definite):', out)
        self.assertNotIn('never-printed', out)
        self.assertNotIn(SECRET_ARG, out)
        # L5 / N4 / TG4: missing --run-dir reported; failing stop-check writes nothing; first record wins (O_EXCL)
        out_miss = self.ok(run(self.f, 'stop-check', '--run-dir', str(self.run_dir)))
        self.assertIn('does not exist yet', out_miss)
        self.assertFalse(self.run_dir.exists())
        self.run_dir.mkdir(mode=0o700); os.chmod(self.run_dir, 0o700)
        self.f.set_procs(self.f.daemon_procs() + self.f.gui_vendor_procs())
        rc_fail, _ = run(self.f, 'stop-check', '--run-dir', str(self.run_dir))
        self.assertEqual(rc_fail, 1)
        self.assertFalse((self.run_dir / 'pre-cutover-mainlog.json').exists(), 'TG4: nothing written on FAIL')
        self.f.set_procs(self.f.daemon_procs())
        out_r = self.ok(run(self.f, 'stop-check', '--run-dir', str(self.run_dir)))
        self.assertIn('recorded pre-cutover-mainlog.json', out_r)
        first_rec = json.loads((self.run_dir / 'pre-cutover-mainlog.json').read_text())
        # Append to main.log and re-run stop-check --run-dir -> first record MUST NOT move forward!
        ml = self.f.home / 'Library/Logs/Paseo/main.log'
        ml.write_text(ml.read_text() + 'quitAndInstall sneaky\n')
        out_r2 = self.ok(run(self.f, 'stop-check', '--run-dir', str(self.run_dir)))
        self.assertIn('first record kept', out_r2)
        self.assertIn(f'utc={first_rec["utc"]}', out_r2)
        self.assertIn('fresh run dir', out_r2)
        self.assertEqual([p.name for p in self.run_dir.glob('*.tmp')], [], 'no leftover temp files')
        self.assertEqual(json.loads((self.run_dir / 'pre-cutover-mainlog.json').read_text()), first_rec)
        # Removing optional beta2 bundle does not fail stop-check
        shutil.rmtree(self.f.apps / 'Paseo-local-beta2.app')
        out2 = self.ok(run(self.f, 'stop-check'))
        self.assertNotIn('fall back to', out2)

    def test_r4_tgc_pre_cutover_mainlog_atomic_unreadable_and_symlink(self):
        """R4 / TG-c: partial/empty pre-cutover-mainlog.json or planted symlink never crashes quit-gate or window-facts
        (treated as missing -> doubt -> Row 4), and stop-check never overwrites a symlink target or leaves .tmp files."""
        f = self.f; f.set_net(offline=True)
        self._run_dir()
        pc = self.run_dir / 'pre-cutover-mainlog.json'
        for label, bad_text in (('empty', ''), ('partial JSON', '{"utc": "2026-'), ('non-dict JSON', '[]')):
            if pc.exists() or pc.is_symlink():
                pc.unlink()
            pc.write_text(bad_text)
            f.set_procs(f.daemon_procs())
            out_sc = self.ok(run(f, 'stop-check', '--run-dir', str(self.run_dir)), label)
            self.assertIn('first record kept', out_sc, label)
            self.assertIn('utc=UNREADABLE', out_sc, label)
            self.assertEqual(pc.read_text(), bad_text, f'{label}: must not overwrite')
            self.assertEqual([p.name for p in self.run_dir.glob('*.tmp')], [], label)
            # quit-gate --target old --phase after fails cleanly (no JSONDecodeError / STOP unexpected)
            rc_qg, out_qg = run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--target', 'old', '--phase', 'after', operator=True)
            self.assertEqual(rc_qg, 1, f'{label}: {out_qg}')
            self.assertIn('FAIL no quitAndInstall line', out_qg, label)
            self.assertNotIn('STOP unexpected', out_qg, label)
            self.assertNotIn('JSONDecodeError', out_qg, label)
            # window-facts --window vendor0.17.1 returns Row 4 cleanly
            out_wf = self.row(self.wf(), 4)
            self.assertNotIn('STOP unexpected', out_wf, label)
            self.assertNotIn('JSONDecodeError', out_wf, label)

        # Planted dangling symlink at pre-cutover-mainlog.json
        pc.unlink()
        os.symlink(str(f.tmp / 'nonexistent-target.json'), pc)
        out_sc = self.ok(run(f, 'stop-check', '--run-dir', str(self.run_dir)), 'dangling symlink')
        self.assertIn('utc=UNREADABLE', out_sc)
        self.assertTrue(pc.is_symlink())
        self.assertFalse((f.tmp / 'nonexistent-target.json').exists(), 'dangling symlink target must not be created')
        self.assertEqual([p.name for p in self.run_dir.glob('*.tmp')], [])
        self.row(self.wf(), 4)

        # Planted symlink to an existing valid JSON decoy -> target untouched AND refused as symlink (Row 4)
        pc.unlink()
        decoy = f.tmp / 'decoy.json'
        decoy_body = json.dumps({'utc': '2020-01-01T00:00:00+00:00', 'mainlog': {'ino': 1, 'offset': 99999}})
        decoy.write_text(decoy_body)
        os.symlink(str(decoy), pc)
        out_sc = self.ok(run(f, 'stop-check', '--run-dir', str(self.run_dir)), 'live symlink')
        self.assertIn('utc=UNREADABLE', out_sc)
        self.assertEqual(decoy.read_text(), decoy_body, 'symlink target must not be overwritten')
        self.assertEqual([p.name for p in self.run_dir.glob('*.tmp')], [])
        self.row(self.wf(), 4)

    def test_stop_check_has_no_before_window_flag(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
            cs.main(['stop-check', '--before-window'], _ctx=cs.Ctx.for_test(self.f.root))
        self.assertEqual(cm.exception.code, 2)

    def test_stop_check_refuses_any_running_gui_and_each_changed_precondition(self):
        f = self.f
        def expect_fail(label, mutate, undo):
            mutate()
            rc, out = run(f, 'stop-check')
            self.assertEqual(rc, 1, f'{label}: {out}')
            self.assertIn('FAIL', out, label)
            undo()
            self.assertEqual(run(f, 'stop-check')[0], 0, f'{label} undo')

        expect_fail('installed GUI running', lambda: f.set_procs(f.daemon_procs() + f.gui_vendor_procs()),
                    lambda: f.set_procs(f.daemon_procs()))
        b2_exe = str(f.apps / 'Paseo-local-beta2.app/Contents/MacOS/Paseo')
        expect_fail('stray beta2 GUI running', lambda: f.set_procs(f.daemon_procs() + [P(950, 1, b2_exe, txt=[b2_exe])]),
                    lambda: f.set_procs(f.daemon_procs()))
        rb_exe = str(f.rollback_copy / 'Contents/MacOS/Paseo')
        expect_fail('rollback copy GUI running', lambda: f.set_procs(f.daemon_procs() + [P(951, 1, rb_exe, txt=[rb_exe])]),
                    lambda: f.set_procs(f.daemon_procs()))
        asar = f.app / 'Contents/Resources/app.asar'
        expect_fail('installed asar changed', lambda: asar.write_bytes(b'x'), lambda: asar.write_bytes(f.old_asar))
        expect_fail('installed CDHash mismatch',
                    lambda: f.write_cdhashes(by_path={os.path.realpath(f.app): '00' * 20}),
                    lambda: f.write_cdhashes())
        info = f.app / 'Contents/Info.plist'; orig = info.read_bytes()
        expect_fail('installed version changed',
                    lambda: info.write_bytes(plistlib.dumps({'CFBundleShortVersionString': '0.17.2', 'CFBundleIdentifier': 'sh.paseo.desktop'})),
                    lambda: info.write_bytes(orig))
        rb_aside = f.tmp / 'rb-aside'
        expect_fail('rollback copy missing', lambda: shutil.move(str(f.rollback_copy), str(rb_aside)),
                    lambda: shutil.move(str(rb_aside), str(f.rollback_copy)))
        rb_asar = f.rollback_copy / 'Contents/Resources/app.asar'
        expect_fail('rollback copy asar tampered', lambda: rb_asar.write_bytes(b'bad'),
                    lambda: rb_asar.write_bytes(f.old_asar))
        expect_fail('rollback copy CDHash tampered',
                    lambda: f.write_cdhashes(by_path={os.path.realpath(f.rollback_copy): '11' * 20}),
                    lambda: f.write_cdhashes())
        pz = f.home / 'Library/Caches/@getpaseodesktop-updater/pending' / cs.PENDING_NAME
        expect_fail('pending zip changed', lambda: pz.write_bytes(b'other'), lambda: pz.write_bytes(f.pending_bytes))
        # L4: an extra zip dropped alongside the original pending zip MUST also fail!
        extra_pz = f.home / 'Library/Caches/@getpaseodesktop-updater/pending/Paseo-0.17.2-arm64.zip'
        expect_fail('L4 extra file in pending dir', lambda: extra_pz.write_bytes(b'newer'), lambda: extra_pz.unlink())
        ls = f.root / 'launchctl-shipit.txt'
        expect_fail('ShipIt running', lambda: ls.write_text(f.shipit_text(state='running')), lambda: ls.write_text(f.shipit_text()))
        expect_fail('ShipIt endpoint active', lambda: ls.write_text(f.shipit_text(active=1)), lambda: ls.write_text(f.shipit_text()))
        upd = f.home / 'Library/Caches/sh.paseo.desktop.ShipIt/update.abc'
        expect_fail('ShipIt staged update', lambda: upd.mkdir(), lambda: upd.rmdir())
        st = f.home / 'Library/Caches/sh.paseo.desktop.ShipIt/ShipItState.plist'
        expect_fail('ShipIt state changed', lambda: st.write_bytes(b'z'), lambda: st.write_bytes(f.state_bytes))
        shipit = P(55, 1, '/x/Squirrel.framework/Resources/ShipIt sh.paseo.desktop.ShipIt', txt=['/x/Squirrel.framework/Resources/ShipIt'])
        expect_fail('ShipIt process', lambda: f.set_procs(f.daemon_procs() + [shipit]), lambda: f.set_procs(f.daemon_procs()))
        zb = f.zip.read_bytes()
        expect_fail('v0171 ZIP changed', lambda: f.zip.write_bytes(zb + b'x'), lambda: f.zip.write_bytes(zb))

    def test_snapshot_detects_rollback_copy_file_drift(self):
        f = self.f; f.set_procs([])
        self.record_stopped()
        extra = f.rollback_copy / 'Contents/Resources/extra.txt'
        extra.write_text('drift')
        rc, out = run(f, 'snapshot', '--run-dir', str(self.run_dir))
        self.assertEqual(rc, 1, out)
        self.assertIn('FAIL rollback copy matches installed pinned vendor bundle', out)
        extra.unlink()
        self.ok(run(f, 'snapshot', '--run-dir', str(self.run_dir)))

    def test_expect_stopped_with_real_process_shapes(self):
        f = self.f
        def fails(label, procs=(), lsof='', open_=''):
            f.set_procs(procs); (f.root / 'lsof.txt').write_text(lsof); (f.root / 'lsof-open.txt').write_text(open_)
            rc, out = run(f, 'stop-check', '--expect-stopped')
            self.assertEqual(rc, 1, f'{label}: {out}'); self.assertNotIn(SECRET_ARG, out, label); self.assertNotIn('never-printed', out)
            return out
        out = fails('titled supervisor, daemon, and helper', f.daemon_procs())
        self.assertIn('Paseo Supervisor', out); self.assertIn('Paseo Daemon', out)
        fails('orphan worker, title only, no lsof txt', [P(44430, 1, 'Paseo Daemon')])
        fails('voice worker', [P(44431, 1, 'Paseo Voice')])
        fails('innocent name, executable in a Paseo.app (lsof txt)', [P(6000, 1, 'node /x/y.js', txt=[f'{SHIPIT_TMP}/{HELPER_REL}'])])
        out = fails('GUI helpers', f.gui_vendor_procs())
        self.assertIn('Paseo Helper (Renderer)', out)
        fails('pid file pid alive', [P(44424, 1, '/usr/bin/whatever', txt=['/usr/bin/whatever'])])
        fails('listener', lsof='p44430\n')
        out = fails('WAL file held open', open_=f'p999\nfr\nn{f.paseo_home}/db.sqlite-wal\n')
        self.assertIn('db.sqlite-wal', out); self.assertNotIn(str(f.paseo_home), out.split('holders')[-1])
        fails('Electron journal held open', open_=f'p998\nn{f.userdata}/Cookies-journal\n')
        f.set_procs([]); (f.root / 'lsof.txt').write_text(''); (f.root / 'lsof-open.txt').write_text(f'p997\nn{f.paseo_home}/config.json\n')
        out = self.ok(run(f, 'stop-check', '--expect-stopped'), 'only the dev Electron and a non-database file')
        self.assertIn('STOPPED', out)

    # ---- check-only never writes -----------------------------------------------------------------------------------
    def test_check_only_changes_nothing(self):
        f = self.f
        f.set_procs([])
        before = f.tree_manifest()
        for step in ('snapshot', 'stage', 'swap', 'launch', 'rollback', 'quit-gate', 'smoke'):
            args = ('--phase', 'before') if step == 'quit-gate' else ()
            run(f, step, '--run-dir', str(self.run_dir), *args)
            self.assertFalse(self.run_dir.exists(), step)
        run(f, 'stop-check'); run(f, 'stop-check', '--expect-stopped')
        self.assertEqual(before, f.tree_manifest())

    def test_check_only_after_snapshot_and_stage_writes_nothing(self):
        f = self.f; f.set_procs([])
        self.record_stopped()
        self.ok(self.apply('snapshot')); self.ok(self.apply('stage'))
        before_root, before_run = f.tree_manifest(), cs.manifest(self.run_dir)
        for step in ('stop', 'stage', 'swap', 'launch', 'rollback', 'snapshot'):
            run(f, step, '--run-dir', str(self.run_dir))
        run(f, 'stop-check'); run(f, 'stop-check', '--expect-stopped')
        self.assertEqual(before_root, f.tree_manifest(), 'nothing changed anywhere, the run dir and its log included')
        self.assertEqual(before_run, cs.manifest(self.run_dir))
        self.assertEqual(cs.sha_file(f.app / 'Contents/Resources/app.asar'), sha(f.old_asar))

    # ---- Launch: daemon running, --record-baseline approval gate, L3 post-approval recheck ----------------------
    def test_launch_refuses_while_daemon_running_or_without_approval(self):
        f = self.f; f.set_procs([])
        self.record_stopped()
        for s in ('snapshot', 'stage', 'swap'):
            self.ok(self.apply(s), s)
        f.set_procs(f.daemon_procs()); (f.root / 'lsof.txt').write_text('p44430\n')
        rc, out = self.apply('launch')
        self.assertEqual(rc, 1, out); self.assertIn('refused', out)
        self.assertFalse((f.root / 'launched.txt').exists()); self.assertFalse((self.run_dir / 'launch.done.json').exists())
        rc, out = run(f, 'launch', '--run-dir', str(self.run_dir), '--record-baseline', operator=True, approved=True)
        self.assertEqual(rc, 1, out); self.assertFalse((self.run_dir / 'launch-baseline.json').exists())
        f.set_procs([]); (f.root / 'lsof.txt').write_text('')
        # Without approval -> exit 3
        rc, out = run(f, 'launch', '--run-dir', str(self.run_dir), '--apply', operator=True, approved=False)
        self.assertEqual(rc, 3, out); self.assertFalse((f.root / 'launched.txt').exists())
        # Daemon appearing during Touch ID approval -> caught by post-approval recheck
        def start_daemon_on_approve(argv, env, timeout):
            f.set_procs(f.daemon_procs()); (f.root / 'lsof.txt').write_text('p44430\n')
            return subprocess.CompletedProcess(argv, 0, '', '')
        rc, out = self.apply('launch', hook=lambda c: setattr(c, 'fake_approver', start_daemon_on_approve))
        self.assertEqual(rc, 1, out); self.assertFalse((f.root / 'launched.txt').exists())

    def test_l1_launch_record_baseline_enforces_operator_and_approval(self):
        """L1: launch --record-baseline refuses without operator terminal (exit 2) or without Touch ID approval (exit 3)."""
        f = self.f; f.set_procs([])
        self.record_stopped()
        for s in ('snapshot', 'stage', 'swap'):
            self.ok(self.apply(s), s)
        # Missing operator terminal -> exit 2, no baseline
        rc, out = run(f, 'launch', '--run-dir', str(self.run_dir), '--record-baseline')
        self.assertEqual(rc, 2, out); self.assertFalse((self.run_dir / 'launch-baseline.json').exists())
        # Refused approval -> exit 3, no baseline
        rc, out = run(f, 'launch', '--run-dir', str(self.run_dir), '--record-baseline', operator=True, approved=False)
        self.assertEqual(rc, 3, out); self.assertFalse((self.run_dir / 'launch-baseline.json').exists())
        # Approved -> OK, writes baseline, does not launch
        out = self.ok(run(f, 'launch', '--run-dir', str(self.run_dir), '--record-baseline', operator=True, approved=True))
        self.assertIn('BASELINE RECORDED', out)
        self.assertTrue((self.run_dir / 'launch-baseline.json').exists()); self.assertFalse((f.root / 'launched.txt').exists())
        rc, out = self.apply('launch', '--record-baseline'); self.assertEqual(rc, 2, out)

    def test_l3_launch_rechecks_bundle_and_profile_after_approval(self):
        """L3: bundle or profile tampered while waiting for Touch ID approval is caught before launch."""
        f = self.f; f.set_procs([])
        self.record_stopped()
        for s in ('snapshot', 'stage', 'swap'):
            self.ok(self.apply(s), s)
        asar = f.app / 'Contents/Resources/app.asar'
        def tamper_bundle(argv, env, timeout):
            asar.write_bytes(b'tampered-during-prompt')
            return subprocess.CompletedProcess(argv, 0, '', '')
        rc, out = self.apply('launch', hook=lambda c: setattr(c, 'fake_approver', tamper_bundle))
        self.assertEqual(rc, 1, out); self.assertIn('changed while waiting for approval', out)
        self.assertFalse((f.root / 'launched.txt').exists()); self.assertFalse((self.run_dir / 'launch.done.json').exists())
        asar.write_bytes(f.new_asar)
        # TG2: add an extra file in the bundle while keeping app.asar and CDHash identical -> post-approval manifest diff catches it!
        sneaky = f.app / 'Contents/Resources/sneaky.txt'
        def tamper_manifest_only(argv, env, timeout):
            sneaky.write_text('injected')
            return subprocess.CompletedProcess(argv, 0, '', '')
        rc, out = self.apply('launch', hook=lambda c: setattr(c, 'fake_approver', tamper_manifest_only))
        self.assertEqual(rc, 1, out); self.assertIn('FAIL post-approval: installed bundle still equals manifest-stage.json', out)
        self.assertFalse((f.root / 'launched.txt').exists()); self.assertFalse((self.run_dir / 'launch.done.json').exists())
        sneaky.unlink()
        def tamper_profile(argv, env, timeout):
            (f.userdata / 'desktop-settings.json').write_text('{"tampered":1}')
            return subprocess.CompletedProcess(argv, 0, '', '')
        rc, out = self.apply('launch', hook=lambda c: setattr(c, 'fake_approver', tamper_profile))
        self.assertEqual(rc, 1, out); self.assertIn('profile changed while waiting for approval', out)
        self.assertFalse((f.root / 'launched.txt').exists()); self.assertFalse((self.run_dir / 'launch.done.json').exists())

    # ---- H2/T2: apply gates stay active in test context ---------------------------------------------------------
    def test_apply_refused_outside_an_operator_terminal(self):
        f = self.f
        args = ('stop', '--run-dir', str(self.run_dir), '--apply')
        rc, out = run(f, *args)
        self.assertEqual(rc, 2, out); self.assertIn('TTY', out)
        rc, out = run(f, *args, operator=True, approved=True, seed=False, hook=lambda c: setattr(c, 'fake_tty', False))
        self.assertEqual(rc, 2, out); self.assertIn('TTY', out)
        for k in ('PASEO_HOME', 'CODEX_HOME', 'CLAUDE_CODE_ENTRYPOINT', 'CLAUDECODE'):
            rc, out = run(f, *args, operator=True, approved=True, seed=False, hook=lambda c, k=k: setattr(c, 'environ', {k: '1', 'HOME': '/x'}))
            self.assertEqual(rc, 2, f'{k}: {out}'); self.assertIn(k, out)
        f.set_procs([P(31000, 1, 'node /Users/x/src/paseo/packages/cli/dist/index.js run', txt=['/opt/homebrew/bin/node']),
                     P(31337, 31000, '-zsh', txt=['/bin/zsh'])])
        rc, out = run(f, *args, operator=True, approved=True, seed=False)
        self.assertEqual(rc, 2, out); self.assertIn('ancestry', out)
        self.assertFalse(self.run_dir.exists())

    def test_cli_has_no_test_root(self):
        for argv in (['stop-check', '--test-root', str(self.f.root)],
                     ['snapshot', '--run-dir', str(self.run_dir), '--test-root', str(self.f.root)]):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
                cs.main(argv, _ctx=cs.Ctx.for_test(self.f.root))
            self.assertEqual(cm.exception.code, 2)

    def test_for_test_refuses_unsafe_roots(self):
        f = self.f
        def new_root(name):
            r = f.tmp / name; r.mkdir(); (r / '.fake-root').write_text('x'); shutil.copy(f.root / 'expect.json', r)
            return r
        r = new_root('r-apps'); (r / 'home').mkdir(); os.symlink(f.apps, r / 'Applications')
        self.assertRaises(cs.Refused, cs.Ctx.for_test, r)
        r = new_root('r-home'); (r / 'Applications').mkdir(); os.symlink(f.home, r / 'home')
        self.assertRaises(cs.Refused, cs.Ctx.for_test, r)
        r = new_root('r-escape'); (r / 'Applications').mkdir(); (r / 'home/Library').mkdir(parents=True)
        outside = f.tmp / 'outside'; outside.mkdir()
        os.symlink(outside, r / 'home/Library/Application Support')
        self.assertRaises(cs.Refused, cs.Ctx.for_test, r)
        r = new_root('r-zip'); (r / 'Applications').mkdir(); (r / 'home').mkdir(); os.symlink(f.root / 'zip', r / 'zip')
        self.assertRaises(cs.Refused, cs.Ctx.for_test, r)
        r = new_root('r-nomarker'); (r / '.fake-root').unlink()
        self.assertRaises(cs.Refused, cs.Ctx.for_test, r)
        with mock.patch.dict(sys.modules, {'__main__': types.SimpleNamespace(__file__=cs.__file__)}):
            self.assertRaises(cs.Refused, cs.Ctx.for_test, f.root)
        self.assertIsNotNone(cs.Ctx.for_test(f.root))

    def test_home_must_match_the_password_database(self):
        pw = pwd.getpwuid(os.getuid()).pw_dir
        with mock.patch.dict(os.environ, {'HOME': str(self.f.tmp)}):
            self.assertRaises(cs.Refused, cs.Ctx.real)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(cs.main(['stop-check']), 2)
            self.assertIn('HOME', out.getvalue())
        with mock.patch.dict(os.environ, {'HOME': pw}):
            c = cs.Ctx.real()
        self.assertEqual(str(c.home), pw); self.assertEqual(str(c.app), '/Applications/Paseo.app'); self.assertFalse(c.test)

    def test_run_dir_placement(self):
        f = self.f; f.set_procs([])
        def refused(label, d):
            rc, out = run(f, 'snapshot', '--run-dir', str(d))
            self.assertEqual(rc, 2, f'{label}: {out}')
        for label, d in (('nested', f.base / 'a/b'), ('agent-reports', f.home / '.local/state/agent-reports/x'),
                         ('rollback dir', f.home / '.local/state/paseo-rollback/x'),
                         ('source tree', f.home / 'src/x'), ('paseo home', f.paseo_home / 'x'),
                         ('userdata', f.userdata / 'x'), ('outside the base', f.root / 'elsewhere'),
                         ('outside the fake root', f.tmp / 'x')):
            d.parent.mkdir(parents=True, exist_ok=True)
            refused(label, d)
        os.symlink(f.tmp / 'zipsrc', f.base / 'linked'); refused('symlinked run dir', f.base / 'linked')
        os.chmod(f.base, 0o755); refused('base mode 0755', self.run_dir); os.chmod(f.base, 0o700)
        self.run_dir.mkdir(mode=0o755); os.chmod(self.run_dir, 0o755); refused('run dir mode 0755', self.run_dir)
        os.chmod(self.run_dir, 0o700)
        real_stat = os.stat
        def other_volume(p, *a, **k):
            st = real_stat(p, *a, **k)
            if os.fspath(p) == str(f.apps):
                v = list(st[:10]); v[2] += 1; return os.stat_result(v)
            return st
        with mock.patch.object(cs.os, 'stat', other_volume):
            refused('another volume', self.run_dir)
        self.record_stopped()
        self.ok(run(f, 'snapshot', '--run-dir', str(self.run_dir)))

    # ---- Full happy path: stop, snapshot, stage, swap, launch, smoke, quit-gate, rollback -----------------------
    def test_full_cycle_and_rollback(self):
        f = self.f
        live_before = {p: cs.manifest(p) for p in (f.paseo_home, f.userdata, f.app)}
        rb_before = cs.manifest(f.rollback_copy)
        f.set_procs(f.daemon_procs())
        self.assertEqual(self.apply('snapshot')[0], 1); self.assertFalse((self.run_dir / 'snapshot').exists())
        self.ok(self.apply('stop'))
        self.ok(self.apply('snapshot'))
        for n, p in (('paseo-home', f.paseo_home), ('userdata', f.userdata), (cs.APP_SNAP_NAME, f.app)):
            self.assertEqual(cs.diff_manifests(live_before[p], cs.manifest(self.run_dir / 'snapshot' / n)), [], n)
        self.assertEqual(live_before[f.paseo_home]['test.sock']['t'], 'x')
        self.assertFalse((self.run_dir / 'snapshot/paseo-home/test.sock').exists(), 'sockets are not copied')
        self.assertEqual(self.apply('snapshot')[0], 1, 'second snapshot refused')
        self.assertEqual(stat.S_IMODE(os.stat(self.run_dir).st_mode), 0o700)
        out = self.ok(self.apply('stage', '--expect-cdhash', f.new_cdhash.upper()))
        self.assertIn(f.new_cdhash, out)
        self.assertEqual(stat.S_IMODE(os.stat(self.run_dir / cs.STAGE_ZIP_NAME).st_mode), 0o600)
        self.assertTrue((self.run_dir / 'stage/Paseo.app/Contents/Info.plist').exists())
        self.assertEqual(self.apply('stage')[0], 1, 'second stage refused')
        asar = f.app / 'Contents/Resources/app.asar'
        asar.write_bytes(b'tampered'); self.assertEqual(self.apply('swap')[0], 1); asar.write_bytes(f.old_asar)
        self.ok(self.apply('swap'))
        self.assertEqual(cs.sha_file(f.app / 'Contents/Resources/app.asar'), sha(f.new_asar))
        self.assertFalse((f.app / 'Contents/Resources/app-update.yml').exists())
        self.assertEqual(cs.diff_manifests(live_before[f.app], cs.manifest(self.run_dir / 'old' / cs.APP_ASIDE_NAME)), [])
        self.assertEqual(cs.diff_manifests(rb_before, cs.manifest(f.rollback_copy)), [], 'rollback copy untouched')
        self.assertEqual(self.apply('swap')[0], 1, 'second swap refused')
        before_run = cs.manifest(self.run_dir)
        self.ok(run(f, 'launch', '--run-dir', str(self.run_dir)))
        self.assertEqual(before_run, cs.manifest(self.run_dir)); self.assertFalse((f.root / 'launched.txt').exists())
        t0 = time.time()
        self.ok(self.apply('launch'))
        base = json.loads((self.run_dir / 'launch-baseline.json').read_text())['epoch']
        self.assertGreaterEqual(base, t0 - 1)
        self.assertEqual((f.root / 'launched.txt').read_text().count('\n'), 1)
        self.assertEqual(self.apply('launch')[0], 1); self.assertEqual((f.root / 'launched.txt').read_text().count('\n'), 1)
        f.healthy(base)
        out = self.ok(run(f, *self.smoke_args()))
        self.assertIn('SMOKE PASS', out); self.assertIn('3 polls', out); self.assertNotIn('never-printed', out)
        rc, out = run(f, 'smoke', '--run-dir', str(self.run_dir), '--seconds', '0')
        self.assertEqual(rc, 2, out)
        self.assertIn('NOT COMPLETE', out)
        def trig(label, mutate, undo, tag=None):
            mutate(); rc, out = run(f, *self.smoke_args())
            self.assertEqual(rc, 1, f'{label}: {out}'); self.assertIn('ROLLBACK TRIGGER', out, label)
            if tag:
                self.assertIn(tag, out.split('ROLLBACK TRIGGER')[1], label)
            undo(); self.ok(run(f, *self.smoke_args()), f'{label} undo')
        mainlog = f.home / 'Library/Logs/Paseo/main.log'; orig = mainlog.read_text()
        trig('fatal log line', lambda: mainlog.write_text(orig + 'FATAL: boom\n'), lambda: mainlog.write_text(orig), '1d log main.log')
        trig('new quitAndInstall', lambda: mainlog.write_text(orig + 'quitAndInstall requested\n'), lambda: mainlog.write_text(orig))
        mainlog.write_text(orig + 'a non-fatal warning\n'); self.ok(run(f, *self.smoke_args()), 'non-fatal is not fatal'); mainlog.write_text(orig)
        crash = f.home / 'Library/Logs/DiagnosticReports/Paseo-2026.ips'
        trig('crash report', lambda: crash.write_text('c'), lambda: crash.unlink(), '1d crash report')
        pz = f.home / 'Library/Caches/@getpaseodesktop-updater/pending/extra.zip'
        trig('pending dir changed', lambda: pz.write_text('n'), lambda: pz.unlink(), '1e pending changed')
        trig('GUI missing', lambda: f.healthy(base, gui=False), lambda: f.healthy(base), '1a GUI')
        trig('no listener', lambda: (f.root / 'lsof.txt').write_text(''), lambda: f.healthy(base), '1b listener')
        trig('listener is the old daemon', lambda: (f.set_procs(f.new_procs(base) + f.daemon_procs()),
                                                    (f.root / 'lsof.txt').write_text('p44430\n')),
             lambda: f.healthy(base), '1b listener')
        ex = f.app / 'Contents/MacOS/Paseo'
        trig('exe SHA differs', lambda: ex.write_bytes(b'other'), lambda: ex.write_bytes(f.new_exe), '1a executable SHA')
        trig('CDHash mismatch (vendor vs custom same version 0.17.1)',
             lambda: f.write_cdhashes(by_path={os.path.realpath(f.app): f.old_cdhash}),
             lambda: f.write_cdhashes(), '1a bundle identity')
        trig('missing profile entry', lambda: (f.paseo_home / 'config.json').rename(f.paseo_home / 'config.moved'),
             lambda: (f.paseo_home / 'config.moved').rename(f.paseo_home / 'config.json'), '1c missing profile entries')
        # ---- rollback needs the offline quit of custom 0.17.1 first (H4) -------------------------------------------
        f.set_procs([]); (f.root / 'lsof.txt').write_text('')
        rc, out = run(f, 'rollback', '--run-dir', str(self.run_dir)); self.assertEqual(rc, 1, out)
        self.assertIn('FAIL `quit-gate --phase after` logged OK', out)
        f.healthy(base)
        rc, out = run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--phase', 'before', operator=True)
        self.assertEqual(rc, 1, out); self.assertIn('do NOT press Cmd-Q', out)
        f.set_net(offline=True)
        out = self.ok(run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--phase', 'before', operator=True))
        self.assertIn('press Cmd-Q', out)
        f.healthy(base, gui=False)
        out = self.ok(run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--phase', 'after', operator=True))
        self.assertIn('RUNBOOK reconnection point', out)
        self.assertTrue(json.loads((self.run_dir / 'quit-gate-after.json').read_text())['ok'])
        f.set_procs(f.new_procs(base, gui=False))
        self.assertEqual(self.apply('rollback')[0], 1)
        f.set_procs([]); (f.root / 'lsof.txt').write_text('')
        (f.paseo_home / 'new-state.json').write_text('failed run state')
        out = self.ok(self.apply('rollback'))
        self.assertIn('ROLLBACK DONE', out)
        for p, m in live_before.items():
            self.assertEqual(cs.diff_manifests(m, cs.manifest(p)), [], str(p))
        self.assertTrue((self.run_dir / 'failed/paseo-home/new-state.json').exists(), 'failed state kept')
        self.assertEqual(cs.sha_file(self.run_dir / 'failed/app-installed/Contents/Resources/app.asar'), sha(f.new_asar))
        self.assertTrue((self.run_dir / 'snapshot' / cs.APP_SNAP_NAME).exists(), 'snapshot kept')
        self.assertEqual(cs.diff_manifests(rb_before, cs.manifest(f.rollback_copy)), [], 'external rollback copy untouched')
        self.assertEqual([p.name for p in f.home.iterdir() if '.restore-' in p.name] + [p.name for p in f.apps.iterdir() if '.restore-' in p.name], [])
        self.assertEqual(self.apply('rollback')[0], 1, 'second rollback refused')
        self.assertTrue((self.run_dir / 'launch-baseline-old.json').exists())

    # ---- T3 (polling over time with fake clock) -----------------------------------------------------------------
    def test_smoke_gui_dies_in_poll_2(self):
        base = self.launched(); f = self.f
        def on_sleep(ctx):
            f.healthy(base, gui=ctx.sleeps != 1)
        rc, out = run(f, *self.smoke_args(seconds=6), hook=lambda c: setattr(c, 'on_sleep', on_sleep))
        self.assertEqual(rc, 1, out); self.assertIn('1a GUI', out.split('ROLLBACK TRIGGER')[1]); self.assertIn('4 polls', out)

    def test_smoke_respawn_loop_across_polls(self):
        base = self.launched(); f = self.f
        def respawn(ctx):
            f.healthy(base, daemon=5100 + ctx.sleeps)
        rc, out = run(f, *self.smoke_args(seconds=6), hook=lambda c: setattr(c, 'on_sleep', respawn))
        self.assertEqual(rc, 1, out); self.assertIn('1b respawn loop', out)
        def one_restart(ctx):
            f.healthy(base, daemon=5101 if ctx.sleeps >= 1 else 5002)
        f.healthy(base)
        self.ok(run(f, *self.smoke_args(seconds=6), hook=lambda c: setattr(c, 'on_sleep', one_restart)), 'one restart is tolerated')

    def test_smoke_stale_listener_with_a_real_baseline_epoch(self):
        base = self.launched(); f = self.f
        f.healthy(base, daemon_start=lstart(base - 600))
        rc, out = run(f, *self.smoke_args()); self.assertEqual(rc, 1, out)
        self.assertIn('1b stale listener', out)

    def test_smoke_missing_supervisor_is_a_fail(self):
        base = self.launched(); f = self.f
        f.set_procs([p for p in f.new_procs(base) if p.cmd != 'Paseo Supervisor'])
        rc, out = run(f, *self.smoke_args()); self.assertEqual(rc, 1, out)
        self.assertIn('1b supervisor', out.split('ROLLBACK TRIGGER')[1]); self.assertNotIn('NOT COMPLETE', out)
        f.healthy(base, sup_txt=[f'{SHIPIT_TMP}/{HELPER_REL}'])
        rc, out = run(f, *self.smoke_args()); self.assertEqual(rc, 1, out); self.assertIn('1b supervisor', out)
        f.healthy(base, sup_start=lstart(base - 600))
        rc, out = run(f, *self.smoke_args()); self.assertEqual(rc, 1, out); self.assertIn('1b supervisor', out)

    def test_smoke_supervisor_changes_mid_window(self):
        base = self.launched(); f = self.f
        def swap_sup(ctx):
            if ctx.sleeps == 1:
                f.healthy(base, sup=5200, daemon=5201)
        rc, out = run(f, *self.smoke_args(seconds=6), hook=lambda c: setattr(c, 'on_sleep', swap_sup))
        self.assertEqual(rc, 1, out); self.assertIn('1b supervisor changed', out)

    # ---- M3 (1-5) & T1: quit-gate guards (custom 0.17.1 & vendor 0.17.1) ---------------------------------------
    def test_quit_gate_refusals(self):
        base = self.launched(); f = self.f; f.set_net(offline=True)
        qb = ('quit-gate', '--run-dir', str(self.run_dir), '--phase', 'before')
        # M3.4: refuses without TTY / with agent env / inside Paseo ancestry, writing no record
        rc, out = run(f, *qb)
        self.assertEqual(rc, 2, out); self.assertIn('TTY', out)
        self.assertFalse((self.run_dir / 'quit-gate-before.json').exists())
        rc, out = run(f, *qb, operator=True, hook=lambda c: setattr(c, 'environ', {'PASEO_AGENT_ID': 'x'}))
        self.assertEqual(rc, 2, out); self.assertIn('PASEO_AGENT_ID', out)
        self.ok(run(f, *qb, operator=True))
        def fails(label, mutate, undo, phase_args=qb):
            mutate(); rc, out = run(f, *phase_args, operator=True); self.assertEqual(rc, 1, f'{label}: {out}'); undo()
        fails('online', lambda: f.set_net(offline=False), lambda: f.set_net(offline=True))
        fails('a canary got through', lambda: f.set_net(offline=True, canary_rc=0), lambda: f.set_net(offline=True))
        ls = f.root / 'launchctl-shipit.txt'
        fails('ShipIt armed', lambda: ls.write_text(f.shipit_text(state='running')), lambda: ls.write_text(f.shipit_text()))
        pz = f.home / 'Library/Caches/@getpaseodesktop-updater/pending/Paseo-0.17.2-arm64.zip'
        fails('pending dir changed', lambda: pz.write_text('n'), lambda: pz.unlink())
        fails('two GUIs', lambda: f.set_procs(f.new_procs(base) + [P(5900, 1, str(f.app / 'Contents/MacOS/Paseo'), txt=[str(f.app / 'Contents/MacOS/Paseo')])]),
              lambda: f.healthy(base))
        ex = f.app / 'Contents/MacOS/Paseo'
        fails('installed bundle changed', lambda: ex.write_bytes(b'x'), lambda: ex.write_bytes(f.new_exe))
        qa = ('quit-gate', '--run-dir', str(self.run_dir), '--phase', 'after')
        rc, out = run(f, *qa, operator=True); self.assertEqual(rc, 1, out); self.assertIn('keep the network DOWN', out)
        self.assertFalse(json.loads((self.run_dir / 'quit-gate-after.json').read_text())['ok'])
        f.set_procs([]); (f.root / 'lsof.txt').write_text('')
        rc, out = run(f, 'rollback', '--run-dir', str(self.run_dir)); self.assertEqual(rc, 1, out)
        self.assertIn('FAIL `quit-gate', out)

    def test_guided_quit_retries_and_reprobes_before_authorizing(self):
        f = self.f
        self.run_dir.mkdir(parents=True, mode=0o700)
        f.set_procs(f.daemon_procs() + f.gui_vendor_procs())
        record = self.run_dir / 'quit-gate-old-before.json'
        f.set_net(offline=False)
        answers = iter([True, False, True, True])

        def operator(prompt):
            facts = json.loads(record.read_text()) if record.exists() else {}
            self.assertFalse(facts.get('ok'), prompt)
            f.set_net(offline=next(answers))
            return ''

        with mock.patch('builtins.input', side_effect=operator) as prompts:
            out = self.ok(run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--target', 'old',
                              '--phase', 'before', '--retry-network', operator=True))
        self.assertEqual(prompts.call_count, 4, out)
        self.assertEqual(out.count('QUIT GATE (before) OK'), 1, out)
        self.assertIn('offline attempt 5/10', out)
        self.assertTrue(json.loads(record.read_text())['ok'])

    def test_guided_quit_refuses_non_network_changes_without_retry(self):
        f = self.f
        self.run_dir.mkdir(parents=True, mode=0o700)
        f.set_procs(f.daemon_procs() + f.gui_vendor_procs())
        f.set_net(offline=False)
        f.app.joinpath('Contents/Resources/app.asar').write_text('changed')
        with mock.patch('builtins.input') as prompt:
            rc, out = run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--target', 'old',
                          '--phase', 'before', '--retry-network', operator=True)
        self.assertEqual(rc, 1, out)
        prompt.assert_not_called()
        self.assertNotIn('QUIT GATE (before) OK', out)

    def test_guided_quit_checks_freshness_again_after_retry(self):
        f = self.f
        self.run_dir.mkdir(parents=True, mode=0o700)
        f.set_procs(f.daemon_procs() + f.gui_vendor_procs())
        f.set_net(offline=False)
        def operator(_):
            os.utime(self.run_dir / 'quiet-gate.json', (1, 1))
            f.set_net(offline=True)
            return ''

        with mock.patch('builtins.input', side_effect=operator) as prompt:
            rc, out = run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--target', 'old',
                          '--phase', 'before', '--retry-network', operator=True)
        self.assertEqual(rc, 2, out)
        self.assertEqual(prompt.call_count, 1, out)
        self.assertIn('stale', out)
        self.assertNotIn('QUIT GATE (before) OK', out)

    def test_guided_quit_holds_on_an_indeterminate_probe(self):
        f = self.f
        self.run_dir.mkdir(parents=True, mode=0o700)
        f.set_procs(f.daemon_procs() + f.gui_vendor_procs())
        raw = {'probes': {'fixture': {'state': 'error'}}}
        (f.root / 'net.json').write_text(json.dumps(raw))
        with mock.patch('builtins.input') as prompt:
            rc, out = run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--target', 'old',
                          '--phase', 'before', '--retry-network', operator=True)
        self.assertEqual(rc, 1, out)
        prompt.assert_not_called()
        self.assertIn('indeterminate', out)
        self.assertNotIn('QUIT GATE (before) OK', out)

    def test_guided_quit_attempts_are_bounded(self):
        f = self.f
        self.run_dir.mkdir(parents=True, mode=0o700)
        f.set_procs(f.daemon_procs() + f.gui_vendor_procs())
        f.set_net(offline=False)
        with mock.patch('builtins.input', return_value='') as prompt:
            rc, out = run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--target', 'old',
                          '--phase', 'before', '--retry-network', operator=True)
        self.assertEqual(rc, 2, out)
        self.assertEqual(prompt.call_count, 9, out)
        self.assertIn('offline attempt limit reached', out)
        self.assertNotIn('QUIT GATE (before) OK', out)

    def test_m3_1_quit_gate_target_old_checks_pending_zip_and_names(self):
        """M3.1: quit-gate --target old refuses when pending ZIP changes or extra file appears (pre- and post-rollback)."""
        f = self.f
        self.run_dir.mkdir(mode=0o700); os.chmod(self.run_dir, 0o700)
        f.set_procs(f.daemon_procs() + f.gui_vendor_procs()); f.set_net(offline=True)
        qb = ('quit-gate', '--run-dir', str(self.run_dir), '--target', 'old', '--phase', 'before')
        self.ok(run(f, *qb, operator=True))
        pz = f.home / 'Library/Caches/@getpaseodesktop-updater/pending' / cs.PENDING_NAME
        pz.write_bytes(b'newer-vendor-zip')
        rc, out = run(f, *qb, operator=True); self.assertEqual(rc, 1, out); self.assertIn('FAIL updater pending dir', out)
        pz.write_bytes(f.pending_bytes)
        extra = f.home / 'Library/Caches/@getpaseodesktop-updater/pending/Paseo-0.17.2-arm64.zip'
        extra.write_bytes(b'extra')
        rc, out = run(f, *qb, operator=True); self.assertEqual(rc, 1, out); self.assertIn('FAIL updater pending dir', out)
        extra.unlink()
        self.ok(run(f, *qb, operator=True))

    def test_m3_2_quit_gate_after_catches_submitter_equal_to_quitting_gui_pid(self):
        """M3.2: in --phase after, ShipIt submitted by the quitting GUI's PID (from before record) FAILS."""
        f = self.f
        self.run_dir.mkdir(mode=0o700); os.chmod(self.run_dir, 0o700)
        f.set_procs(f.daemon_procs() + f.gui_vendor_procs(pid=900)); f.set_net(offline=True)
        self.ok(run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--target', 'old', '--phase', 'before', operator=True))
        # GUI 900 exits, and ShipIt launchd record now shows submitted by Paseo[900]
        f.set_procs(f.daemon_procs())
        ls = f.root / 'launchctl-shipit.txt'
        ls.write_text(f.shipit_text(submitter=900))
        rc, out = run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--target', 'old', '--phase', 'after', operator=True)
        self.assertEqual(rc, 1, out); self.assertIn('FAIL ShipIt not armed', out); self.assertNotIn('may now restore', out)
        # Same check for --target new
        ls.write_text(f.shipit_text())
        self.run_dir = f.base / '20261121-2105'
        base = self.launched(); f.set_net(offline=True)
        self.ok(run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--phase', 'before', operator=True))
        f.healthy(base, gui=False)
        ls.write_text(f.shipit_text(submitter=5000))
        rc, out = run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--phase', 'after', operator=True)
        self.assertEqual(rc, 1, out); self.assertIn('FAIL ShipIt not armed', out); self.assertNotIn('may now restore', out)

    def test_m3_5_offline_crash_or_interrupt_prints_keep_network_down(self):
        """M3.5: unexpected exception or KeyboardInterrupt in quit-gate / window-facts tells operator KEEP THE NETWORK DOWN."""
        f = self.f
        self.run_dir.mkdir(mode=0o700); os.chmod(self.run_dir, 0o700)
        f.set_procs(f.daemon_procs() + f.gui_vendor_procs()); f.set_net(offline=True)
        for label, exc in (('OSError', OSError(5, 'injected')), ('KeyboardInterrupt', KeyboardInterrupt())):
            for cmd in (
                ('quit-gate', '--run-dir', str(self.run_dir), '--target', 'old', '--phase', 'before'),
                ('window-facts', '--run-dir', str(self.run_dir), '--window', 'vendor'),
            ):
                rc, out = run(f, *cmd, operator=True,
                              hook=lambda c, exc=exc: setattr(c, 'net_raw', mock.Mock(side_effect=exc)))
                self.assertEqual(rc, 1, f'{label} {cmd[0]}: {out}')
                self.assertIn('KEEP THE NETWORK DOWN', out, f'{label} {cmd[0]}')
                self.assertIn('window-facts', out, f'{label} {cmd[0]}')

    def test_t1_quit_gate_target_old_identity_manifest_and_post_rollback(self):
        """T1: exercises vendor identity, snapshot manifest compare, launch-baseline-old shipitState, and post-rollback quit."""
        # Part A: pre-rollback with snapshot manifest present -> vendor identity & manifest compare tested
        f = self.f; f.set_procs([])
        self.record_stopped()
        self.ok(self.apply('snapshot'))
        f.set_procs(f.gui_vendor_procs()); f.set_net(offline=True)
        qb = ('quit-gate', '--run-dir', str(self.run_dir), '--target', 'old', '--phase', 'before')
        qa = ('quit-gate', '--run-dir', str(self.run_dir), '--target', 'old', '--phase', 'after')
        self.ok(run(f, *qb, operator=True))
        # Extra file inside vendor bundle (asar & CDHash unchanged, but snapshot manifest differs!)
        extra = f.app / 'Contents/Resources/extra.txt'; extra.write_text('x')
        rc, out = run(f, *qb, operator=True); self.assertEqual(rc, 1, out)
        self.assertIn(f'FAIL installed bundle still equals manifest-{cs.APP_SNAP_NAME}.json', out)
        extra.unlink()
        # Vendor CDHash tampered -> fails identity check
        f.write_cdhashes(by_path={os.path.realpath(f.app): '11' * 20})
        rc, out = run(f, *qb, operator=True); self.assertEqual(rc, 1, out)
        self.assertIn('FAIL installed bundle still verifies as pinned vendor', out)
        f.write_cdhashes()
        # Re-run clean before, then quit GUI and verify after
        self.ok(run(f, *qb, operator=True))
        f.set_procs([])
        self.ok(run(f, *qa, operator=True))
        # Part B: post-rollback quit-gate --target old uses launch-baseline-old.json shipitState & pending
        self.run_dir = f.base / '20261121-2110'
        old_epoch = self._rolled_back()
        # Simulate that launch-baseline-old.json recorded a distinct shipitState hash (matching current disk)
        st = f.home / 'Library/Caches/sh.paseo.desktop.ShipIt/ShipItState.plist'
        new_st_bytes = b'{"postRollbackState":1}'
        st.write_bytes(new_st_bytes)
        lb = json.loads((self.run_dir / 'launch-baseline-old.json').read_text())
        lb['shipitState'] = sha(new_st_bytes)
        (self.run_dir / 'launch-baseline-old.json').write_text(json.dumps(lb))
        f.set_net(offline=True)
        qb2 = ('quit-gate', '--run-dir', str(self.run_dir), '--target', 'old', '--phase', 'before')
        qa2 = ('quit-gate', '--run-dir', str(self.run_dir), '--target', 'old', '--phase', 'after')
        # Passes because it uses launch-baseline-old.json's shipitState, NOT expect['shipit_state_sha']!
        self.ok(run(f, *qb2, operator=True))
        # Mutating ShipItState away from launch-baseline-old.json fails
        st.write_bytes(f.state_bytes)
        rc, out = run(f, *qb2, operator=True); self.assertEqual(rc, 1, out); self.assertIn('FAIL ShipIt not armed', out)
        st.write_bytes(new_st_bytes)
        # Mutating pending dir relative to launch-baseline-old.json fails (M3.1 post-rollback)
        extra_pz = f.home / 'Library/Caches/@getpaseodesktop-updater/pending/Paseo-0.17.2-arm64.zip'
        extra_pz.write_bytes(b'new')
        rc, out = run(f, *qb2, operator=True); self.assertEqual(rc, 1, out)
        self.assertIn('FAIL updater pending dir equals the rollback launch baseline', out)
        extra_pz.unlink()
        f.healthy(old_epoch, gui=False)
        self.ok(run(f, *qa2, operator=True))

    def test_l5_pre_cutover_mainlog_fallback_when_gui_crashed_before_quit_gate(self):
        """L5: pre-cutover-mainlog.json from stop-check lets after/window-facts succeed when no --phase before ran."""
        f = self.f
        self.run_dir.mkdir(mode=0o700); os.chmod(self.run_dir, 0o700)
        self.ok(run(f, 'stop-check', '--run-dir', str(self.run_dir)))
        f.set_net(offline=True); f.set_procs(f.daemon_procs())
        # No quit-gate-old-before.json exists, yet after and window-facts use pre-cutover-mainlog.json and succeed!
        out = self.ok(run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--target', 'old', '--phase', 'after', operator=True))
        self.assertIn('pre-cutover-mainlog.json', out)
        self.row(self.wf(), 1)
        ml = f.home / 'Library/Logs/Paseo/main.log'; ml.write_text(ml.read_text() + 'quitAndInstall requested\n')
        rc, out = run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--target', 'old', '--phase', 'after', operator=True)
        self.assertEqual(rc, 1, out); self.assertIn('FAIL no quitAndInstall line', out)
        self.row(self.wf(), 3)

    # ---- L1: state re-checked after approval ------------------------------------------------------------------------
    def test_process_appearing_during_approval_is_caught(self):
        f = self.f; f.set_procs([])
        self.record_stopped()
        def approve_then_start(argv, env, timeout):
            f.set_procs(f.daemon_procs())
            return subprocess.CompletedProcess(argv, 0, '', '')
        rc, out = self.apply('snapshot', hook=lambda c: setattr(c, 'fake_approver', approve_then_start))
        self.assertEqual(rc, 1, out); self.assertIn('appeared', out); self.assertFalse((self.run_dir / 'snapshot').exists())

    # ---- M4: the ZIP, pinned CDHash, asar SHA, and no update feed -----------------------------------------------
    def test_stage_hashes_its_own_copy_of_the_zip(self):
        f = self.f; f.set_procs([]); self.record_stopped(); self.ok(self.apply('snapshot'))
        zb = f.zip.read_bytes()
        def approve_then_swap_zip(argv, env, timeout):
            f.zip.write_bytes(zb + b'substitute')
            return subprocess.CompletedProcess(argv, 0, '', '')
        rc, out = self.apply('stage', hook=lambda c: setattr(c, 'fake_approver', approve_then_swap_zip))
        self.assertEqual(rc, 1, out); self.assertIn('ZIP copy', out); self.assertFalse((self.run_dir / 'stage').exists())

    def test_stage_pins_cdhash_by_default_and_refuses_mismatch(self):
        f = self.f; f.set_procs([]); self.record_stopped(); self.ok(self.apply('snapshot'))
        f.write_cdhashes(by_exe={sha(f.new_exe): 'cd' * 20})
        rc, out = self.apply('stage')
        self.assertEqual(rc, 1, out); self.assertIn('FAIL CDHash equals the pinned fork 14 (0.21.1) CDHash', out)
        self.assertFalse((self.run_dir / 'stage.done.json').exists())
        shutil.rmtree(self.run_dir / 'stage'); (self.run_dir / cs.STAGE_ZIP_NAME).unlink()
        f.write_cdhashes()
        rc, out = self.apply('stage', '--expect-cdhash', 'cd' * 20)
        self.assertEqual(rc, 1, out); self.assertIn('FAIL CDHash equals --expect-cdhash', out)
        self.assertFalse((self.run_dir / 'stage.done.json').exists())

    def test_stage_refuses_wrong_asar_sha(self):
        f = self.f; f.set_procs([]); self.record_stopped(); self.ok(self.apply('snapshot'))
        f.write_expect(new_asar_sha='00' * 32)
        rc, out = self.apply('stage')
        self.assertEqual(rc, 1, out); self.assertIn('FAIL staged app.asar matches', out)
        self.assertFalse((self.run_dir / 'stage.done.json').exists())

    def test_stage_refuses_an_update_feed(self):
        f = self.f
        src = f.tmp / 'zipsrc/Paseo.app'; (src / 'Contents/Resources/app-update.yml').write_text('provider: github\n')
        f.zip.unlink(); subprocess.run(['/usr/bin/ditto', '-c', '-k', '--keepParent', str(src), str(f.zip)], check=True)
        f.write_expect(); f.set_procs([]); self.record_stopped(); self.ok(self.apply('snapshot'))
        rc, out = self.apply('stage'); self.assertEqual(rc, 1, out)
        self.assertIn('FAIL the staged bundle has no Contents/Resources/app-update.yml', out)
        self.assertFalse((self.run_dir / 'stage.done.json').exists())

    def test_stage_refuses_a_missing_symlink_or_directory_update_disable_marker(self):
        f = self.f
        src = f.tmp / 'zipsrc/Paseo.app'
        marker = src / 'Contents/Resources/disable-app-updates'
        marker.unlink()
        runbook_sha = cs.sha_file(cs.RUNBOOK)
        f.write_expect(runbook_sha=runbook_sha)
        f.set_procs([])
        self.record_stopped()
        self.ok(self.apply('snapshot'))
        for kind in ('missing', 'symlink', 'directory'):
            with self.subTest(kind=kind):
                if kind == 'symlink':
                    marker.symlink_to('app.asar')
                elif kind == 'directory':
                    marker.unlink()
                    marker.mkdir()
                f.zip.unlink()
                subprocess.run(['/usr/bin/ditto', '-c', '-k', '--keepParent',
                                str(src), str(f.zip)], check=True)
                f.write_expect(runbook_sha=runbook_sha)
                rc, out = self.apply('stage')
                self.assertEqual(rc, 1, out)
                self.assertIn('FAIL the staged bundle has a regular disable-app-updates marker', out)
                self.assertFalse((self.run_dir / 'stage.done.json').exists())
                shutil.rmtree(self.run_dir / 'stage')
                (self.run_dir / cs.STAGE_ZIP_NAME).unlink()

    def test_vendor_identity_requires_update_feed_without_requiring_fork_marker(self):
        f = self.f
        f.write_expect(old_update_feed=True)
        ctx = cs.Ctx.for_test(f.root)
        self.assertFalse(cs.bundle_identity_ok(ctx, f.app, 'old')[0])
        (f.app / 'Contents/Resources/app-update.yml').write_text('provider: github\n')
        self.assertTrue(cs.bundle_identity_ok(ctx, f.app, 'old')[0])
        self.assertFalse(cs.has_update_disable_marker(f.app))

    def test_zip_entry_validation(self):
        f = self.f
        def mk(name, entries):
            p = f.tmp / name
            with zipfile.ZipFile(p, 'w') as z:
                for n, data, link in entries:
                    zi = zipfile.ZipInfo(n)
                    if link:
                        zi.external_attr = (stat.S_IFLNK | 0o777) << 16
                    z.writestr(zi, data)
            return p
        good = [
            ('Paseo.app/Contents/Info.plist', b'x', False),
            ('Paseo.app/Contents/link', 'Info.plist', True),
            ('__MACOSX/', b'', False),
            ('__MACOSX/Paseo.app/', b'', False),
            ('__MACOSX/Paseo.app/Contents/', b'', False),
            ('__MACOSX/Paseo.app/Contents/._Info.plist', b'ad', False),
        ]
        self.assertEqual(cs.zip_entry_problems(mk('good.zip', good)), [])
        self.assertEqual(cs.zip_entry_problems(f.zip), [])
        for label, e in (('dotdot', ('Paseo.app/../evil', b'x', False)), ('absolute', ('/tmp/evil', b'x', False)),
                         ('outside prefix', ('Other.app/x', b'x', False)), ('backslash', ('Paseo.app\\..\\x', b'x', False)),
                         ('symlink escape', ('Paseo.app/Contents/l', '../../../etc', True)),
                         ('absolute symlink', ('Paseo.app/Contents/l', '/etc/passwd', True)),
                         ('macosx outside app', ('__MACOSX/Other.app/._x', b'ad', False)),
                         ('macosx non appledouble', ('__MACOSX/Paseo.app/Contents/evil.txt', b'x', False)),
                         ('macosx symlink', ('__MACOSX/Paseo.app/Contents/._l', 'Info.plist', True)),
                         ('macosx parent escape', ('__MACOSX/Paseo.app/._..', b'ad', False)),
                         ('macosx dot escape', ('__MACOSX/Paseo.app/._.', b'ad', False)),
                         ('macosx under symlink', ('__MACOSX/Paseo.app/Contents/link/._x', b'ad', False))):
            self.assertNotEqual(cs.zip_entry_problems(mk(f'{label}.zip', good + [e])), [], label)
        bad = mk('bad.zip', good + [('Paseo.app/../evil', b'x', False)])
        shutil.copy(bad, f.zip); f.write_expect()
        f.set_procs([]); self.record_stopped(); self.ok(self.apply('snapshot'))
        rc, out = self.apply('stage'); self.assertEqual(rc, 1, out); self.assertIn('unsafe ZIP entry', out)
        self.assertFalse((self.run_dir / 'stage').exists())

    # ---- L2: swap failures ----------------------------------------------------------------------------------------
    def _to_staged(self):
        self.f.set_procs([])
        self.record_stopped()
        self.ok(self.apply('snapshot')); self.ok(self.apply('stage'))

    def _failing_rename(self, fail_calls):
        real, n = os.rename, [0]
        def rename(a, b, *rest, **kw):
            n[0] += 1
            if n[0] in fail_calls:
                raise OSError(errno.EIO, 'Input/output error (injected)')
            return real(a, b, *rest, **kw)
        return mock.patch.object(cs.os, 'rename', rename)

    def test_swap_undo_after_second_rename_failure(self):
        self._to_staged(); f = self.f
        with self._failing_rename({2}):
            rc, out = self.apply('swap')
        self.assertEqual(rc, 1, out); self.assertIn('pinned vendor bundle was put back', out)
        self.assertEqual(cs.sha_file(f.app / 'Contents/Resources/app.asar'), sha(f.old_asar))
        self.assertTrue((self.run_dir / 'stage/Paseo.app').exists()); self.assertFalse((self.run_dir / 'swap.done.json').exists())

    def test_swap_double_failure_names_the_manual_move(self):
        self._to_staged(); f = self.f
        live = cs.manifest(f.app)
        with self._failing_rename({2, 3}):
            rc, out = self.apply('swap')
        self.assertEqual(rc, 1, out)
        old = self.run_dir / 'old' / cs.APP_ASIDE_NAME
        self.assertIn(f'mv -n {shlex.quote(str(old))} {shlex.quote(str(f.app))}', out); self.assertIn('step 12 (rollback', out)
        self.assertFalse(f.app.exists())
        self.ok(self.apply('rollback'), 'rollback with no app installed puts vendor 0.17.1 back')
        self.assertEqual(cs.diff_manifests(live, cs.manifest(f.app)), [])

    # ---- M3 & T6: rollback ----------------------------------------------------------------------------------------
    def test_rollback_without_aside_bundle_uses_snapshot(self):
        f = self.f; f.set_procs([])
        live = cs.manifest(f.app)
        self.record_stopped()
        for s in ('snapshot', 'stage', 'swap'):
            self.ok(self.apply(s), s)
        shutil.move(str(self.run_dir / 'old' / cs.APP_ASIDE_NAME), str(f.tmp / 'lost.app'))
        self.ok(self.apply('rollback'))
        self.assertEqual(cs.diff_manifests(live, cs.manifest(f.app)), [])

    def test_t6_rollback_proceeds_with_note_when_external_rollback_copy_missing(self):
        """T6: missing external rollback copy is logged as NOTE during emergency rollback and does not block restore."""
        f = self.f; f.set_procs([])
        live = cs.manifest(f.app)
        self.record_stopped()
        for s in ('snapshot', 'stage', 'swap'):
            self.ok(self.apply(s), s)
        shutil.rmtree(f.rollback_copy)
        out = self.ok(self.apply('rollback'))
        self.assertIn('NOTE external rollback copy', out)
        self.assertIn('matches snapshot: False', out)
        self.assertIn('ROLLBACK DONE', out)
        self.assertEqual(cs.diff_manifests(live, cs.manifest(f.app)), [])

    def test_rollback_interrupted_partway_then_rerun(self):
        f = self.f; f.set_procs([])
        live_before = {p: cs.manifest(p) for p in (f.paseo_home, f.userdata, f.app)}
        self.record_stopped()
        for s in ('snapshot', 'stage', 'swap'):
            self.ok(self.apply(s), s)
        real_ditto, n = cs.ditto, [0]
        def ditto(src, dst):
            n[0] += 1
            if n[0] == 2:
                pathlib.Path(dst).mkdir(); (pathlib.Path(dst) / 'half').write_text('x')
                raise KeyboardInterrupt
            return real_ditto(src, dst)
        with mock.patch.object(cs, 'ditto', ditto):
            rc, out = self.apply('rollback')
        self.assertEqual(rc, 1, out); self.assertIn('interrupted', out)
        self.assertFalse((self.run_dir / 'rollback.done.json').exists())
        self.assertTrue((self.run_dir / 'restored-paseo-home.json').exists()); self.assertFalse(f.userdata.exists())
        out = self.ok(run(f, 'rollback', '--run-dir', str(self.run_dir)), 'check-only re-run is allowed')
        self.assertIn('re-run', out)
        out = self.ok(self.apply('rollback'))
        self.assertIn('ROLLBACK DONE', out)
        for p, m in live_before.items():
            self.assertEqual(cs.diff_manifests(m, cs.manifest(p)), [], str(p))
        self.assertTrue((self.run_dir / 'failed/partial-userdata-1/half').exists(), 'the partial copy is kept, not deleted')
        self.assertEqual(self.apply('rollback')[0], 1, 'no third run')

    def test_rollback_interrupted_between_rename_and_marker(self):
        f = self.f; f.set_procs([])
        live_before = {p: cs.manifest(p) for p in (f.paseo_home, f.userdata, f.app)}
        self.record_stopped()
        for s in ('snapshot', 'stage', 'swap'):
            self.ok(self.apply(s), s)
        real_write = cs.write_json_atomic
        def write(path, data):
            if pathlib.Path(path).name == 'restored-userdata.json':
                raise KeyboardInterrupt
            return real_write(path, data)
        with mock.patch.object(cs, 'write_json_atomic', write):
            rc, out = self.apply('rollback')
        self.assertEqual(rc, 1, out)
        self.assertTrue(f.userdata.exists()); self.assertTrue((self.run_dir / 'failed/userdata').exists())
        self.assertFalse((self.run_dir / 'restored-userdata.json').exists())
        out = self.ok(self.apply('rollback'))
        self.assertIn('already equals the snapshot', out)
        for p, m in live_before.items():
            self.assertEqual(cs.diff_manifests(m, cs.manifest(p)), [], str(p))

    def test_corrupt_snapshot_detected_on_rollback(self):
        f = self.f; f.set_procs([])
        self.record_stopped()
        self.ok(self.apply('snapshot'))
        (self.run_dir / 'snapshot/userdata/desktop-settings.json').write_text('corrupt')
        rc, out = run(f, 'rollback', '--run-dir', str(self.run_dir)); self.assertEqual(rc, 1, out)
        self.assertIn('FAIL snapshot copy userdata', out)

    def test_free_disk_checks(self):
        f = self.f; f.set_procs([])
        self.record_stopped()
        with mock.patch.object(cs.shutil, 'disk_usage', return_value=mock.Mock(free=10)):
            rc, out = run(f, 'snapshot', '--run-dir', str(self.run_dir))
        self.assertEqual(rc, 1); self.assertIn('FAIL free disk', out)
        self.ok(self.apply('snapshot'))
        with mock.patch.object(cs.shutil, 'disk_usage', return_value=mock.Mock(free=10)):
            rc, out = run(f, 'rollback', '--run-dir', str(self.run_dir))
        self.assertEqual(rc, 1); self.assertIn('FAIL free disk', out)

    # ---- L9 -------------------------------------------------------------------------------------------------------
    def test_fatal_pattern_skips_non_fatal(self):
        for s in ('FATAL: boom', '[2026-12-05] [error] startup failed'):
            self.assertTrue(cs.MAIN_FATAL.search(s), s)
            self.assertTrue(cs.main_fatal(s), s)
        for s in ('a non-fatal warning', '[info] git stderr contained fatal: repository missing'):
            self.assertFalse(cs.MAIN_FATAL.search(s), s)
            self.assertFalse(cs.main_fatal(s), s)
        for s in (
            '[2026-12-16 11:01:27.198] [error] ResizeObserver loop completed with undelivered notifications.',
            '[2026-12-16 15:13:00.760] [error] reopen-archived: could not list archived workspaces DaemonConnectionError: No response to plugin.rpc.invoke.request after 60000ms',
            '[2026-12-16 15:13:25.015] [error] reopen-archived: could not list archived workspaces DaemonConnectionError: Subscription request failed',
            '[2026-12-16 15:15:09.756] [error] reopen-archived: could not list archived workspaces DaemonConnectionError: Transport closed',
            '[2026-12-16 15:15:10.759] [error] reopen-archived: could not list archived workspaces DaemonConnectionError: Transport not connected',
            '[2026-12-16 15:13:24.957] [error] [baton] refresh failed: DaemonConnectionError: No response to plugin.rpc.invoke.request after 60000ms',
            '[2026-12-16 15:13:21.463] [error] Could not determine provider family.',
        ):
            self.assertFalse(cs.main_fatal(s), s)
        remote_sub = (
            '[2026-12-16 15:13:24.958] [error] Subscription failed '
            '{"serverId":"srv_Tx7RCZhoP1fs","err":{"code":"DAEMON_REQUEST_TIMEOUT","message":"timeout"}}'
        )
        self.assertFalse(cs.main_fatal(remote_sub, local_server_id='srv_3QHQeiJniWBD'))
        # Local serverId timeout, unknown local_server_id, or non-timeout code still fail closed:
        self.assertTrue(cs.main_fatal(remote_sub, local_server_id='srv_Tx7RCZhoP1fs'))
        self.assertTrue(cs.main_fatal(remote_sub))
        self.assertTrue(cs.main_fatal(
            '[2026-12-16 15:13:24.958] [error] Subscription failed '
            '{"serverId":"srv_Tx7RCZhoP1fs","err":{"code":"INTERNAL_ERROR"}}',
            local_server_id='srv_3QHQeiJniWBD',
        ))
        for s in (
            '[2026-12-16 11:01:27.198] [fatal] ResizeObserver loop completed with undelivered notifications.',
            '[2026-12-16 11:01:27.198] [error] ResizeObserver loop completed with undelivered notifications. uncaughtException',
            '[2026-12-16 15:13:25.015] [fatal] reopen-archived: could not list archived workspaces DaemonConnectionError: Transport closed',
            '[2026-12-16 15:13:25.015] [error] [AgentInput] Failed to send message: DaemonConnectionError: Subscription request failed',
        ):
            self.assertTrue(cs.main_fatal(s), s)
        for s in ('{"level":60}', '{"level":"fatal","msg":"startup failed"}'):
            self.assertTrue(cs.daemon_fatal(s), s)
        self.assertFalse(cs.daemon_fatal('{"level":30,"msg":"git: fatal: not a git repository"}'))

    # ---- H-1 / H-A / T3 / L7: window-facts (vendor0.17.1 and new) -----------------------------------------------
    def _run_dir(self):
        self.run_dir.mkdir(mode=0o700, exist_ok=True); os.chmod(self.run_dir, 0o700)

    def wf(self, *extra, window='vendor'):
        return run(self.f, 'window-facts', '--run-dir', str(self.run_dir), '--window', window, *extra)

    def row(self, res, n, rc=None):
        rc_want = (0 if str(n) == '1' else 1) if rc is None else rc
        self.assertEqual(res[0], rc_want, res[1]); self.assertIn(f'ROW {n}:', res[1])
        return res[1]

    def test_window_facts_vendor0171_rows(self):
        f = self.f; f.set_net(offline=True)
        self._run_dir()
        ml = f.home / 'Library/Logs/Paseo/main.log'
        orig = ml.read_text()
        grep = P(60, 1, f'/usr/bin/grep -F {f.app}/Contents/MacOS/Paseo /x/Squirrel.framework/Resources/ShipIt',
                 txt=['/usr/bin/grep'])
        gui = f.daemon_procs() + f.gui_vendor_procs() + [grep]
        f.set_procs(gui)
        self.ok(run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--target', 'old', '--phase', 'before', operator=True))
        out = self.row(self.wf(), '2a'); self.assertIn('--target old --phase before', out.split('ROW 2a:')[1])
        ls = f.root / 'launchctl-shipit.txt'
        upd = f.home / 'Library/Caches/sh.paseo.desktop.ShipIt/update.xyz'
        shipit = P(56, 1, '/x/Squirrel.framework/Resources/ShipIt sh.paseo.desktop.ShipIt', txt=['/x/Squirrel.framework/Resources/ShipIt'])
        asar = f.app / 'Contents/Resources/app.asar'
        st = f.home / 'Library/Caches/sh.paseo.desktop.ShipIt/ShipItState.plist'
        pz = f.home / 'Library/Caches/@getpaseodesktop-updater/pending' / cs.PENDING_NAME
        extra_pz = f.home / 'Library/Caches/@getpaseodesktop-updater/pending/Paseo-0.17.2-arm64.zip'
        cases = [
            ('online', lambda: f.set_net(offline=False), lambda: f.set_net(offline=True), ['Remove connectivity by any means']),
            ('not fully offline: a canary got through', lambda: f.set_net(offline=True, canary_rc=0), lambda: f.set_net(offline=True),
             ['Remove connectivity by any means']),
            ('new quitAndInstall line', lambda: ml.write_text(orig + 'quitAndInstall requested\n'), lambda: ml.write_text(orig),
             ['install is armed']),
            ('online AND a new quitAndInstall line', lambda: (f.set_net(offline=False), ml.write_text(orig + 'quitAndInstall requested\n')),
             lambda: (f.set_net(offline=True), ml.write_text(orig)), ['Remove connectivity by any means', 'install is armed']),
            ('ShipIt state running', lambda: ls.write_text(f.shipit_text(state='running')), lambda: ls.write_text(f.shipit_text()),
             ['install is armed']),
            ('ShipIt submitted by the GUI', lambda: ls.write_text(f.shipit_text(submitter=900)), lambda: ls.write_text(f.shipit_text()),
             ['install is armed']),
            ('update dir', lambda: upd.mkdir(), lambda: upd.rmdir(), ['install is armed']),
            ('ShipIt process', lambda: f.set_procs(gui + [shipit]), lambda: f.set_procs(gui), ['install is armed']),
            ('installed app replaced', lambda: asar.write_bytes(b'other'), lambda: asar.write_bytes(f.old_asar), ['install is armed']),
            ('ShipIt state file changed', lambda: st.write_bytes(b'z'), lambda: st.write_bytes(f.state_bytes), ['Something is unknown']),
            ('launchctl failed (rc 1)',
             lambda: ((f.root / 'launchctl-shipit.rc').write_text('1'), (f.root / 'launchctl-shipit.err').write_text('err\n')),
             lambda: ((f.root / 'launchctl-shipit.rc').unlink(), (f.root / 'launchctl-shipit.err').unlink()),
             ['Something is unknown']),
            ('launchctl failed (rc 113 bad stderr)',
             lambda: ((f.root / 'launchctl-shipit.rc').write_text('113'), (f.root / 'launchctl-shipit.err').write_text('Invalid domain\n')),
             lambda: ((f.root / 'launchctl-shipit.rc').unlink(), (f.root / 'launchctl-shipit.err').unlink()),
             ['Something is unknown']),
            ('ShipIt last exit not clean', lambda: ls.write_text(f.shipit_text(last=1)), lambda: ls.write_text(f.shipit_text()),
             ['Something is unknown']),
            ('pending ZIP changed', lambda: pz.write_bytes(b'other'), lambda: pz.write_bytes(f.pending_bytes), ['Something is unknown']),
            ('L4 extra file in pending dir', lambda: extra_pz.write_bytes(b'new'), lambda: extra_pz.unlink(), ['Something is unknown']),
            ('two GUIs', lambda: f.set_procs(gui + f.gui_vendor_procs(pid=950)), lambda: f.set_procs(gui), ['Something is unknown']),
        ]
        for label, mutate, undo, wants in cases:
            mutate()
            try:
                out = self.row(self.wf(), '2b')
            finally:
                undo()
            no_quit_order(self, out, label)
            r2 = out.split('ROW 2b:')[1]
            self.assertIn('Do NOT press Cmd-Q', r2, label)
            for w in wants:
                self.assertIn(w, r2, label)
            self.row(self.wf(), '2a')
        f.set_procs(f.daemon_procs() + [grep])
        before = f.tree_manifest()
        out = self.row(self.wf(), 1); self.assertIn('step 3', out); self.assertNotIn('step 12', out)
        self.assertEqual(before, f.tree_manifest(), 'window-facts writes nothing')
        def row3(label, mutate, undo):
            mutate(); out = self.row(self.wf(), 3); undo()
            r3 = out.split('ROW 3:')[1]
            self.assertIn('NO snapshot', r3, label)
            self.row(self.wf(), 1)
        row3('new quitAndInstall line', lambda: ml.write_text(orig + 'quitAndInstall requested\n'), lambda: ml.write_text(orig))
        row3('ShipIt state running', lambda: ls.write_text(f.shipit_text(state='running')), lambda: ls.write_text(f.shipit_text()))
        row3('ShipIt submitted by the GUI', lambda: ls.write_text(f.shipit_text(submitter=900)), lambda: ls.write_text(f.shipit_text()))
        row3('update dir', lambda: upd.mkdir(), lambda: upd.rmdir())
        row3('ShipIt process', lambda: f.set_procs(f.daemon_procs() + [shipit]), lambda: f.set_procs(f.daemon_procs()))
        row3('installed app replaced', lambda: asar.write_bytes(b'other'), lambda: asar.write_bytes(f.old_asar))
        old = ml.with_name('main.old.log')
        os.rename(ml, old); ml.write_text('quitAndInstall requested\n')
        self.row(self.wf(), 3)
        ml.write_text('clean\n'); self.row(self.wf(), 1)
        data = old.read_bytes(); old.unlink(); old.write_bytes(data)
        out = self.row(self.wf(), 4); self.assertIn('cannot be identified', out)

    def test_t3_n3_l7_window_facts_vendor0171_post_rollback_agrees_with_quit_gate(self):
        """T3 / N3 / TG5 / L7: pre- and post-rollback pending drift flags doubt in window-facts (agreeing with quit-gate --target old),
        and clean post-rollback Row 1 says post-rollback."""
        # Pre-rollback: pending drift -> Row 4
        f = self.f; f.set_net(offline=True)
        self._run_dir()
        self.ok(run(f, 'stop-check', '--run-dir', str(self.run_dir)))
        f.set_procs(f.daemon_procs())
        extra = f.home / 'Library/Caches/@getpaseodesktop-updater/pending/Paseo-0.17.2-arm64.zip'
        extra.write_bytes(b'new')
        self.row(self.wf(), 4)
        extra.unlink()
        out_pre = self.row(self.wf(), 1); self.assertIn('step 3', out_pre)
        # Post-rollback: unchanged pending -> quit-gate passes, window-facts returns Row 2a (GUI live) / Row 1 post-rollback (GUI gone)
        self.run_dir = f.base / '20261121-2120'
        old_epoch = self._rolled_back()
        f.set_net(offline=True)
        self.ok(run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--target', 'old', '--phase', 'before', operator=True))
        self.row(self.wf(), '2a')
        # N3 / TG5: post-rollback pending drift -> BOTH quit-gate --target old FAILS AND window-facts returns Row 2b (GUI live) / Row 4 (GUI gone)
        extra.write_bytes(b're-downloaded')
        rc_qg, out_qg = run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--target', 'old', '--phase', 'before', operator=True)
        self.assertEqual(rc_qg, 1, out_qg); self.assertIn('FAIL updater pending dir', out_qg)
        out_2b = self.row(self.wf(), '2b'); no_quit_order(self, out_2b, 'post-rollback pending drift')
        self.assertIn('rollback launch baseline', out_2b)
        f.healthy(old_epoch, gui=False)
        self.row(self.wf(), 4)
        # Clean pending again -> Row 1 post-rollback text (L7)
        extra.unlink()
        out_post = self.row(self.wf(), 1)
        self.assertIn('post-rollback', out_post); self.assertNotIn('Then continue with step 3', out_post)

    def test_r5_tgd_window_facts_agrees_with_quit_gate_on_manifest_and_lsof_txt(self):
        """R5 / TG-d: window-facts --window vendor0.17.1 agrees with quit-gate --target old on (a) manifest-only bundle
        changes when manifest-app-vendor-0.17.1.json exists, and (b) ps vs lsof txt GUI disagreement."""
        f = self.f
        self._run_dir()
        self.ok(run(f, 'stop-check', '--run-dir', str(self.run_dir)))
        f.set_procs([])
        self.record_stopped()
        self.ok(self.apply('snapshot'))
        f.set_net(offline=True)
        # (a) Manifest-only change (app.asar SHA and CDHash unchanged!) -> BOTH quit-gate FAILS and window-facts flags install fact
        f.set_procs(f.daemon_procs() + f.gui_vendor_procs())
        self.ok(run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--target', 'old', '--phase', 'before', operator=True))
        self.row(self.wf(), '2a')
        extra_file = f.app / 'Contents/Resources/extra.txt'
        extra_file.write_text('sneaky manifest-only addition')
        try:
            rc_qg, out_qg = run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--target', 'old', '--phase', 'before', operator=True)
            self.assertEqual(rc_qg, 1, out_qg)
            self.assertIn(f'FAIL installed bundle still equals manifest-{cs.APP_SNAP_NAME}.json', out_qg)
            out_2b = self.row(self.wf(), '2b')
            no_quit_order(self, out_2b, 'R5a manifest-only drift GUI live')
            self.assertIn('install is armed', out_2b)
            self.assertIn(f'manifest-{cs.APP_SNAP_NAME}.json', out_2b)
            self.assertNotIn('no main.log record', out_2b)
            # GUI gone with manifest-only drift -> Row 3
            f.set_procs(f.daemon_procs())
            out_3 = self.row(self.wf(), 3)
            self.assertIn(f'manifest-{cs.APP_SNAP_NAME}.json', out_3)
        finally:
            extra_file.unlink()
        self.row(self.wf(), 1)
        # (b) ps vs lsof txt GUI disagreement -> BOTH quit-gate --phase before FAILS and window-facts returns Row 2b (doubt)
        f.set_procs(f.daemon_procs() + f.gui_vendor_procs(txt=False))
        rc_qg, out_qg = run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--target', 'old', '--phase', 'before', operator=True)
        self.assertEqual(rc_qg, 1, out_qg)
        self.assertIn('ps and lsof txt agree', out_qg)
        out_2b = self.row(self.wf(), '2b')
        no_quit_order(self, out_2b, 'R5b ps/lsof txt disagree')
        self.assertIn('Something is unknown', out_2b)
        self.assertIn('ps and lsof txt disagree', out_2b)
        self.assertNotIn('no main.log record', out_2b)

    def test_window_facts_new_rows(self):
        base = self.launched(); f = self.f; f.set_net(offline=True)
        self.assertEqual(run(f, 'window-facts', '--run-dir', str(f.base / 'other'), '--window', 'new')[0], 2)
        self.ok(run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--phase', 'before', operator=True))
        out = self.row(self.wf(window='new'), '2a'); self.assertIn('quit-gate', out.split('ROW 2a:')[1])
        f.set_net(offline=False)
        out = self.row(self.wf(window='new'), '2b'); no_quit_order(self, out, 'new online')
        rc, out = run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--phase', 'before', operator=True)
        self.assertEqual(rc, 1, out); no_quit_order(self, 'ROW ' + out.split('QUIT GATE (before) FAILED')[1], 'quit-gate FAIL')
        f.set_net(offline=True)
        ml = f.home / 'Library/Logs/Paseo/main.log'; orig = ml.read_text()
        ml.write_text(orig + 'quitAndInstall requested\n')
        out = self.row(self.wf(window='new'), '2b'); no_quit_order(self, out, 'new install'); self.assertIn('install is armed', out)
        ml.write_text(orig)
        f.healthy(base, gui=False)
        out = self.row(self.wf(window='new'), 1); self.assertIn('rolling back', out)
        ml.write_text(ml.read_text() + 'quitAndInstall requested\n')
        out = self.row(self.wf(window='new'), 3); self.assertIn('lead', out.split('ROW 3:')[1])

    # ---- M-1 log rotation ----------------------------------------------------------------------------------------
    def test_read_since_follows_rotation_or_fails(self):
        d = self.f.tmp / 'logs'; d.mkdir()
        m = d / 'main.log'; m.write_text('a\n'); rec = cs.log_rec(m)
        with open(m, 'a') as h: h.write('b\n')
        self.assertEqual(cs.read_since(m, rec), ('b\n', None))
        os.rename(m, d / 'main.old.log'); m.write_text('c\n')
        text, prob = cs.read_since(m, rec); self.assertIsNone(prob); self.assertEqual(text.split(), ['b', 'c'])
        os.rename(m, d / 'main.old.log'); m.write_text('e\n')
        text, prob = cs.read_since(m, rec); self.assertEqual(text, ''); self.assertIn('cannot be identified', prob)
        t = d / 'other.log'; t.write_text('long line\n'); r2 = cs.log_rec(t); t.write_text('')
        self.assertIn('truncated', cs.read_since(t, r2)[1])
        self.assertIn('no inode', cs.read_since(m, {'offset': 0})[1])
        self.assertIn('no inode', cs.read_since(m, None)[1])
        dl = d / 'daemon.log'; dl.write_text('x\n'); drec = cs.log_rec(dl)
        with open(dl, 'a') as h: h.write('one\n')
        os.rename(dl, d / '20261121-2000-01-daemon.log'); dl.write_text('two\n')
        os.rename(dl, d / '20261121-2021-01-daemon.log'); dl.write_text('three\n')
        text, prob = cs.read_since(dl, drec); self.assertIsNone(prob); self.assertEqual(text.split(), ['one', 'two', 'three'])
        n = d / 'new.log'; nrec = cs.log_rec(n); n.write_text('fresh\n')
        self.assertEqual(cs.read_since(n, nrec), ('fresh\n', None))

    def test_smoke_follows_log_rotation(self):
        base = self.launched(); f = self.f
        ml = f.home / 'Library/Logs/Paseo/main.log'; old = ml.with_name('main.old.log'); dl = f.paseo_home / 'daemon.log'
        with open(ml, 'a') as h: h.write('ok line\n')
        os.rename(ml, old); ml.write_text('new\n')
        os.rename(dl, f.paseo_home / '20261121-2130-01-daemon.log'); dl.write_text('{"daemonVersion":"0.18.2"}\n')
        (f.paseo_home / '20261121-1900-01-daemon.log').unlink()
        self.ok(run(f, *self.smoke_args()), 'a clean rotation and a pruned daemon log are no trigger')
        with open(old, 'a') as h: h.write('FATAL: in the rotated part\n')
        rc, out = run(f, *self.smoke_args()); self.assertEqual(rc, 1, out)
        self.assertIn('1d log main.log', out.split('ROLLBACK TRIGGER')[1])
        data = old.read_bytes().replace(b'FATAL: in the rotated part\n', b''); old.unlink(); old.write_bytes(data)
        rc, out = run(f, *self.smoke_args()); self.assertEqual(rc, 1, out)
        self.assertIn('rotated, read by hand', out.split('ROLLBACK TRIGGER')[1])

    # ---- M-2, L6, L-2..L-10, T-2 --------------------------------------------------------------------------------
    def test_gui_back_online_names_the_hazard_and_l6_rollback_text(self):
        f = self.f
        f.set_procs(f.gui_vendor_procs())
        for args in (('stop-check', '--expect-stopped'), ('stop-check',), ('snapshot', '--run-dir', str(self.run_dir))):
            rc, out = run(f, *args); self.assertEqual(rc, 1, out)
            self.assertIn('do NOT quit it online', out); self.assertIn('--target old', out); self.assertIn('Dock', out)
        rc, out = run(f, 'snapshot', '--run-dir', str(self.run_dir)); self.assertNotIn('now stale', out, 'no snapshot yet')
        f.set_procs([])
        self.record_stopped()
        self.ok(self.apply('snapshot'))
        f.set_procs(f.gui_vendor_procs())
        for step in ('stage', 'snapshot'):
            rc, out = run(f, step, '--run-dir', str(self.run_dir)); self.assertEqual(rc, 1, out)
            self.assertIn('now stale', out, step); self.assertIn('case b', out, step)
            self.assertIn('Abort before the swap', out, step)
        rc, out = run(f, 'stop-check'); self.assertIn('If it exists', out); self.assertIn('case b', out)
        f.set_procs([])
        for s in ('stage', 'swap'):
            self.ok(self.apply(s), s)
        exe = str(f.app / 'Contents/MacOS/Paseo')
        f.set_procs([P(5000, 1, exe, txt=[exe])])
        rc, out = run(f, 'launch', '--run-dir', str(self.run_dir)); self.assertEqual(rc, 1, out)
        self.assertIn('call the lead', out); self.assertIn('before the launch step', out)
        # L6: rollback seeing a running custom 0.17.1 GUI prints dedicated rollback text (not "before the launch step")
        rc, out = run(f, 'rollback', '--run-dir', str(self.run_dir)); self.assertEqual(rc, 1, out)
        self.assertIn('Do NOT roll back while it runs', out)
        self.assertIn('quit-gate', out)
        self.assertIn('steps 11 and 12', out)
        self.assertNotIn('before the launch step', out)

    def test_smoke_old_target_failure_text(self):
        f = self.f; f.set_procs([]); self.record_stopped(); self.ok(self.apply('snapshot'))
        with contextlib.redirect_stdout(io.StringIO()):
            cs.write_baseline(cs.Ctx.for_test(f.root), self.run_dir, 'launch-baseline-old.json')
        rc, out = run(f, 'smoke', '--run-dir', str(self.run_dir), '--target', 'old', '--seconds', '0', '--window-seen')
        self.assertEqual(rc, 1, out); self.assertIn('VENDOR 0.19.1 FAILED AFTER THE ROLLBACK', out)
        tail = out.split('FAILED AFTER THE ROLLBACK')[1]
        self.assertNotIn('quit-gate', tail); self.assertNotIn('ROLLBACK TRIGGER', out)

    def test_launch_uses_usr_bin_open_with_a_clean_environment(self):
        c = cs.Ctx('/Users/x', '/Applications', '/nonexistent.zip', {})
        self.assertEqual(c.launch_argv(), ['/usr/bin/open', '/Applications/Paseo.app'])
        with mock.patch.dict(os.environ, {'CLAUDECODE': '1', 'PASEO_AGENT_ID': 'a', 'SECRET_TOKEN': 's', 'LANG': 'en_US.UTF-8',
                                          'LC_ALL': 'C', 'HOME': '/elsewhere'}):
            env = c.launch_env()
        self.assertEqual(env['HOME'], '/Users/x'); self.assertEqual(env['PATH'], cs.CLEAN_PATH); self.assertEqual(env['LC_ALL'], 'C')
        self.assertFalse({k for k in env if not (k in ('HOME', 'USER', 'LOGNAME', 'LANG', 'TMPDIR', 'PATH') or k.startswith('LC_'))})
        with mock.patch.dict(os.environ, {'TMPDIR': '/var/folders/zz/T/', 'LANG': ''}):
            env = c.launch_env()
        self.assertEqual(env['TMPDIR'], '/var/folders/zz/T/'); self.assertNotIn('LANG', env, 'L-D: an empty value is dropped')
        self.assertIn('env -i', c.launch_hand_cmd()); self.assertNotIn('open-clean', c.launch_hand_cmd())
        self.assertIn('TMPDIR="$TMPDIR"', c.launch_hand_cmd())
        self.assertFalse(hasattr(cs, 'OPEN_CLEAN'))
        f = self.f; f.set_procs([])
        self.record_stopped()
        for s in ('snapshot', 'stage', 'swap'):
            self.ok(self.apply(s), s)
        seen = {}
        real = subprocess.run
        def spy(argv, *a, **kw):
            seen['env'] = kw.get('env'); return real(argv, *a, **kw)
        with mock.patch.object(cs.subprocess, 'run', spy):
            self.ok(self.apply('launch'))
        self.assertEqual(seen['env'], {'HOME': str(f.home), 'PATH': cs.CLEAN_PATH})

    def test_interrupted_snapshot_names_a_fresh_run_dir(self):
        self.f.set_procs([])
        self.record_stopped()
        with mock.patch.object(cs, 'ditto', side_effect=KeyboardInterrupt):
            rc, out = self.apply('snapshot')
        self.assertEqual(rc, 1, out); self.assertIn('fresh run dir', out)

    def test_rollback_needs_the_newest_quit_and_no_relaunch(self):
        base = self.launched(); f = self.f; f.set_net(offline=True)
        qb = ('quit-gate', '--run-dir', str(self.run_dir), '--phase', 'before')
        qa = ('quit-gate', '--run-dir', str(self.run_dir), '--phase', 'after')
        rb = ('rollback', '--run-dir', str(self.run_dir))
        self.ok(run(f, *qb, operator=True)); f.healthy(base, gui=False); self.ok(run(f, *qa, operator=True))
        f.set_procs([]); (f.root / 'lsof.txt').write_text('')
        self.ok(run(f, *rb), 'a clean offline quit')
        ml = f.home / 'Library/Logs/Paseo/main.log'; orig = ml.read_text()
        ml.write_text(orig + 'window created\n')
        rc, out = run(f, *rb); self.assertEqual(rc, 1, out); self.assertIn('FAIL main.log has not grown', out)
        ml.write_text(orig); self.ok(run(f, *rb))
        f.healthy(base); self.ok(run(f, *qb, operator=True))
        f.set_procs([]); (f.root / 'lsof.txt').write_text('')
        rc, out = run(f, *rb); self.assertEqual(rc, 1, out); self.assertIn('newest `--phase before`', out)

    def test_quit_gate_after_sees_an_install_line(self):
        base = self.launched(); f = self.f; f.set_net(offline=True)
        self.ok(run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--phase', 'before', operator=True))
        f.healthy(base, gui=False)
        ml = f.home / 'Library/Logs/Paseo/main.log'; ml.write_text(ml.read_text() + 'quitAndInstall requested\n')
        rc, out = run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--phase', 'after', operator=True)
        self.assertEqual(rc, 1, out); self.assertIn('FAIL no quitAndInstall line', out); self.assertNotIn('may now restore', out)

    def test_lsof_failures_fail_closed(self):
        c = cs.Ctx(str(self.f.home), str(self.f.apps), str(self.f.zip), {})
        def lsof(stderr='', rc=1, stdout=''):
            return mock.patch.object(cs, '_run', return_value=subprocess.CompletedProcess([], rc, stdout, stderr))
        with lsof():
            self.assertEqual(c.listeners(7263), []); self.assertEqual(c.open_holders(['/x']), {})
        with lsof('lsof: status error on /x: No such file or directory\n'):
            self.assertEqual(c.open_holders(['/x']), {})
        for err, rc in (("lsof: WARNING: can't stat() smbfs file system /Volumes/x\n", 1), ('', 2), ('lsof: permission denied\n', 1)):
            with lsof(err, rc):
                self.assertRaises(cs.Stop, c.open_holders, ['/x']); self.assertRaises(cs.Stop, c.listeners, 7263)
        with lsof(rc=0, stdout='p12\nn/private/x\n'):
            self.assertEqual(c.open_holders(['/x']), {12: ['/private/x']})

    def test_dev_exemption_reads_the_command_line_only(self):
        f = self.f
        f.set_procs([P(8000, 1, 'Paseo Daemon', txt=['/opt/homebrew/bin/node', '/Users/x/src/paseo-shift-drag-copy-wt/a.node'])])
        rc, out = run(f, 'stop-check', '--expect-stopped'); self.assertEqual(rc, 1, out)
        f.set_procs([]); self.ok(run(f, 'stop-check', '--expect-stopped'), 'the dev Electron (argv) is still ignored')

    def test_open_holders_select_by_file_identity(self):
        f = self.f; f.set_procs([])
        alias = f.tmp / 'alias'; os.symlink(f.paseo_home, alias)
        for label, path in (('other case', f'{f.paseo_home}/DB.SQLITE-WAL'), ('through a symlink', f'{alias}/db.sqlite-wal')):
            (f.root / 'lsof-open.txt').write_text(f'p999\nn{path}\n')
            rc, out = run(f, 'stop-check', '--expect-stopped'); self.assertEqual(rc, 1, f'{label}: {out}')

    # ---- M-A, M-B, L-B, L-G -------------------------------------------------------------------------------------
    def test_swap_and_launch_catch_a_changed_profile(self):
        f = self.f; f.set_procs([])
        self.record_stopped()
        for s in ('snapshot', 'stage'):
            self.ok(self.apply(s), s)
        a1 = f.paseo_home / 'agents/p/a1.json'; a1_orig = a1.read_text()
        a1.write_text('{"id":"a1","turn":2}')
        rc, out = self.apply('swap'); self.assertEqual(rc, 1, out)
        self.assertIn('FAIL paseo-home and userdata still equal their snapshot manifests', out); self.assertIn('case b', out)
        self.assertEqual(cs.sha_file(f.app / 'Contents/Resources/app.asar'), sha(f.old_asar))
        a1.write_text(a1_orig)
        (f.userdata / 'Local Storage').mkdir()
        rc, out = run(f, 'swap', '--run-dir', str(self.run_dir)); self.assertEqual(rc, 1, out)
        (f.userdata / 'Local Storage').rmdir()
        f.set_pidfile(9999, None); (f.paseo_home / 'daemon.log').write_text('more\n')
        (f.paseo_home / '20261121-2110-01-daemon.log').write_text('rotated\n')
        self.ok(self.apply('swap'), 'pid file, daemon logs and their rotations are not drift')
        (f.userdata / 'desktop-settings.json').write_text('{"settings":{"x":1}}')
        rc, out = run(f, 'launch', '--run-dir', str(self.run_dir)); self.assertEqual(rc, 1, out)
        self.assertIn('do not launch and call the lead', out); self.assertFalse((f.root / 'launched.txt').exists())

    def _rolled_back(self):
        """A custom 0.17.1 launch, an offline quit, a rollback; returns the vendor 0.17.1 launch baseline epoch."""
        base = self.launched(); f = self.f; f.set_net(offline=True)
        self.ok(run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--phase', 'before', operator=True))
        f.healthy(base, gui=False); self.ok(run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--phase', 'after', operator=True))
        f.set_procs([]); (f.root / 'lsof.txt').write_text('')
        self.ok(self.apply('rollback'))
        f.set_net(offline=False)
        old = json.loads((self.run_dir / 'launch-baseline-old.json').read_text())['epoch']
        f.healthy(old)
        return old

    def test_healthy_vendor_0171_passes_smoke_old_with_routine_updater_lines(self):
        old = self._rolled_back(); f = self.f
        f.set_net(offline=True)
        ml = f.home / 'Library/Logs/Paseo/main.log'; orig = ml.read_text()
        routine = ("[2026-11-21 21:40:01.120] [info]  checking for update\n"
                   "[2026-11-21 21:40:02.310] [info]  update available { targetVersion: '0.17.2' }\n"
                   "[2026-11-21 21:40:02.311] [info]  Downloading update { version: '0.17.2' }\n"
                   "[2026-11-21 21:40:09.004] [info]  update downloaded { version: '0.17.2', "
                   "files: [ 'Paseo-0.17.2-arm64.zip' ] }\n")
        ml.write_text(orig + routine * 3)
        pz = f.home / 'Library/Caches/@getpaseodesktop-updater/pending/update-info.json'
        prior_pending = pz.read_text()
        old_args = (*self.smoke_args(), '--target', 'old')
        out = self.ok(run(f, *old_args), 'M-B / T-B: a healthy vendor 0.17.1 with routine updater lines')
        self.assertIn('9 routine updater line(s)', out)
        self.assertNotIn('FAILED AFTER THE ROLLBACK', out)
        def fails(label, mutate, undo, tag):
            mutate(); rc, out = run(f, *old_args); undo()
            self.assertEqual(rc, 1, f'{label}: {out}'); self.assertIn('VENDOR 0.19.1 FAILED AFTER THE ROLLBACK', out, label)
            self.assertIn(tag, out.split('FAILED AFTER THE ROLLBACK')[1], label)
        fails('pending metadata changed', lambda: pz.write_text('{"x":1}'),
              lambda: pz.write_text(prior_pending), '1e pending changed')
        fails('a quitAndInstall line', lambda: ml.write_text(orig + routine + 'quitAndInstall requested\n'),
              lambda: ml.write_text(orig + routine), '1d log main.log')
        upd = f.home / 'Library/Caches/sh.paseo.desktop.ShipIt/update.Ab12'
        fails('an update.* dir', upd.mkdir, upd.rmdir, '1e ShipIt armed')
        ls = f.root / 'launchctl-shipit.txt'
        fails('ShipIt submitted by this GUI', lambda: ls.write_text(f.shipit_text(submitter=5000)),
              lambda: ls.write_text(f.shipit_text()), '1e ShipIt armed')
        st = f.home / 'Library/Caches/sh.paseo.desktop.ShipIt/ShipItState.plist'
        fails('ShipIt state rewritten (a native prepare)', lambda: st.write_bytes(b'prepared'),
              lambda: st.write_bytes(f.state_bytes), '1e ShipIt armed')
        self.ok(run(f, *old_args), 'clean again')

    def test_new_target_still_fails_on_any_updater_line(self):
        base = self.launched(); f = self.f
        ml = f.home / 'Library/Logs/Paseo/main.log'
        ml.write_text(ml.read_text() + "[info]  update available { targetVersion: '0.17.2' }\n")
        rc, out = run(f, *self.smoke_args()); self.assertEqual(rc, 1, out)
        self.assertIn('1d log main.log', out.split('ROLLBACK TRIGGER')[1])

    def test_abort_hint_and_missing_bundle_text(self):
        f = self.f; f.set_procs([])
        self.record_stopped()
        for s in ('snapshot', 'stage'):
            self.ok(self.apply(s), s)
        real = os.rename
        def fail_both(a, b):
            if str(a).endswith('stage/Paseo.app') or str(a).endswith(f'old/{cs.APP_ASIDE_NAME}'):
                raise OSError(errno.ENOTEMPTY, 'Directory not empty')
            return real(a, b)
        with mock.patch.object(cs.os, 'rename', fail_both):
            rc, out = self.apply('swap')
        self.assertEqual(rc, 1, out); self.assertIn('MISSING', out); self.assertIn('mv -n', out); self.assertIn('ls -d', out)
        self.assertIn('step 12', out); self.assertNotIn('Abort before the swap', out, 'the app is missing: rollback, not abort')
        os.rename(self.run_dir / 'old' / cs.APP_ASIDE_NAME, f.app)

    def test_rev13_no_false_live_0161_claim_in_printed_text_or_runbook(self):
        """Rev 13: stop-check, abort_hint, launch STOP, and RUNBOOK consent/facts text never claim a live 0.16.1 daemon."""
        self.assertNotIn('live_daemon_version', cs.EXPECT_REAL)
        bad_re = re.compile(
            r'live\s+`?0\.16\.1`?|still\s+`?0\.16\.1`?|running\s+`?0\.16\.1`?'
            r'|0\.16\.1\s+(?:profile|binary\s+is\s+gone|daemon\s+exited)'
            r'|deleted\s+ShipIt|ShipIt-temp|supervisor\s+`?44424`?|daemon\s+`?44430`?',
            re.I,
        )
        f = self.f
        # 1. stop-check (live daemon, and live daemon + running vendor GUI)
        out_sc = self.ok(run(f, 'stop-check'))
        self.assertIsNone(bad_re.search(out_sc), f'stop-check: {out_sc}')
        f.set_procs(f.daemon_procs() + f.gui_vendor_procs())
        rc, out_sc_gui = run(f, 'stop-check')
        self.assertEqual(rc, 1, out_sc_gui)
        self.assertIsNone(bad_re.search(out_sc_gui), f'stop-check with GUI: {out_sc_gui}')
        # 2. abort_hint (no snapshot, and with snapshot)
        f.set_procs(f.daemon_procs())
        rc, out_ah1 = run(f, 'snapshot', '--run-dir', str(self.run_dir))
        self.assertEqual(rc, 1, out_ah1)
        self.assertIn('do NOT start', out_ah1)
        self.assertIsNone(bad_re.search(out_ah1), f'abort_hint no snap: {out_ah1}')
        f.set_procs([]); self.record_stopped()
        self.ok(self.apply('snapshot'))
        zb = f.zip.read_bytes(); f.zip.write_bytes(zb + b'bad')
        rc, out_ah2 = run(f, 'stage', '--run-dir', str(self.run_dir))
        f.zip.write_bytes(zb)
        self.assertEqual(rc, 1, out_ah2)
        self.assertIn('case 2: a stopped snapshot exists', out_ah2)
        self.assertIsNone(bad_re.search(out_ah2), f'abort_hint with snap: {out_ah2}')
        # 3. launch STOP when daemon is running
        for s in ('stage', 'swap'):
            self.ok(self.apply(s), s)
        f.set_procs(f.daemon_procs()); (f.root / 'lsof.txt').write_text('p44430\n')
        rc, out_l = run(f, 'launch', '--run-dir', str(self.run_dir))
        self.assertEqual(rc, 1, out_l)
        self.assertIsNone(bad_re.search(out_l), f'launch STOP: {out_l}')
        # 4. RUNBOOK consent paragraph, Abort section, Facts section, and new GUI-running flow
        rb = cs.RUNBOOK.read_text()
        self.assertIn('A vendor GUI is already running before step 4', rb)
        self.assertIsNone(bad_re.search(rb), f'RUNBOOK.md false 0.16.1 claim: {bad_re.search(rb)}')

    def test_t1_rev14_pre_step4_running_vendor_gui_flow(self):
        """T1 (rev 14): drives the pre-step-4 running vendor GUI flow end-to-end, pinning M1's failed-before 2b and recovery."""
        f = self.f
        self._run_dir()
        f.set_procs(f.daemon_procs() + f.gui_vendor_procs())
        # 1. stop-check --run-dir with a running vendor GUI exits 1 and writes NO pre-cutover-mainlog.json
        rc_sc, out_sc = run(f, 'stop-check', '--run-dir', str(self.run_dir))
        self.assertEqual(rc_sc, 1, out_sc)
        self.assertFalse((self.run_dir / 'pre-cutover-mainlog.json').exists())
        # 2. Failed first quit-gate --target old --phase before (machine still online) -> writes ok: False record
        f.set_net(offline=False)
        rc_b1, out_b1 = run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--target', 'old', '--phase', 'before', operator=True)
        self.assertEqual(rc_b1, 1, out_b1)
        self.assertFalse(json.loads((self.run_dir / 'quit-gate-old-before.json').read_text())['ok'])
        # 3. window-facts gives Row 2b with the "no main.log record" unknown fact (both online and even after going offline!)
        out_wf_on = self.row(self.wf(), '2b')
        no_quit_order(self, out_wf_on, 'T1 failed-before online')
        self.assertIn('no main.log record', out_wf_on)
        f.set_net(offline=True)
        out_wf_off = self.row(self.wf(), '2b')
        no_quit_order(self, out_wf_off, 'T1 failed-before offline still 2b')
        self.assertIn('no main.log record', out_wf_off)
        # 4. Re-running --phase before while offline gives OK (writes ok: True) and window-facts now gives Row 2a
        out_b2 = self.ok(run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--target', 'old', '--phase', 'before', operator=True))
        self.assertIn('QUIT GATE (before) OK', out_b2)
        self.assertTrue(json.loads((self.run_dir / 'quit-gate-old-before.json').read_text())['ok'])
        self.row(self.wf(), '2a')
        # 5. GUI quits (daemon still running) -> --phase after passes using quit-gate-old-before.json
        f.set_procs(f.daemon_procs())
        out_a = self.ok(run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--target', 'old', '--phase', 'after', operator=True))
        self.assertIn('pinned vendor GUI is gone without an install', out_a)
        self.row(self.wf(), 1)
        # 6. Crashed-GUI sub-case in this flow (fresh run dir, no pre-cutover-mainlog.json, no OK before): after FAILs, wf -> Row 4
        self.run_dir = f.base / '20261121-2140'
        self._run_dir()
        rc_ac, out_ac = run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--target', 'old', '--phase', 'after', operator=True)
        self.assertEqual(rc_ac, 1, out_ac)
        self.assertIn('no inode recorded', out_ac)
        out_wf4 = self.row(self.wf(), 4)
        self.assertIn('no main.log record', out_wf4)

    def test_runbook_vendor_gui_recovery_is_self_contained(self):
        rb = cs.RUNBOOK.read_text()
        for evidence in (
            'A vendor GUI is already running before step 4',
            'pre-stop-agents.pre-quit.json',
            'route tables, interface state',
            'direct HTTPS to two IPv4 and two IPv6 IP',
            '--phase before --retry-network',
            'GUI disappears before a passing before gate',
            'pre-upgrade ID must remain',
            'Newly created IDs may',
            'Keep the vendor GUI closed while',
        ):
            self.assertIn(evidence, rb)
        self.assertNotIn('rev 27', rb)

    def test_rev16_smoke_1c_subset_passes_with_extras_and_fails_on_missing(self):
        """Lesson 1: smoke 1c passes when pre-stop IDs are a subset of post-launch IDs (extras logged as INFO),
        and triggers ROLLBACK TRIGGER when any pre-stop ID is missing."""
        self.launched()
        f = self.f
        id1 = '11111111-2222-3333-4444-555555555555'
        id2 = 'b468e219-b0bc-409e-bffa-9729af079ff5'
        b4 = f.tmp / 'pre.json'; af = f.tmp / 'post.json'
        b4.write_text(json.dumps([{'id': id1}]))
        af.write_text(json.dumps([{'id': id1}, {'id': id2, 'name': '[Handoff writer]'}]))
        out = self.ok(run(f, 'smoke', '--run-dir', str(self.run_dir), '--seconds', '2',
                          '--agents-before', str(b4), '--agents-after', str(af), '--window-seen'))
        self.assertIn('SMOKE PASS', out)
        self.assertIn('INFO', out)
        self.assertIn(id2, out)
        # Missing a pre-stop ID still fails closed with ROLLBACK TRIGGER
        af.write_text(json.dumps([{'id': id2}]))
        rc, out_miss = run(f, 'smoke', '--run-dir', str(self.run_dir), '--seconds', '2',
                           '--agents-before', str(b4), '--agents-after', str(af), '--window-seen')
        self.assertEqual(rc, 1, out_miss)
        self.assertIn('ROLLBACK TRIGGER', out_miss)
        self.assertIn('1c agent ids', out_miss)

    def test_rev16_launch_retries_transient_helper_and_fails_immediately_on_gui_or_daemon(self):
        """Lesson 2: launch --apply waits briefly when only a transient Paseo Helper is exiting after approval,
        fails with retry hint if it never exits, and fails with 0 sleeps if a GUI or daemon is running."""
        f = self.f; f.set_procs([])
        self.record_stopped()
        for s in ('snapshot', 'stage', 'swap'):
            self.ok(self.apply(s), s)
        helper = P(46288, 1, f'/Applications/Paseo.app/{HELPER_REL}', txt=[f'{f.app}/{HELPER_REL}'])

        # (a) Transient Paseo Helper appears during approval, exits on sleep 2 -> launch succeeds
        sleeps_seen = []
        def approve_spawns_helper(argv, env, timeout):
            f.set_procs([helper])
            return subprocess.CompletedProcess(argv, 0, '', '')
        def clear_on_sleep2(ctx):
            sleeps_seen.append(ctx.sleeps)
            if ctx.sleeps >= 2:
                f.set_procs([])
        def hook_transient(c):
            c.fake_approver = approve_spawns_helper
            c.on_sleep = clear_on_sleep2
        out_ok = self.ok(self.apply('launch', hook=hook_transient))
        self.assertIn('LAUNCHED once', out_ok)
        self.assertEqual(sleeps_seen, [1, 2])

        # (b) Persistent Paseo Helper never exits -> fails closed with retry hint
        self.f = Fake(); f = self.f; self.run_dir = f.run_dir; f.set_procs([])
        self.addCleanup(shutil.rmtree, f.tmp, ignore_errors=True)
        self.record_stopped()
        for s in ('snapshot', 'stage', 'swap'):
            self.ok(self.apply(s), s)
        helper2 = P(46288, 1, f'/Applications/Paseo.app/{HELPER_REL}', txt=[f'{f.app}/{HELPER_REL}'])
        rc, out_fail = self.apply('launch', hook=lambda c: setattr(
            c, 'fake_approver', lambda argv, env, timeout: (f.set_procs([helper2]), subprocess.CompletedProcess(argv, 0, '', ''))[1]
        ))
        self.assertEqual(rc, 1, out_fail)
        self.assertIn('retry in a few seconds', out_fail)
        self.assertFalse((f.root / 'launched.txt').exists())

        # (c) GUI appears during approval -> fails immediately with 0 sleeps (never waits on a GUI)
        gui_sleeps = []
        def hook_gui(c):
            c.fake_approver = lambda argv, env, timeout: (f.set_procs(f.gui_vendor_procs()), subprocess.CompletedProcess(argv, 0, '', ''))[1]
            c.on_sleep = lambda ctx: gui_sleeps.append(ctx.sleeps)
        rc_g, out_g = self.apply('launch', hook=hook_gui)
        self.assertEqual(rc_g, 1, out_g)
        self.assertEqual(gui_sleeps, [])
        self.assertFalse((f.root / 'launched.txt').exists())

    def test_rev16_stop_apply_settle_poll_and_nonempty_agent_list(self):
        """Rev 15 L1 & L2: stop --apply settles when a Paseo Helper exits shortly after daemon stop, names
        `CS stop-check --run-dir "$RUN" --expect-stopped` when settle times out, and rejects empty [] / {}."""
        f = self.f; self._run_dir()
        # (a) L2: empty [] and {} fail closed before approval
        for empty_json in ('[]\n', '{}\n'):
            called_approve = []
            def hook_empty(c, payload=empty_json):
                c.fake_paseo_cli = lambda args, timeout: subprocess.CompletedProcess(args, 0, payload, '')
                c.fake_approver = lambda argv, env, timeout: (called_approve.append(argv), subprocess.CompletedProcess(argv, 0, '', ''))[1]
            rc, out = self.apply('stop', hook=hook_empty)
            self.assertEqual(rc, 1, out)
            self.assertIn('daemon was not stopped by this run', out)
            self.assertEqual(called_approve, [])

        # (b) L1: helper exits during settle wait -> stop --apply succeeds and writes stop.done.json
        helper = P(46288, 1, f'/Applications/Paseo.app/{HELPER_REL}', txt=[f'{SHIPIT_TMP}/{HELPER_REL}'])
        def cli_slow_helper(args, timeout):
            if args[0] == 'ls':
                return subprocess.CompletedProcess(args, 0, '[{"id":"11111111-2222-3333-4444-555555555555"}]\n', '')
            f.set_procs([helper]); (f.root / 'lsof.txt').write_text('')
            return subprocess.CompletedProcess(args, 0, 'stopped\n', '')
        def hook_settle(c):
            c.fake_paseo_cli = cli_slow_helper
            c.on_sleep = lambda ctx: f.set_procs([]) if ctx.sleeps >= 2 else None
        out_ok = self.ok(self.apply('stop', hook=hook_settle))
        self.assertIn('STOPPED.', out_ok)
        self.assertTrue((self.run_dir / 'stop.done.json').is_file())

        # (c) L1: persistent helper after settle timeout -> names `CS stop-check --run-dir "$RUN" --expect-stopped`
        self.run_dir = f.base / '20261123-1010'
        self._run_dir(); f.set_procs(f.daemon_procs())
        rc, out_to = self.apply('stop', hook=lambda c: setattr(c, 'fake_paseo_cli', cli_slow_helper))
        self.assertEqual(rc, 1, out_to)
        self.assertIn('CS stop-check --run-dir "$RUN" --expect-stopped', out_to)

    def test_runbook_has_executor_links_and_safe_recovery(self):
        rb = cs.RUNBOOK.read_text()
        executor = (HERE / 'cutover_steps.py').read_text()
        for number in re.findall(r'RUNBOOK step (\d+)', executor):
            self.assertRegex(rb, rf'(?m)^#+ (?:Step )?{number}\.')
        for section in ('Abort before the swap', 'IV. Quitting Paseo offline'):
            self.assertRegex(rb, rf'(?m)^#+ {re.escape(section)}$')
        self.assertIn('Fresh run dir', rb)
        for command in (
            'CS stop-check --run-dir "$RUN" --expect-stopped',
            'CS launch-old --run-dir "$RUN" --apply',
            'CS window-facts --run-dir "$RUN" --window vendor',
            'paseo ls -a -g --background --json',
        ):
            self.assertIn(command, rb)

    def test_rev17_empty_run_dir_refuses_cleanly(self):
        """Lesson 6: passing --run-dir '' invokes check_run_dir and exits 2 (Refused), never AttributeError."""
        f = self.f
        cases = [
            ('stop-check', '--run-dir', ''),
            ('stop', '--run-dir', ''),
            ('snapshot', '--run-dir', ''),
            ('stage', '--run-dir', ''),
            ('swap', '--run-dir', ''),
            ('launch', '--run-dir', ''),
            ('smoke', '--run-dir', ''),
            ('quit-gate', '--run-dir', '', '--phase', 'before'),
            ('window-facts', '--run-dir', '', '--window', 'new'),
            ('rollback', '--run-dir', ''),
        ]
        for argv in cases:
            rc, out = run(f, *argv)
            self.assertEqual(rc, 2, f'{argv}: {out}')
            self.assertNotIn('AttributeError', out, f'{argv}: {out}')
            self.assertIn('STOP', out, f'{argv}: {out}')


    # ---- Rev 19: Lesson 7 / L8 (unloaded ShipIt rc 113 accepted only when clean across all callers) ----------
    def test_rev19_shipit_unloaded_rc113_stop_check_and_negative_matrix(self):
        """Lesson 7: launchctl rc 113 ('Could not find service') passes ONLY when stateSha256 matches,
        no update.* dir exists, and no ShipIt process runs; other rc / bad stderr / non-empty stdout / drift fail."""
        f = self.f
        ls = f.root / 'launchctl-shipit.txt'
        lrc = f.root / 'launchctl-shipit.rc'
        lerr = f.root / 'launchctl-shipit.err'
        st = f.home / 'Library/Caches/sh.paseo.desktop.ShipIt/ShipItState.plist'
        upd = f.home / 'Library/Caches/sh.paseo.desktop.ShipIt/update.rev19'
        shipit = P(55, 1, '/x/Squirrel.framework/Resources/ShipIt sh.paseo.desktop.ShipIt',
                   txt=['/x/Squirrel.framework/Resources/ShipIt'])

        # Clean post-reboot unloaded state (file absent -> rc 113 + exact 'Could not find service' stderr) -> PASS
        ls.unlink()
        out = self.ok(run(f, 'stop-check'), 'unloaded rc 113 clean')
        self.assertIn('OK   ShipIt not armed or running', out)

        # Unloaded + ShipItState.plist tampered -> FAIL
        st.write_bytes(b'tampered')
        rc, out_t = run(f, 'stop-check')
        self.assertEqual(rc, 1, out_t); self.assertIn('FAIL ShipIt not armed', out_t)
        st.write_bytes(f.state_bytes)

        # Unloaded + staged update.* dir -> FAIL
        upd.mkdir()
        rc, out_u = run(f, 'stop-check')
        self.assertEqual(rc, 1, out_u); self.assertIn('FAIL ShipIt not armed', out_u)
        upd.rmdir()

        # Unloaded + ShipIt process running -> FAIL
        f.set_procs(f.daemon_procs() + [shipit])
        rc, out_p = run(f, 'stop-check')
        self.assertEqual(rc, 1, out_p); self.assertIn('FAIL ShipIt not armed', out_p)
        f.set_procs(f.daemon_procs())

        # Non-113 launchctl error (rc 1) -> FAIL
        lrc.write_text('1'); lerr.write_text('launchctl generic failure\n')
        rc, out_e1 = run(f, 'stop-check')
        self.assertEqual(rc, 1, out_e1); self.assertIn('FAIL ShipIt not armed', out_e1)

        # rc 113 with wrong stderr (not 'Could not find service "sh.paseo.desktop.ShipIt"') -> FAIL
        lrc.write_text('113'); lerr.write_text('Bad request.\nInvalid domain\n')
        rc, out_e2 = run(f, 'stop-check')
        self.assertEqual(rc, 1, out_e2); self.assertIn('FAIL ShipIt not armed', out_e2)

        # rc 113 with non-empty stdout -> FAIL
        lerr.write_text('Bad request.\nCould not find service "sh.paseo.desktop.ShipIt" in domain for user gui: 502\n')
        ls.write_text('unexpected stdout')
        rc, out_e3 = run(f, 'stop-check')
        self.assertEqual(rc, 1, out_e3); self.assertIn('FAIL ShipIt not armed', out_e3)

        # Clean up override files -> back to clean unloaded PASS
        lrc.unlink(); lerr.unlink(); ls.unlink()
        self.ok(run(f, 'stop-check'), 'unloaded restored')

    def test_rev19_shipit_unloaded_rc113_full_cycle_window_facts_and_rollback(self):
        """Lesson 7: unloaded rc 113 works end-to-end across stop, snapshot, stage, swap, launch,
        smoke (new & old), quit-gate (new & old), window-facts (Row 1/2a/3/4), and rollback."""
        f = self.f
        ls = f.root / 'launchctl-shipit.txt'
        lrc = f.root / 'launchctl-shipit.rc'
        lerr = f.root / 'launchctl-shipit.err'
        st = f.home / 'Library/Caches/sh.paseo.desktop.ShipIt/ShipItState.plist'
        upd = f.home / 'Library/Caches/sh.paseo.desktop.ShipIt/update.rev19'
        ls.unlink()  # simulate rebooted Mac where launchctl print returns rc 113

        # Full forward cycle with unloaded ShipIt
        self.ok(self.apply('stop'), 'stop')
        self.ok(self.apply('snapshot'), 'snapshot')
        self.ok(self.apply('stage'), 'stage')
        self.ok(self.apply('swap'), 'swap')
        self.ok(self.apply('launch'), 'launch')
        base = json.loads((self.run_dir / 'launch-baseline.json').read_text())['epoch']
        f.healthy(base)
        out_s = self.ok(run(f, *self.smoke_args()), 'smoke new with unloaded ShipIt')
        self.assertIn('SMOKE PASS', out_s)

        # smoke --target new still fails closed on rc 1 or state drift while unloaded
        lrc.write_text('1'); lerr.write_text('err\n')
        rc, out_s1 = run(f, *self.smoke_args())
        self.assertEqual(rc, 1, out_s1); self.assertIn('1e ShipIt', out_s1)
        lrc.unlink(); lerr.unlink()

        # Offline quit-gate + window-facts with unloaded ShipIt
        f.set_net(offline=True)
        self.ok(run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--phase', 'before', operator=True), 'qg before')
        self.row(run(f, 'window-facts', '--run-dir', str(self.run_dir), '--window', 'new'), '2a')
        f.healthy(base, gui=False)
        self.ok(run(f, 'quit-gate', '--run-dir', str(self.run_dir), '--phase', 'after', operator=True), 'qg after')
        self.row(run(f, 'window-facts', '--run-dir', str(self.run_dir), '--window', 'new'), 1)

        # window-facts negative matrix while unloaded:
        # (a) state drift -> Row 4 (doubt)
        st.write_bytes(b'drift')
        self.row(run(f, 'window-facts', '--run-dir', str(self.run_dir), '--window', 'new'), 4)
        st.write_bytes(f.state_bytes)
        # (b) update.* dir -> Row 3 (install)
        upd.mkdir()
        self.row(run(f, 'window-facts', '--run-dir', str(self.run_dir), '--window', 'new'), 3)
        upd.rmdir()
        # (c) non-113 launchctl error -> Row 4 (doubt: launchctl print failed)
        lrc.write_text('1'); lerr.write_text('boom\n')
        out_wf4 = self.row(run(f, 'window-facts', '--run-dir', str(self.run_dir), '--window', 'new'), 4)
        self.assertIn('launchctl print of the ShipIt job failed', out_wf4)
        lrc.unlink(); lerr.unlink()

        # Rollback + smoke --target old with unloaded ShipIt
        f.set_procs([]); (f.root / 'lsof.txt').write_text('')
        self.ok(self.apply('rollback'), 'rollback with unloaded ShipIt')
        base_old = json.loads((self.run_dir / 'launch-baseline-old.json').read_text())['epoch']
        f.healthy(base_old)
        out_old = self.ok(run(f, 'smoke', '--run-dir', str(self.run_dir), '--target', 'old', '--seconds', '2',
                              '--agents-before', str(self.run_dir / 'pre-stop-agents.json'),
                              '--agents-after', str(self.run_dir / 'pre-stop-agents.json'), '--window-seen'),
                          'smoke old with unloaded ShipIt')
        self.assertIn('SMOKE PASS', out_old)

        # smoke --target old fails closed on rc 1, wrong stderr on rc 113, or state drift
        for label, setup, teardown in (
            ('rc 1', lambda: (lrc.write_text('1'), lerr.write_text('err\n')), lambda: (lrc.unlink(), lerr.unlink())),
            ('rc 113 bad stderr', lambda: (lrc.write_text('113'), lerr.write_text('Invalid\n')), lambda: (lrc.unlink(), lerr.unlink())),
            ('state drift', lambda: st.write_bytes(b'drift'), lambda: st.write_bytes(f.state_bytes)),
            ('staged update', lambda: upd.mkdir(), lambda: upd.rmdir()),
        ):
            setup()
            rc, out_f = run(f, 'smoke', '--run-dir', str(self.run_dir), '--target', 'old', '--seconds', '2',
                            '--agents-before', str(self.run_dir / 'pre-stop-agents.json'),
                            '--agents-after', str(self.run_dir / 'pre-stop-agents.json'), '--window-seen')
            teardown()
            self.assertEqual(rc, 1, f'{label}: {out_f}')
            self.assertIn('1e ShipIt armed', out_f, label)

    def test_guided_shell_matches_runbook_and_quits_only_manually(self):
        wrapper = HERE / 'mac-offline.sh'
        self.assertEqual(subprocess.run(['/bin/sh', '-n', str(wrapper)], check=False).returncode, 0)
        script = wrapper.read_text()
        self.assertLess(script.index('quiet-check'), script.index('--phase before --retry-network'))
        self.assertLess(script.index('--phase before --retry-network'), script.index('AFTER MANUAL QUIT'))
        self.assertLess(script.index('AFTER MANUAL QUIT'), script.index('--phase after'))
        self.assertNotIn('osascript', script)
        self.assertIn('/bin/sh "$KIT/mac-offline.sh" "$HOST_NAME" "$RUN"', cs.RUNBOOK.read_text())

    def test_current_runbook_writes_signing_and_offline_rules(self):
        rb = cs.RUNBOOK.read_text()
        self.assertIn('Fork 15', rb.splitlines()[0])
        self.assertIn('Apple Development', rb)
        self.assertIn('7C:DC:6E:2F:47:D3:B6:C1:29:9A:44:E2:4F:33:29:BA:68:35:9E:28:95:84:02:BF:06:13:D4:9D:8E:DB:21:50', rb)
        self.assertIn('com.apple.quarantine', rb)
        self.assertIn('installUpdateOnQuit', rb)
        self.assertIn('Option 1', rb)
        self.assertIn('disable-app-updates', rb)
        self.assertNotIn('install-drafts-rev', rb)
        self.assertEqual(rb.count('CS readiness --run-dir "$RUN" --target'), 2)
        self.assertEqual(rb.count('CS readiness-capture --run-dir "$RUN" --target'), 2)
        self.assertEqual(cs.READY_HELPER_SHA256, cs.sha_file(HERE / 'mac_wait_ready.py'))

    def test_rev26_real_staged_zip_matches_every_pinned_hash(self):
        """Rev 26 permanent guard: verify ZIP_REAL on disk matches EXPECT_REAL zip_sha, zip_size, and app.asar SHA."""
        if cs.EXPECT_REAL['zip_sha'] is None:
            self.skipTest('qualified artifact pins are unset')
        self.assertTrue(cs.ZIP_REAL.is_file(), f'Staged ZIP missing: {cs.ZIP_REAL}')
        self.assertEqual(cs.ZIP_REAL.stat().st_size, cs.EXPECT_REAL['zip_size'])
        self.assertEqual(cs.sha_file(cs.ZIP_REAL), cs.EXPECT_REAL['zip_sha'])
        with zipfile.ZipFile(cs.ZIP_REAL) as zf:
            asar_sha = hashlib.sha256(zf.read('Paseo.app/Contents/Resources/app.asar')).hexdigest()
            marker = zf.getinfo('Paseo.app/Contents/Resources/disable-app-updates')
            self.assertTrue(stat.S_ISREG(marker.external_attr >> 16))
            self.assertFalse(any(pathlib.PurePosixPath(entry).name == 'app-update.yml' for entry in zf.namelist()))
        self.assertEqual(asar_sha, cs.EXPECT_REAL['new_asar_sha'])
        self.assertEqual(cs.zip_entry_problems(cs.ZIP_REAL), [])

    def test_smoke_refuses_incomplete_empty_or_missing_agent_listings(self):
        good = self.f.tmp / 'present.json'
        good.write_text('[{"id":"present"}]')
        for args in (('--agents-before', str(good)),
                     ('--agents-before', '', '--agents-after', str(good)),
                     ('--agents-before', str(good), '--agents-after', str(self.f.tmp / 'missing.json'))):
            rc, out = run(self.f, 'smoke', '--run-dir', str(self.run_dir), *args)
            self.assertEqual(rc, 2, out)

    def test_agent_listing_labels_do_not_count_as_present_agents(self):
        self.launched()
        before = self.f.tmp / 'before.json'
        after = self.f.tmp / 'after.json'
        before.write_text('[{"id":"11111111-1111-1111-1111-111111111111"}]')
        after.write_text('[{"id":"22222222-2222-2222-2222-222222222222","labels":{"paseo.parent-agent-id":"11111111-1111-1111-1111-111111111111"}}]')
        rc, out = run(self.f, 'smoke', '--run-dir', str(self.run_dir), '--seconds', '0',
                      '--agents-before', str(before), '--agents-after', str(after), '--window-seen')
        self.assertEqual(rc, 1, out)
        self.assertIn('1c agent ids', out.split('ROLLBACK TRIGGER')[1])

    def test_case_two_requires_a_recorded_lead_ruling(self):
        hint = cs.ABORT_HINT_WITH_SNAP
        self.assertIn('Do not start anything yet', hint)
        self.assertIn('Have the lead review', hint)
        self.assertIn('$RUN/lead-ruling-<utc>.txt', hint)
        self.assertLess(hint.index('Only after that ruling'), hint.index('daemon start --home'))

    def test_applies_fail_on_unavailable_or_old_sudo_ask_without_approval(self):
        self.f.set_procs([])
        self.record_stopped()
        def missing(ctx):
            ctx.fake_sudo_ask_exists = False
        rc, out = self.apply('snapshot', hook=missing)
        self.assertEqual(rc, 3, out)
        self.assertIn('sudo-ask unavailable', out)
        def old(ctx):
            ctx.fake_approver = lambda argv, env, timeout: subprocess.CompletedProcess(argv, 64, '', '')
        rc, out = self.apply('snapshot', hook=old)
        self.assertEqual(rc, 3, out)
        self.assertIn('helper rejected the command (rc=64)', out)
        self.assertFalse((self.run_dir / 'snapshot').exists())
        attempts = (self.run_dir / 'approvals.jsonl').read_text()
        self.assertIn('refused', attempts)
        self.assertNotIn('"approved"', attempts)

    def test_quiet_gate_rejects_activity_stale_and_wrong_host(self):
        self._run_dir()
        helper = cs.quiet_helper()
        ctx = cs.Ctx.for_test(self.f.root)
        host = ctx.expect['host_server_id_sha256']
        seed_quiescence(self.run_dir, host, record=False)
        empty = subprocess.CompletedProcess([], 0, '[]', '')
        active = subprocess.CompletedProcess([], 0, '[{"id": "agent", "status": "running"}]', '')
        with self.assertRaisesRegex(helper.QuietGateError, 'incomplete'):
            helper.check_live(self.run_dir, host, active, mac=True)
        background = subprocess.CompletedProcess(
            [], 0, '[{"id": "worker", "status": "closed", "backgroundWork": {"count": 1}}]', ''
        )
        with self.assertRaisesRegex(helper.QuietGateError, 'incomplete'):
            helper.check_live(self.run_dir, host, background, mac=True)
        background.stdout = '[{"id": "worker", "status": "closed", "backgroundWork": {"count": 1, "runningCount": 0}}]'
        self.assertEqual(helper.check_live(self.run_dir, host, background, mac=True)['readout']['active'], [])
        with self.assertRaisesRegex(helper.QuietGateError, 'authorization'):
            helper.check_live(self.run_dir, 'another-host', empty, mac=True)
        quiet_path = self.run_dir / 'quiet/latest.json'
        old = time.time() - helper.MAX_AGE - 5
        os.utime(quiet_path, (old, old))
        with self.assertRaisesRegex(helper.QuietGateError, 'stale'):
            helper.check_live(self.run_dir, host, empty, mac=True)

    def test_quiet_gate_requires_broadcast_and_a_fresh_live_listing(self):
        self._run_dir()
        host = cs.Ctx.for_test(self.f.root).expect['host_server_id_sha256']
        seed_quiescence(self.run_dir, host, record=False)
        def empty(ctx):
            def cli(argv, timeout):
                self.assertEqual(argv, ['ls', '-g', '--json', '--background', '--home', str(ctx.paseo_home)])
                return subprocess.CompletedProcess(argv, 0, '[]', '')
            ctx.fake_paseo_cli = cli
        call = ('--run-dir', str(self.run_dir))
        self.ok(run(self.f, 'quiet-gate', *call, operator=True, approved=True, hook=empty, seed=False))
        self.ok(run(self.f, 'quiet-check', *call, operator=True, hook=empty, seed=False))
        quiet = self.run_dir / 'quiet/latest.json'
        body = json.loads(quiet.read_text())
        body['kind'] = 'progress'
        private_write(quiet, body)
        rc, out = run(self.f, 'quiet-check', *call, operator=True, hook=empty, seed=False)
        self.assertEqual(rc, 2, out)
        self.assertIn('report changed', out)

    def test_linux_quiet_recheck_lists_background_agents_and_reports_override(self):
        self._run_dir()
        helper = cs.quiet_helper()
        home = self.f.tmp / 'linux-paseo-home'
        home.mkdir()
        (home / 'server-id').write_text('srv_test_linux')
        host = cs.sha_file(home / 'server-id')
        seed_quiescence(self.run_dir, host, record=False)
        message_id = '3de767a5-3e8b-40c5-8e65-393f76a8bd32'
        private_write(self.run_dir / 'operator-proceed.json', {
            'host_server_id_sha256': host, 'phase': 'quiet', 'operator': 'djbclark',
            'message_id': message_id, 'authorization': 'Proceed with the one test agent.',
            'utc': cs.utcnow(),
        })
        args = ['fork10_quiet_gate.py', '--run-dir', str(self.run_dir),
                '--paseo-home', str(home), '--paseo-cli', '/test/paseo']
        expected_cli = ['/test/paseo', 'ls', '-g', '--json', '--background', '--home', str(home)]
        active = subprocess.CompletedProcess(
            expected_cli, 0, '[{"id":"worker","status":"closed","backgroundWork":{"count":1}}]', ''
        )
        with mock.patch.object(helper.subprocess, 'run', return_value=active) as cli:
            with mock.patch.object(sys, 'argv', args), contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(helper.main(), 1)
                self.assertIn('quiescence or notice coverage is incomplete', err.getvalue())
            approved_args = args + ['--operator-message-id', message_id]
            with mock.patch.object(sys, 'argv', approved_args), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(helper.main(), 0)
            with mock.patch.object(sys, 'argv', approved_args + ['--check']), contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(helper.main(), 0)
                self.assertIn(f'QUIET OVERRIDE, operator message {message_id}: 1 live active', out.getvalue())
                self.assertNotIn('QUIET PASS', out.getvalue())
            self.assertEqual([call.args[0] for call in cli.call_args_list], [expected_cli] * 3)

    def test_quiet_override_needs_two_live_approvals_and_is_visible_in_stop(self):
        self._run_dir()
        ctx = cs.Ctx.for_test(self.f.root)
        host = ctx.expect['host_server_id_sha256']
        seed_quiescence(self.run_dir, host, record=False)
        private_write(self.run_dir / 'operator-proceed.json', {
            'host_server_id_sha256': host, 'phase': 'quiet', 'operator': 'djbclark',
            'authorization': 'Allow the single test agent interruption.', 'utc': cs.utcnow(),
        })
        prompts = []
        allow_override = False

        def fixture(c):
            def cli(argv, timeout):
                if argv[:3] == ['ls', '-g', '--json']:
                    return subprocess.CompletedProcess(argv, 0, '[{"id":"worker","status":"running"}]', '')
                if argv[:2] == ['daemon', 'stop']:
                    self.f.set_procs([])
                    (self.f.root / 'lsof.txt').write_text('')
                    return subprocess.CompletedProcess(argv, 0, '', '')
                return subprocess.CompletedProcess(argv, 0, '[{"id":"worker"}]', '')

            def approve(argv, env, timeout):
                prompt = argv[-1]
                prompts.append(prompt)
                refuse = 'quiet-override' in prompt and not allow_override
                return subprocess.CompletedProcess(argv, int(refuse), '', '')

            c.fake_paseo_cli = cli
            c.fake_approver = approve

        call = ('--run-dir', str(self.run_dir))
        rc, out = run(self.f, 'quiet-gate', *call, operator=True, hook=fixture, seed=False)
        self.assertEqual(rc, 2, out)
        self.assertEqual(prompts, [])
        rc, out = run(self.f, 'quiet-gate', *call, '--override', operator=True, hook=fixture, seed=False)
        self.assertEqual(rc, 3, out)
        self.assertFalse((self.run_dir / 'quiet-gate.json').exists())
        allow_override = True
        gate = self.ok(run(self.f, 'quiet-gate', *call, '--override', operator=True, hook=fixture, seed=False))
        self.assertIn('QUIESCENCE OVERRIDE: 1 live active', gate)
        self.assertNotIn('QUIET PASS', gate)
        check = self.ok(run(self.f, 'quiet-check', *call, operator=True, hook=fixture, seed=False))
        self.assertIn('QUIESCENCE OVERRIDE: 1 live active', check)
        self.assertNotIn('QUIET PASS', check)
        self.assertTrue(any('quiet-console' in prompt for prompt in prompts))
        self.assertTrue(any('quiet-override' in prompt for prompt in prompts))
        self.ok(run(self.f, 'stop', *call, '--apply', operator=True, hook=fixture, seed=False))
        self.assertIn('QUIESCENCE OVERRIDE: 1 live active', prompts[-1])

    def test_expired_receipt_stays_valid_offline_with_fresh_live_evidence(self):
        self._run_dir()
        host = cs.Ctx.for_test(self.f.root).expect['host_server_id_sha256']
        seed_quiescence(self.run_dir, host)
        helper = cs.quiet_helper()
        old = time.time() - helper.MAX_AGE - 5
        for relative in ('quiet-gate.json', 'quiet/latest.json', 'broadcast/latest.json', 'operator-console.json'):
            os.utime(self.run_dir / relative, (old, old))

        def empty(ctx):
            original = ctx.run_paseo_cli
            ctx.run_paseo_cli = lambda argv, timeout=60: (
                subprocess.CompletedProcess(argv, 0, '[]', '')
                if argv[:3] == ['ls', '-g', '--json'] else original(argv, timeout)
            )

        call = ('--run-dir', str(self.run_dir))
        rc, out = run(self.f, 'quiet-check', *call, operator=True, hook=empty, seed=False)
        self.assertEqual(rc, 2, out)
        self.assertIn('stale', out)
        self.f.set_net(offline=True)
        self.f.set_procs(self.f.gui_vendor_procs())
        self.ok(run(self.f, 'quit-gate', *call, '--target', 'old', '--phase', 'before',
                    operator=True, hook=empty, seed=False))

    def test_quiet_receipt_requires_bound_console_audit(self):
        self._run_dir()
        host = cs.Ctx.for_test(self.f.root).expect['host_server_id_sha256']
        seed_quiescence(self.run_dir, host)
        (self.run_dir / 'approvals.jsonl').unlink()
        rc, out = run(self.f, 'quiet-check', '--run-dir', str(self.run_dir),
                      operator=True, seed=False)
        self.assertEqual(rc, 2, out)
        self.assertIn('approvals.jsonl', out)

    def test_stop_with_no_quiet_receipt_never_requests_approval(self):
        self._run_dir()
        calls = []
        def hook(ctx):
            ctx.fake_approver = lambda *args: calls.append(args)
        rc, out = run(self.f, 'stop', '--run-dir', str(self.run_dir), '--apply',
                      operator=True, hook=hook, seed=False)
        self.assertEqual(rc, 2, out)
        self.assertIn('quiescence gate failed', out)
        self.assertEqual(calls, [])

    def test_real_mode_main_enforces_host_identity_and_smoke_seconds(self):
        ctx = cs.Ctx.for_test(self.f.root)
        ctx.test = False
        identity = ctx.paseo_home / 'server-id'
        identity.write_text('expected-host')
        ctx.expect['host_server_id_sha256'] = sha(b'expected-host')
        args = ['smoke', '--run-dir', str(self.run_dir), '--seconds', '1']
        with mock.patch.object(cs, 'cmd_smoke', return_value=0) as smoke:
            self.assertEqual(cs.main(args, _ctx=ctx), 0)
            self.assertEqual(smoke.call_args[0][1].seconds, 30)
            identity.write_text('different-host')
            self.assertEqual(cs.main(args, _ctx=ctx), 2)
            self.assertEqual(smoke.call_count, 1)

    def test_pinned_host_rejects_another_identity_and_recovers_stopped_snapshot(self):
        ctx = cs.Ctx.for_test(self.f.root)
        identity = ctx.paseo_home / 'server-id'
        identity.write_text('other-host')
        ctx.expect['host_server_id_sha256'] = sha(b'pinned-host')
        args = types.SimpleNamespace(cmd='swap', run=self.run_dir)
        with self.assertRaisesRegex(cs.Refused, 'host server-ID pin'):
            cs.require_pinned_host(ctx, args)
        identity.write_text('pinned-host')
        cs.require_pinned_host(ctx, args)
        identity.unlink()
        saved = self.run_dir / 'snapshot/paseo-home/server-id'
        saved.parent.mkdir(parents=True)
        saved.write_text('pinned-host')
        (self.run_dir / 'rollback-state.json').write_text('{"ts":"test"}')
        args.cmd = 'rollback'
        cs.require_pinned_host(ctx, args)

    def test_smoke_needs_visible_window_and_live_agent_continuity(self):
        self.launched()
        args = self.smoke_args()
        rc, out = run(self.f, *(arg for arg in args if arg != '--window-seen'))
        self.assertEqual(rc, 2, out)
        self.assertIn('NOT COMPLETE', out)
        def other_agents(ctx):
            ctx.fake_paseo_cli = lambda args, timeout: subprocess.CompletedProcess(
                args, 0, '[{"id":"other-agent"}]', ''
            )
        rc, out = run(self.f, *args, hook=other_agents)
        self.assertEqual(rc, 1, out)
        self.assertIn('1c agent ids', out.split('ROLLBACK TRIGGER')[1])

    def test_real_mode_smoke_short_circuits_before_daemon_probe_on_readiness_failure(self):
        self.launched()
        args = self.smoke_args()
        ctx = cs.Ctx.for_test(self.f.root)
        ctx.test = False
        (ctx.paseo_home / 'server-id').write_text('this-mac')
        ctx.expect['host_server_id_sha256'] = cs.sha_file(ctx.paseo_home / 'server-id')
        with contextlib.redirect_stdout(io.StringIO()) as out, \
                mock.patch.object(cs, 'check_readiness', side_effect=cs.Stop('readiness failed')) as wait:
            self.assertEqual(cs.main(args, _ctx=ctx), 1)
        self.assertEqual(wait.call_count, 1)
        self.assertEqual(ctx.cli_calls, [])
        self.assertFalse((self.run_dir / 'smoke-new-first.json').exists())
        self.assertIn('readiness failed', out.getvalue())

    def test_real_mode_smoke_allows_one_retry_for_an_unavailable_listing(self):
        self.launched()
        args = self.smoke_args()
        ctx = cs.Ctx.for_test(self.f.root)
        ctx.test = False
        (ctx.paseo_home / 'server-id').write_text('this-mac')
        ctx.expect['host_server_id_sha256'] = cs.sha_file(ctx.paseo_home / 'server-id')
        ready = self.ready_processes(ctx)
        def unavailable(argv, timeout):
            self.assertEqual(argv[0], 'ls')
            return subprocess.CompletedProcess(argv, 1, '', 'unavailable')
        ctx.fake_paseo_cli = unavailable
        with contextlib.redirect_stdout(io.StringIO()) as first, mock.patch.object(cs, 'check_readiness', return_value=ready):
            self.assertEqual(cs.main((*args, '--retry'), _ctx=ctx), 2)
            self.assertEqual(cs.main(args, _ctx=ctx), 1)
            self.assertIn('SMOKE RETRY AVAILABLE', first.getvalue())
            self.assertNotIn('ROLLBACK TRIGGER', first.getvalue())
            self.assertEqual(cs.main(args, _ctx=ctx), 2)
        ctx.fake_paseo_cli = None
        with contextlib.redirect_stdout(io.StringIO()) as second, mock.patch.object(cs, 'check_readiness', return_value=ready):
            self.assertEqual(cs.main((*args, '--retry'), _ctx=ctx), 0, second.getvalue())
            self.assertEqual(cs.main((*args, '--retry'), _ctx=ctx), 2)

    @staticmethod
    def ready_processes(ctx):
        procs = ctx.ps()
        sup = next(p for p in procs if p['cmd'].rstrip() == cs.SUPERVISOR_TITLE)
        worker = next(p for p in procs if p['cmd'].rstrip() == cs.DAEMON_TITLE)
        return {'supervisor_pid': sup['pid'], 'supervisor_start_epoch': cs.start_epoch(sup),
                'worker_pid': worker['pid'], 'worker_start_epoch': cs.start_epoch(worker)}

    def test_real_mode_smoke_tolerates_torn_heartbeat_with_same_processes(self):
        self.launched()
        args = self.smoke_args()
        ctx = cs.Ctx.for_test(self.f.root)
        ctx.test = False
        (ctx.paseo_home / 'server-id').write_text('this-mac')
        ctx.expect['host_server_id_sha256'] = cs.sha_file(ctx.paseo_home / 'server-id')
        ready = self.ready_processes(ctx)
        good = cs.read_pidfile(ctx)
        polls = iter([good] + [{'pid': None, 'unreadable': True}] * 20)
        with contextlib.redirect_stdout(io.StringIO()) as report, \
                mock.patch.object(cs, 'check_readiness', return_value=ready), \
                mock.patch.object(cs, 'read_pidfile', side_effect=lambda _: next(polls, good)):
            self.assertEqual(cs.main(args, _ctx=ctx), 0, report.getvalue())

    def test_smoke_torn_heartbeat_cannot_hide_a_replaced_worker(self):
        base = self.launched()
        args = self.smoke_args()
        ctx = cs.Ctx.for_test(self.f.root)
        ctx.test = False
        (ctx.paseo_home / 'server-id').write_text('this-mac')
        ctx.expect['host_server_id_sha256'] = cs.sha_file(ctx.paseo_home / 'server-id')
        ready = self.ready_processes(ctx)
        self.f.set_procs(self.f.new_procs(base, daemon=5102))
        with contextlib.redirect_stdout(io.StringIO()) as report, \
                mock.patch.object(cs, 'check_readiness', return_value=ready), \
                mock.patch.object(cs, 'read_pidfile', return_value={'pid': None, 'unreadable': True}):
            self.assertEqual(cs.main(args, _ctx=ctx), 1)
        self.assertIn('verified supervisor or worker changed during smoke', report.getvalue())
        self.assertEqual(ctx.cli_calls, [])

    def test_rollback_quit_refuses_padded_daemon_titles_without_listener(self):
        self.launched()
        self.f.set_net(offline=True)
        (self.f.root / 'lsof.txt').write_text('')
        ps_output = (self.f.root / 'ps.txt').read_text()
        self.assertIn('Paseo Supervisor    \n', ps_output)
        self.assertIn('Paseo Daemon    \n', ps_output)
        rc, out = run(self.f, 'quit-gate', '--run-dir', str(self.run_dir),
                      '--target', 'new', '--phase', 'before', operator=True, seed=False)
        self.assertEqual(rc, 2, out)
        self.assertIn('processes are still running without a listener', out)
        self.assertNotIn('recovering without a live quiescence listing', out)
        self.assertFalse((self.run_dir / 'quit-gate-before.json').exists())

    def test_real_mode_smoke_wrong_fork_identity_requires_rollback(self):
        self.launched()
        args = self.smoke_args()
        ctx = cs.Ctx.for_test(self.f.root)
        ctx.test = False
        (ctx.paseo_home / 'server-id').write_text('this-mac')
        ctx.expect['host_server_id_sha256'] = cs.sha_file(ctx.paseo_home / 'server-id')
        ctx.expect['verify_daemon_identity'] = True
        ready = self.ready_processes(ctx)
        normal_cli = ctx.run_paseo_cli
        def wrong_status(argv, timeout):
            if argv[:2] == ['daemon', 'status']:
                return subprocess.CompletedProcess(argv, 0, '{"daemonVersion":"0.19.1","forkBuild":null}', '')
            return normal_cli(argv, timeout)
        with contextlib.redirect_stdout(io.StringIO()) as report, \
                mock.patch.object(ctx, 'run_paseo_cli', side_effect=wrong_status), \
                mock.patch.object(cs, 'check_readiness', return_value=ready):
            self.assertEqual(cs.main(args, _ctx=ctx), 1)
        self.assertIn('ROLLBACK TRIGGER', report.getvalue())
        self.assertNotIn('SMOKE RETRY AVAILABLE', report.getvalue())

    def test_vendor_pin_shape_cycle_and_offline_rollback(self):
        f = self.f = Fake(vendor=True)
        self.addCleanup(shutil.rmtree, f.tmp, ignore_errors=True)
        self.run_dir = f.run_dir
        f.set_net(offline=True)
        self._run_dir()
        f.set_procs(f.daemon_procs() + f.gui_vendor_procs())
        before = ('quit-gate', '--run-dir', str(self.run_dir), '--phase', 'before')
        after = ('quit-gate', '--run-dir', str(self.run_dir), '--phase', 'after')
        self.ok(run(f, *before, '--target', 'old', operator=True))
        f.set_procs(f.daemon_procs())
        self.ok(run(f, *after, '--target', 'old', operator=True))
        frozen = f.pending_bytes
        base = self.launched()
        self.assertIn('SMOKE PASS', self.ok(run(f, *self.smoke_args())))
        marker = f.app / 'Contents/Resources/disable-app-updates'
        marker.unlink()
        rc, out = run(f, *self.smoke_args())
        self.assertEqual(rc, 1, out)
        self.assertIn('1a updater disabled', out.split('ROLLBACK TRIGGER')[1])
        marker.touch()
        failures = [
            subprocess.CompletedProcess([], 0, 'invalid', ''),
            subprocess.CompletedProcess([], 0, '[]', ''),
            subprocess.CompletedProcess([], 15, 'unavailable', ''),
            subprocess.CompletedProcess([], 0, '{"daemonVersion":"0.19.2"}', ''),
            subprocess.CompletedProcess([], 0, '{"daemonVersion":"0.19.1","forkBuild":"djbclark fork 11"}', ''),
            subprocess.TimeoutExpired(['daemon', 'status'], 20),
        ]
        for invalid in failures:
            def cli(args, timeout):
                if isinstance(invalid, Exception):
                    raise invalid
                return invalid
            rc, out = run(f, *self.smoke_args(), hook=lambda ctx: setattr(ctx, 'fake_paseo_cli', cli))
            self.assertEqual(rc, 1, out)
            self.assertIn('1a daemon identity', out.split('ROLLBACK TRIGGER')[1])
        f.healthy(base)
        self.ok(run(f, *before, operator=True))
        f.set_procs([])
        (f.root / 'lsof.txt').write_text('')
        self.ok(run(f, *after, operator=True))
        self.ok(self.apply('rollback'))
        self.assertTrue((f.app / 'Contents/Resources/app-update.yml').is_file())
        f.set_net(offline=False)
        self.assertEqual(self.apply('launch-old')[0], 1)
        self.assertFalse((self.run_dir / 'launch-old.done.json').exists())
        f.set_net(offline=True)
        self.ok(self.apply('launch-old'))
        old_base = json.loads((self.run_dir / 'launch-baseline-old.json').read_text())['epoch']
        f.healthy(old_base)
        self.assertIn('SMOKE PASS', self.ok(run(f, *self.smoke_args(), '--target', 'old')))
        self.ok(run(f, *before, '--target', 'old', operator=True))
        f.set_procs([])
        (f.root / 'lsof.txt').write_text('')
        self.ok(run(f, *after, '--target', 'old', operator=True))
        self.assertEqual((f.home / 'Library/Caches/@getpaseodesktop-updater/pending' / cs.PENDING_NAME).read_bytes(), frozen)

    def test_swap_rechecks_staged_manifest_after_approval(self):
        f = self.f
        f.set_procs([])
        self.record_stopped()
        self.ok(self.apply('snapshot'))
        self.ok(self.apply('stage'))
        live = cs.manifest(f.app)
        def mutate(ctx):
            def approve(argv, env, timeout):
                (self.run_dir / 'stage/Paseo.app/Contents/Resources/app.asar').write_bytes(b'changed')
                return subprocess.CompletedProcess(argv, 0, '', '')
            ctx.fake_approver = approve
        rc, out = self.apply('swap', hook=mutate)
        self.assertEqual(rc, 1, out)
        self.assertIn('no swap occurred', out)
        self.assertEqual(cs.manifest(f.app), live)

    def test_bigmac_forward_admission_gate_blocks_stale_revoked_and_allows_rollback(self):
        import mac_canary_receipt as mcr
        f = self.f
        f.set_procs([])
        self.record_stopped()
        repo = f.tmp / 'admit-repo'
        (repo / '.ade').mkdir(parents=True)
        (repo / 'docs/rollout').mkdir(parents=True)
        (repo / 'scripts/rollout').mkdir(parents=True)
        (repo / '.ade/rollout.toml').write_text('schema = 1\n')
        (repo / 'docs/rollout/RUNBOOK.md').write_text('# rb\n')
        (repo / 'docs/rollout/lessons.md').write_text('# l\n')
        (repo / 'scripts/rollout/cs.sh').write_text('#!/bin/sh\n')
        (repo / 'scripts/rollout/x.py').write_text('x = 1\n')
        ctrl = f.tmp / 'ctrl'
        ctrl.mkdir(mode=0o700)
        km = ctrl / 'kit-manifest.json'
        kit_sha = mcr.build_kit_manifest(repo_root=repo, out_path=km)['kit_manifest_sha256']
        now = datetime.datetime(2026, 12, 11, 14, 30, 0, tzinfo=datetime.timezone.utc)
        rid = 'paseo-v0.21.1-fork13-test'
        ev = f.tmp / 'ev'; ev.mkdir()
        mrun = str(f.tmp / 'mrun'); morun = str(f.tmp / 'morun')
        mhome_dir = f.tmp / 'mac-home'; mhome_dir.mkdir()
        (mhome_dir / 'paseo.pid').write_text(json.dumps({'pid': 303, 'serverId': 'srv_Tx7RCZhoP1fs'}))
        mhome = str(mhome_dir)
        app_dir = f.tmp / 'FakePaseo.app'
        res_dir = app_dir / 'Contents' / 'Resources'
        res_dir.mkdir(parents=True)
        asar_file = res_dir / 'app.asar'; asar_file.write_bytes(b'fake-asar-bytes')
        (res_dir / 'disable-app-updates').write_text('disabled\n')
        zip_file = f.tmp / 'FakePaseo.zip'; zip_file.write_bytes(b'fake-zip-bytes')
        log_file = f.tmp / 'main.log'; log_file.write_text('info: Paseo started\n')
        cdhash = 'c' * 40
        pins_file = ctrl / 'pins.json'
        pins = {
            'rollout_id': rid, 'source_sha': 'a' * 40, 'tree_sha': 'b' * 40,
            'release_tag': 'v0.21.1-fork13', 'new_version': '0.21.1', 'new_fork_build': 'djbclark fork 13',
            'macos_zip_sha256': hashlib.sha256(zip_file.read_bytes()).hexdigest(),
            'macos_asar_sha256': hashlib.sha256(asar_file.read_bytes()).hexdigest(),
            'macos_cdhash': cdhash, 'macos_team_id': 'XWZC8G497C',
            'macos_cert_sha256': '7cdc6e2f47d3b6c1299a44e24f3329ba68359e28958402bf0613d49d8edb2150',
            'kit_manifest_sha256': kit_sha,
            'expected_canary_run_dir': mrun,
        }
        pins_file.write_text(json.dumps(pins))
        cs_file = ctrl / 'control_state.json'
        mcr.write_control_state(
            control_state_path=cs_file, pins_file=pins_file,
            admitted_hosts=['bigmac'], offline_handoff_approved_hosts=['bigmac'],
            expected_canary_run_dir=mrun, now=now,
        )
        (ev / 'bi.json').write_text(json.dumps({
            'observed_at': '2026-12-11T14:00:00Z', 'server_id': 'srv_Tx7RCZhoP1fs',
            'paseo_home': mhome, 'supervisor_pid': 101,
        }))
        (ev / 'r.json').write_text(json.dumps({
            'ok': True, 'observed_at': '2026-12-11T14:02:00Z', 'server_id': 'srv_Tx7RCZhoP1fs',
            'paseo_home': mhome, 'restarts': 0,
            'before_supervisor': {'pid': 101, 'start_time': 1700000000},
            'after_supervisor': {'pid': 202, 'start_time': 1700000100, 'worker_pid': 203},
        }))
        (ev / 'ai.json').write_text(json.dumps({
            'ok': True, 'match': True, 'observed_at': '2026-12-11T14:03:00Z',
            'server_id': 'srv_Tx7RCZhoP1fs', 'paseo_home': mhome, 'supervisor_pid': 202, 'differences': [],
        }))
        (ev / 'p.json').write_text(json.dumps({
            'ok': True, 'status': 'PASS', 'observed_at': '2026-12-11T14:04:00Z', 'host': 'mac',
            'server_id': 'srv_Tx7RCZhoP1fs', 'paseo_home': mhome, 'supervisor_pid': 202,
            'plugins': [{'id': 'vitals', 'outcome': 'current', 'version': '1.3.1'}],
        }))
        (ev / 'smoke.log').write_text('SMOKE PASS\n')
        mcr.record_smoke_receipt(
            host='mac', run_dir=mrun, paseo_home=mhome, readiness_after=ev / 'r.json',
            smoke_log=ev / 'smoke.log', pins_file=pins_file, out_path=ev / 's.json',
            now=datetime.datetime(2026, 12, 11, 14, 5, 0, tzinfo=datetime.timezone.utc),
        )
        (ev / 'pq.json').write_text(json.dumps({
            'observed_at': '2026-12-11T14:06:00Z', 'server_id': 'srv_Tx7RCZhoP1fs',
            'paseo_home': mhome, 'supervisor': {'pid': 202, 'started': 1700000100},
        }))
        (ev / 'pqr.json').write_text(json.dumps({
            'ok': True, 'observed_at': '2026-12-11T14:08:00Z', 'server_id': 'srv_Tx7RCZhoP1fs',
            'paseo_home': mhome, 'restarts': 0,
            'before_supervisor': {'pid': 202, 'start_time': 1700000100},
            'after_supervisor': {'pid': 303, 'start_time': 1700000500, 'worker_pid': 304},
        }))
        mcr.inspect_updater_bundle(
            host='mac', app_path=app_dir, zip_path=zip_file, paseo_home=mhome_dir,
            run_dir=morun, log_file=log_file, out_path=ev / 'ue.json',
            codesign_fn=lambda _p: f'CDHash={cdhash}\nTeamIdentifier=XWZC8G497C\n',
            cert_sha256_fn=lambda _p: '7cdc6e2f47d3b6c1299a44e24f3329ba68359e28958402bf0613d49d8edb2150',
            now=datetime.datetime(2026, 12, 11, 14, 8, 30, tzinfo=datetime.timezone.utc),
        )
        mcr.record_online_quit_receipt(
            host='mac', run_dir=mrun, online_run_dir=morun, paseo_home=mhome,
            pre_quit_capture=ev / 'pq.json', post_quit_readiness=ev / 'pqr.json',
            updater_evidence=ev / 'ue.json', pins_file=pins_file, out_path=ev / 'oq.json',
            now=datetime.datetime(2026, 12, 11, 14, 9, 0, tzinfo=datetime.timezone.utc),
        )
        rec_file = ctrl / 'mac-canary-pass.json'
        mcr.produce_receipt(
            rollout_id=rid, run_dir=mrun, pins_file=pins_file,
            before_identity=ev / 'bi.json', readiness_after=ev / 'r.json',
            after_identity=ev / 'ai.json', plugin_inventory=ev / 'p.json',
            smoke_receipt=ev / 's.json', pre_quit_capture=ev / 'pq.json',
            post_quit_readiness=ev / 'pqr.json', online_quit_receipt=ev / 'oq.json',
            out_path=rec_file, now=now,
        )
        ctrl_env = {
            'PASEO_ROLLOUT_CONTROL_STATE': str(cs_file),
            'PASEO_ROLLOUT_CANARY_RECEIPT': str(rec_file),
            'PASEO_ROLLOUT_PINS_FILE': str(pins_file),
            'PASEO_ROLLOUT_KIT_MANIFEST': str(km),
        }

        def attach(when):
            def hook(ctx):
                ctx.enforce_admission = True
                ctx.enforce_kit_manifest = True
                ctx.admission_repo_root = repo
                ctx.admission_now = when
                ctx.environ.update(ctrl_env)
            return hook

        # 0. mac direct --apply requires valid external kit manifest (fails missing or tampered!)
        rc_mac_miss, out_mac_miss = run(
            f, '--host', 'mac', 'snapshot', '--run-dir', str(self.run_dir), '--apply', operator=True,
            hook=lambda c: setattr(c, 'enforce_kit_manifest', True),
        )
        self.assertEqual(rc_mac_miss, 2, out_mac_miss)
        self.assertIn('PASEO_ROLLOUT_KIT_MANIFEST', out_mac_miss)

        (repo / 'scripts/rollout/x.py').write_text('x = 999\n')
        rc_mac_tamp, out_mac_tamp = run(
            f, '--host', 'mac', 'snapshot', '--run-dir', str(self.run_dir), '--apply', operator=True,
            hook=attach(now),
        )
        self.assertEqual(rc_mac_tamp, 2, out_mac_tamp)
        self.assertIn('external kit manifest check failed', out_mac_tamp)
        (repo / 'scripts/rollout/x.py').write_text('x = 1\n')

        # 1. Missing env vars when enforced -> exit 2 Refused
        rc_miss, out_miss = self.apply('snapshot', hook=lambda c: setattr(c, 'enforce_admission', True))
        self.assertEqual(rc_miss, 2, out_miss)
        self.assertIn('PASEO_ROLLOUT_KIT_MANIFEST', out_miss)

        # 2. Stale control state (>15m) -> exit 2 Refused
        rc_stale, out_stale = self.apply('snapshot', hook=attach(now + datetime.timedelta(minutes=20)))
        self.assertEqual(rc_stale, 2, out_stale)
        self.assertIn('controller state is stale', out_stale)

        # 3. Valid fresh control state -> snapshot, stage, swap succeed
        for step in ('snapshot', 'stage', 'swap'):
            self.ok(self.apply(step, hook=attach(now)), step)

        # 4. Revoke control state -> forward launch --apply is Refused (exit 2);
        #    tampered kit blocks rollback even when revoked; valid kit lets rollback + launch-old succeed!
        mcr.revoke_admission(control_state_path=cs_file, host='vps-hub', reason='sibling failed', rollout_id=rid, now=now)
        rc_rev, out_rev = self.apply('launch', hook=attach(now))
        self.assertEqual(rc_rev, 2, out_rev)
        self.assertIn('revoked by vps-hub', out_rev)

        f.set_net(offline=True)
        (repo / 'scripts/rollout/x.py').write_text('x = 777\n')
        rc_rb_tamp, out_rb_tamp = self.apply('rollback', hook=attach(now))
        self.assertEqual(rc_rb_tamp, 2, out_rb_tamp)
        self.assertIn('external kit manifest check failed', out_rb_tamp)
        (repo / 'scripts/rollout/x.py').write_text('x = 1\n')

        self.ok(self.apply('rollback', hook=attach(now)))
        self.ok(self.apply('launch-old', hook=attach(now)))

    def test_apple_dev_stage_verifies_cert_pin_and_clears_quarantine_after_verify(self):
        self.f.set_procs([])
        self.record_stopped()
        self.ok(self.apply('snapshot'))

        # 1. Wrong leaf cert SHA-256 fails closed WITHOUT clearing quarantine
        (self.f.root / 'quarantine.flag').write_text('1')
        (self.f.root / 'cert-sha256-by-exe.json').write_text(json.dumps({
            sha(self.f.new_exe): '0' * 64,
        }))
        rc_bad_cert, out_bad_cert = self.apply('stage')
        self.assertNotEqual(rc_bad_cert, 0, out_bad_cert)
        self.assertIn('leaf certificate matches the pinned SHA-256', out_bad_cert)
        self.assertTrue((self.f.root / 'quarantine.flag').exists())
        shutil.rmtree(self.run_dir / 'stage', ignore_errors=True)
        if (self.run_dir / cs.STAGE_ZIP_NAME).exists():
            (self.run_dir / cs.STAGE_ZIP_NAME).unlink()

        # 2. Wrong Authority CN fails closed WITHOUT clearing quarantine
        (self.f.root / 'cert-sha256-by-exe.json').write_text(json.dumps({
            sha(self.f.new_exe): cs.EXPECT_REAL['new_cert_sha256'],
        }))
        (self.f.root / 'signer-cn-by-exe.json').write_text(json.dumps({
            sha(self.f.new_exe): 'Wrong Authority CN',
        }))
        rc_bad_cn, out_bad_cn = self.apply('stage')
        self.assertNotEqual(rc_bad_cn, 0, out_bad_cn)
        self.assertIn('pinned leaf Authority CN', out_bad_cn)
        self.assertTrue((self.f.root / 'quarantine.flag').exists())
        shutil.rmtree(self.run_dir / 'stage', ignore_errors=True)
        if (self.run_dir / cs.STAGE_ZIP_NAME).exists():
            (self.run_dir / cs.STAGE_ZIP_NAME).unlink()

        # 3. Quarantine clear failure fails closed
        (self.f.root / 'signer-cn-by-exe.json').write_text(json.dumps({
            sha(self.f.new_exe): cs.EXPECT_REAL['new_signer_cn'],
        }))
        (self.f.root / 'quarantine-clear-fail.flag').write_text('1')
        rc_qfail, out_qfail = self.apply('stage')
        self.assertNotEqual(rc_qfail, 0, out_qfail)
        self.assertIn('quarantine clearance failed', out_qfail)
        self.assertTrue((self.f.root / 'quarantine.flag').exists())
        (self.f.root / 'quarantine-clear-fail.flag').unlink()
        shutil.rmtree(self.run_dir / 'stage', ignore_errors=True)
        if (self.run_dir / cs.STAGE_ZIP_NAME).exists():
            (self.run_dir / cs.STAGE_ZIP_NAME).unlink()

        # 4. Valid pinned Apple Dev team + CN + leaf cert SHA-256 clears quarantine and records receipt
        self.ok(self.apply('stage'))
        self.assertFalse((self.f.root / 'quarantine.flag').exists())
        done = json.loads((self.run_dir / 'stage.done.json').read_text())
        self.assertTrue(done['quarantineWasPresent'])
        self.assertTrue(done['quarantineCleared'])
        self.assertFalse(done['quarantine'])

    def test_bigmac_admission_refuses_linux_only_pins(self):
        import mac_canary_receipt as mcr
        ctrl = self.f.tmp / 'linux-only-ctrl'
        ctrl.mkdir(mode=0o700)
        km = ctrl / 'kit-manifest.json'
        km_res = mcr.build_kit_manifest(repo_root=HERE.parents[1], out_path=km)
        nar_hash = 'sha256-' + ('A' * 43) + '='
        import base64
        tarball_sri = 'sha256-' + base64.b64encode(bytes.fromhex('d' * 64)).decode('ascii')
        pins = ctrl / 'pins.json'
        pins.write_text(json.dumps({
            'rollout_scope': 'linux-only',
            'rollout_id': 'paseo-fork15-lin',
            'source_sha': 'a' * 40,
            'tree_sha': 'b' * 40,
            'new_version': '0.21.1',
            'new_fork_build': 'djbclark fork 15',
            'paseo_nix_rev': 'c' * 40,
            'paseo_nix_tarball_sha256': 'd' * 64,
            'kit_manifest_sha256': km_res['kit_manifest_sha256'],
            'linux_deploy_remotes': {
                'vps-hub': 'https://github.com/djbclark/site-djbclark.git',
                'dann': 'https://github.com/djbclark/site-dann.git',
            },
            'linux_deploy_targets': {
                'vps-hub': {
                    'deploy_remote_url': 'https://github.com/djbclark/site-djbclark.git',
                    'deploy_branch': 'deploy-vps-hub',
                    'target_sha': 'e' * 40,
                    'flake_lock_path': 'nixos/flake.lock',
                    'paseo_nix_rev': 'c' * 40,
                    'paseo_nix_nar_hash': nar_hash,
                    'paseo_nix_tarball_sha256': 'd' * 64,
                    'evaluated_paseo_package_out_path': '/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-paseo-bin-0.21.1-fork15',
                    'evaluated_paseo_package_drv': '/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-paseo-bin-0.21.1-fork15.drv',
                    'evaluated_paseo_src_url': 'https://example.invalid/paseo.tar.gz',
                    'evaluated_paseo_src_sri': tarball_sri,
                    'evaluated_toplevel_ci_run': 'https://github.com/frdminc/site-djbclark/actions/runs/1',
                },
                'dann': {
                    'deploy_remote_url': 'https://github.com/djbclark/site-dann.git',
                    'deploy_branch': 'deploy-dann',
                    'target_sha': 'e' * 40,
                    'flake_lock_path': 'nixos/flake.lock',
                    'paseo_nix_rev': 'c' * 40,
                    'paseo_nix_nar_hash': nar_hash,
                    'paseo_nix_tarball_sha256': 'd' * 64,
                    'evaluated_paseo_package_out_path': '/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-paseo-bin-0.21.1-fork15',
                    'evaluated_paseo_package_drv': '/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-paseo-bin-0.21.1-fork15.drv',
                    'evaluated_paseo_src_url': 'https://example.invalid/paseo.tar.gz',
                    'evaluated_paseo_src_sri': tarball_sri,
                    'evaluated_toplevel_ci_run': 'https://github.com/djbclark/site-dann/actions/runs/2',
                },
            },
        }))
        cs_file = ctrl / 'control_state.json'
        mcr.write_control_state(control_state_path=cs_file, pins_file=pins, admitted_hosts=['vps-hub'])
        rec = ctrl / 'rec.json'
        mcr._write_json_with_sidecar(rec, {'schema': 1})

        def attach(ctx):
            ctx.enforce_admission = True
            ctx.enforce_kit_manifest = True
            ctx.admission_repo_root = HERE.parents[1]
            ctx.environ.update({
                'PASEO_ROLLOUT_CONTROL_STATE': str(cs_file),
                'PASEO_ROLLOUT_CANARY_RECEIPT': str(rec),
                'PASEO_ROLLOUT_PINS_FILE': str(pins),
                'PASEO_ROLLOUT_KIT_MANIFEST': str(km),
            })

        rc, out = run(self.f, '--host', 'bigmac', 'snapshot', '--run-dir', str(self.run_dir), '--apply',
                      operator=True, hook=attach)
        self.assertEqual(rc, 2, out)
        self.assertIn("refuses rollout_scope='linux-only'", out)

if __name__ == '__main__':
    unittest.main(verbosity=2)
