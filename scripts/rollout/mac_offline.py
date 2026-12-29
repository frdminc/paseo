"""Bounded macOS connectivity probes for the Paseo desktop update window."""

from concurrent.futures import ThreadPoolExecutor
import ipaddress
import re
import subprocess


CANARIES = ('https://github.com/', 'https://release-assets.githubusercontent.com/')
LITERALS = ('1.1.1.1', '2606:4700:4700::1111', '8.8.8.8', '2001:4860:4860::8888')
VENDOR_HOST = 'github.com.'
PROXY_FEATURES = {'HTTPEnable', 'HTTPSEnable', 'SOCKSEnable', 'ProxyAutoConfigEnable', 'ProxyAutoDiscoveryEnable'}
MAX_DNS_SERVERS = 12
PROBE_TIMEOUT = 3


def run(argv, timeout):
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)


def route(destination, version):
    try:
        result = run(['/sbin/route', '-n', 'get', f'-inet{6 if version == 6 else ""}', destination], 2)
    except (OSError, subprocess.TimeoutExpired):
        return {'rc': None, 'interface': None}
    interface = re.search(r'^\s*interface:\s*(\S+)', result.stdout, re.M)
    return {'rc': result.returncode, 'interface': interface[1] if interface else None}


def scutil(flag):
    result = run(['/usr/sbin/scutil', flag], 2)
    if result.returncode or not result.stdout.strip():
        raise ValueError(f'scutil {flag} did not report a result')
    return result.stdout


def proxy_features(text):
    if not text.lstrip().startswith('<dictionary> {') or not text.rstrip().endswith('}'):
        raise ValueError('system proxy settings were not a dictionary')
    return sorted(PROXY_FEATURES & set(re.findall(r'^\s*(\w+Enable) : 1\s*$', text, re.M)))


def connected(peer=None, **extra):
    if peer:
        address = ipaddress.ip_address(peer)
        extra['routeInterface'] = route(peer, address.version)['interface']
        extra['peer'] = peer
    return {'state': 'connected', **extra}


def direct_https(url):
    # remote_ip is set on TCP connect, even if TLS or HTTP later fails. No
    # curlrc, proxy, redirects, or body output. Never bypass certificate checks.
    result = run(['/usr/bin/curl', '--disable', '--noproxy', '*', '--silent', '--show-error',
                  '--head', '--output', '/dev/null', '--max-time', str(PROBE_TIMEOUT),
                  '--write-out', '%{remote_ip}', url], PROBE_TIMEOUT + 2)
    peer = result.stdout.strip()
    if peer or result.returncode == 0:
        return connected(peer, rc=result.returncode)
    if result.returncode in (6, 7, 28) and not (result.returncode == 6 and (url[8].isdigit() or url[8] == '[')):
        return {'state': 'no-connection', 'rc': result.returncode}
    return {'state': 'error', 'rc': result.returncode}


def dns_lookup(server):
    result = run(['/usr/bin/dig', f'@{server}', VENDOR_HOST, 'A', '+time=1', '+tries=1',
                  '+noall', '+answer', '+comments'], PROBE_TIMEOUT + 2)
    if re.search(r'^\S+\s+\d+\s+IN\s+A\s+\S+', result.stdout, re.M):
        return connected(server, rc=result.returncode)
    # A negative DNS answer is not a successful lookup. A tool failure is not
    # evidence of failed connectivity. dig rc 9 specifically means no reply.
    if result.returncode == 9 or (result.returncode == 0 and 'status:' in result.stdout):
        return {'state': 'no-connection', 'rc': result.returncode}
    return {'state': 'error', 'rc': result.returncode}


def system_https(url):
    # CFNetwork follows system proxies and PAC, unlike curl's environment
    # proxies. nscurl reports URL errors in stderr even with exit status zero.
    result = run(['/usr/bin/nscurl', '--head', '--ignore-location', '--header', 'Cache-Control: no-cache',
                  '--max-time', str(PROBE_TIMEOUT), '--dump-header', '-', '--output', '/dev/null', url],
                 PROBE_TIMEOUT + 2)
    if re.search(r'^HTTP/\S+\s+[1-5]\d\d\b', result.stdout, re.M):
        return connected()
    error = re.search(r'Load failed with error: Error Domain=NSURLErrorDomain Code=(-\d+)', result.stderr)
    interface = re.search(r'interface: ([a-zA-Z0-9]+)', result.stderr)
    details = {'code': int(error[1]) if error else None,
               'pathInterface': interface[1] if interface else None}
    if result.returncode == 0 and details['code'] in (-1003, -1004, -1009):
        return {'state': 'no-connection', **details}
    # Timeout, TLS errors, broken PAC or an unrecognized transcript can conceal
    # an established connection. Hold for diagnosis instead of retrying them.
    return {'state': 'error', 'rc': result.returncode, **details}


def observe(probe, target):
    try:
        return probe(target)
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        return {'state': 'error', 'reason': type(exc).__name__}


def collect():
    raw = {'routes': {f'IPv{v}': route('default', v) for v in (4, 6)}, 'probes': {}, 'errors': []}
    try:
        nwi = scutil('--nwi')
        interfaces = re.search(r'^Network interfaces:[ \t]*(.*)$', nwi, re.M)
        raw['interfaces'] = interfaces[1].split() if interfaces else re.findall(
            r'^\s+([a-zA-Z0-9]+)\s+: flags', nwi, re.M)
        raw['reach'] = re.findall(r'REACH : flags (0x[0-9a-f]+) \(([^)]*)\)', nwi)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        raw['networkDiagnosticsUnavailable'] = True

    jobs = {}
    for addr in LITERALS:
        literal = f'[{addr}]' if ':' in addr else addr
        jobs[f'Direct HTTPS {addr}'] = (direct_https, f'https://{literal}/')
    jobs.update({f'Direct HTTPS {url}': (direct_https, url) for url in CANARIES})
    try:
        proxy = proxy_features(scutil('--proxy'))
        raw['proxyOn'] = proxy
        if proxy:
            jobs.update({f'System HTTPS {url}': (system_https, url) for url in CANARIES})
    except (OSError, ValueError, subprocess.TimeoutExpired):
        raw['errors'].append('system proxy coverage is unknown')
    try:
        dns = scutil('--dns')
        servers = list(dict.fromkeys(str(ipaddress.ip_address(value)) for value in
                                     re.findall(r'^\s*nameserver\[\d+\]\s*:\s*(\S+)', dns, re.M)))
        if len(servers) > MAX_DNS_SERVERS:
            raise ValueError('too many configured resolvers')
        for server in dict.fromkeys([*servers, '1.1.1.1', '2606:4700:4700::1111']):
            jobs[f'DNS {VENDOR_HOST} via {server}'] = (dns_lookup, server)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        raw['errors'].append('DNS probe coverage is unknown')

    with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        futures = {name: pool.submit(observe, probe, arg) for name, (probe, arg) in jobs.items()}
        raw['probes'] = {name: future.result() for name, future in futures.items()}
    return raw


def status(raw):
    probes = list(raw.get('probes', {}).values())
    if raw.get('errors') or not probes or any(probe.get('state') not in ('connected', 'no-connection') for probe in probes):
        return 'indeterminate'
    if any(probe['state'] == 'connected' for probe in probes):
        return 'connected'
    return 'offline'
