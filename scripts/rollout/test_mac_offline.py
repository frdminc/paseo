import pathlib
import runpy
import subprocess
import unittest
from unittest.mock import patch


# The kit runs with Python -I, so load the reviewed sibling explicitly.
OFFLINE = runpy.run_path(str(pathlib.Path(__file__).with_name('mac_offline.py')))


class MacOfflineTests(unittest.TestCase):
    def patch_global(self, func, **values):
        return patch.dict(OFFLINE[func].__globals__, values)

    @staticmethod
    def result(rc=0, stdout='', stderr=''):
        return subprocess.CompletedProcess([], rc, stdout, stderr)

    def test_routes_reachability_and_proxy_flags_are_diagnostics(self):
        collected = {
            'routes': {'IPv4': {'rc': 0, 'interface': 'utun4'}},
            'reach': [('0x00000007', 'Reachable')], 'proxyOn': ['HTTPSEnable'],
            'probes': {'IPv4': {'state': 'no-connection'}, 'IPv6': {'state': 'no-connection'}},
        }
        self.assertEqual(OFFLINE['status'](collected), 'offline')
        collected['probes']['IPv6']['state'] = 'connected'
        self.assertEqual(OFFLINE['status'](collected), 'connected')
        self.assertEqual(OFFLINE['status']({'probes': {}}), 'indeterminate')
        collected['probes']['IPv4']['state'] = 'error'
        self.assertEqual(OFFLINE['status'](collected), 'indeterminate')

    def test_direct_tcp_peer_blocks_even_when_tls_fails(self):
        def run(argv, timeout):
            self.assertIn('--disable', argv)
            self.assertEqual(argv[argv.index('--noproxy') + 1], '*')
            self.assertLessEqual(timeout, 5)
            return self.result(60, '2606:4700:4700::1111', 'bad certificate')

        with self.patch_global('direct_https', run=run, route=lambda *_: {'interface': 'utun4'}):
            result = OFFLINE['direct_https']('https://[2606:4700:4700::1111]/')
        self.assertEqual(result['state'], 'connected')
        self.assertEqual(result['routeInterface'], 'utun4')

    def test_direct_no_peer_requires_expected_curl_error(self):
        for code, target, expected in ((28, '1.1.1.1', 'no-connection'), (7, '[::1]', 'no-connection'),
                                        (6, 'github.com', 'no-connection'), (6, '1.1.1.1', 'error'),
                                        (2, 'github.com', 'error')):
            with self.subTest(code=code, target=target), self.patch_global('direct_https', run=lambda *_: self.result(code)):
                self.assertEqual(OFFLINE['direct_https'](f'https://{target}/')['state'], expected)

    def test_dns_positive_answer_and_failures(self):
        cases = [(0, 'github.com. 10 IN A 140.82.112.3', 'connected'),
                 (0, ';; status: NXDOMAIN', 'no-connection'), (9, '', 'no-connection'),
                 (1, '', 'error')]
        for code, reply, expected in cases:
            with self.subTest(code=code, reply=reply), self.patch_global(
                'dns_lookup', run=lambda *_: self.result(code, reply), route=lambda *_: {'interface': 'en0'},
            ):
                self.assertEqual(OFFLINE['dns_lookup']('1.1.1.1')['state'], expected)

    def test_native_proxy_observes_http_and_error_even_when_exit_is_zero(self):
        cases = [
            ('HTTP/1.1 407 Proxy Authentication Required\n', '', 'connected'),
            ('', 'Load failed with error: Error Domain=NSURLErrorDomain Code=-1009', 'no-connection'),
            ('', 'Load failed with error: Error Domain=NSURLErrorDomain Code=-1001', 'error'),
            ('', '', 'error'),
        ]
        for stdout, stderr, expected in cases:
            with self.subTest(stdout=stdout, stderr=stderr), self.patch_global(
                'system_https', run=lambda *_: self.result(0, stdout, stderr),
            ):
                self.assertEqual(OFFLINE['system_https']('https://github.com/')['state'], expected)

    def test_probe_being_killed_or_not_found_is_indeterminate(self):
        def broken(_):
            raise subprocess.TimeoutExpired([], 3)
        self.assertEqual(OFFLINE['observe'](broken, 'target')['state'], 'error')

    def test_collect_covers_socks_and_pac_and_both_address_families(self):
        settings = {'--nwi': 'Network interfaces: en0 utun4', '--dns': 'No DNS configuration available',
                    '--proxy': '<dictionary> {\n ProxyAutoConfigEnable : 1\n SOCKSEnable : 1\n}'}
        outcomes = []

        def record(label):
            def probe(target):
                outcomes.append((label, target))
                return {'state': 'no-connection'}
            return probe

        with self.patch_global('collect', scutil=settings.__getitem__, route=lambda *_: {'rc': 0, 'interface': 'utun4'},
                               direct_https=record('direct'), system_https=record('proxy'), dns_lookup=record('dns')):
            result = OFFLINE['collect']()
        self.assertEqual(OFFLINE['status'](result), 'offline')
        self.assertEqual(result['interfaces'], ['en0', 'utun4'])
        self.assertIn(('direct', 'https://1.1.1.1/'), outcomes)
        self.assertIn(('direct', 'https://[2606:4700:4700::1111]/'), outcomes)
        self.assertIn(('dns', '1.1.1.1'), outcomes)
        self.assertIn(('proxy', 'https://release-assets.githubusercontent.com/'), outcomes)

    def test_proxy_introspection_failure_cannot_pass(self):
        settings = {'--nwi': 'Network interfaces: en0', '--dns': 'No DNS configuration available',
                    '--proxy': 'junk'}
        def offline(_):
            return {'state': 'no-connection'}

        with self.patch_global('collect', scutil=settings.__getitem__, route=lambda *_: {'rc': 0, 'interface': 'en0'},
                               direct_https=offline, system_https=offline, dns_lookup=offline):
            result = OFFLINE['collect']()
        self.assertIn('system proxy coverage is unknown', result['errors'])
        self.assertEqual(OFFLINE['status'](result), 'indeterminate')


if __name__ == '__main__':
    unittest.main()
