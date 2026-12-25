import unittest
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import dns.resolver

from powerview.utils import helpers


class DNSResolverTests(unittest.TestCase):
    def setUp(self):
        helpers.clear_dns_cache()
        helpers.is_proxychains.cache_clear()
        helpers.is_valid_fqdn.cache_clear()

    def tearDown(self):
        helpers.clear_dns_cache()
        helpers.is_proxychains.cache_clear()
        helpers.is_valid_fqdn.cache_clear()

    def test_a_cache_does_not_poison_srv_dc_lookup(self):
        fake_resolver = MagicMock()
        a_answer = [SimpleNamespace(address='10.0.0.10')]
        srv_answer = MagicMock()
        srv_answer.qname = '_ldap._tcp.pdc._msdcs.example.test.'
        srv_answer.__iter__.return_value = iter([SimpleNamespace(target='dc01.example.test.')])

        def resolve(name, rdtype, **kwargs):
            if rdtype == 'A':
                return a_answer
            return srv_answer

        fake_resolver.resolve.side_effect = resolve
        with patch.object(helpers.resolver, 'Resolver', return_value=fake_resolver), \
                patch.object(helpers, 'is_proxychains', return_value=False):
            self.assertEqual(helpers.host2ip('example.test', nameserver='10.0.0.1', use_system_ns=False), '10.0.0.10')
            dc = helpers.get_principal_dc_address('example.test', nameserver='10.0.0.1', use_system_ns=False, resolve_ip=False)
            self.assertEqual(dc, 'dc01.example.test')

    def test_host2ip_list_returns_list_even_after_cached_str_lookup(self):
        fake_resolver = MagicMock()
        fake_resolver.resolve.return_value = [
            SimpleNamespace(address='10.0.0.1'),
            SimpleNamespace(address='10.0.0.2'),
        ]
        with patch.object(helpers.resolver, 'Resolver', return_value=fake_resolver), \
                patch.object(helpers, 'is_proxychains', return_value=False):
            first = helpers.host2ip('multi.example.test', nameserver='10.0.0.1', use_system_ns=False, no_prompt=True)
            all_ips = helpers.host2ip('multi.example.test', nameserver='10.0.0.1', use_system_ns=False, type=list)
        self.assertEqual(first, '10.0.0.1')
        self.assertEqual(all_ips, ['10.0.0.1', '10.0.0.2'])
        self.assertEqual(fake_resolver.resolve.call_count, 1)

    def test_negative_caching_avoids_repeated_nxdomain_queries(self):
        fake_resolver = MagicMock()
        fake_resolver.resolve.side_effect = dns.resolver.NXDOMAIN()
        with patch.object(helpers.resolver, 'Resolver', return_value=fake_resolver), \
                patch.object(helpers, 'is_proxychains', return_value=False):
            self.assertIsNone(helpers.host2ip('missing.example.test', nameserver='10.0.0.1', use_system_ns=False))
            self.assertIsNone(helpers.host2ip('missing.example.test', nameserver='10.0.0.1', use_system_ns=False))
        self.assertEqual(fake_resolver.resolve.call_count, 1)

    def test_udp_by_default_and_tcp_under_proxychains(self):
        fake_resolver = MagicMock()
        fake_resolver.resolve.return_value = [SimpleNamespace(address='10.0.0.5')]
        with patch.object(helpers.resolver, 'Resolver', return_value=fake_resolver), \
                patch.object(helpers, 'is_proxychains', return_value=False):
            helpers.host2ip('udp.example.test', nameserver='10.0.0.1', use_system_ns=False)
        self.assertFalse(fake_resolver.resolve.call_args.kwargs['tcp'])

        helpers.clear_dns_cache()
        with patch.object(helpers.resolver, 'Resolver', return_value=fake_resolver), \
                patch.object(helpers, 'is_proxychains', return_value=True):
            helpers.host2ip('tcp.example.test', nameserver='10.0.0.1', use_system_ns=False)
        self.assertTrue(fake_resolver.resolve.call_args.kwargs['tcp'])

    def test_ip2host_uses_cache_and_proxychains_tcp(self):
        fake_resolver = MagicMock()
        fake_resolver.resolve.return_value = ['dc01.example.test.']
        with patch.object(helpers.resolver, 'Resolver', return_value=fake_resolver), \
                patch.object(helpers, 'is_proxychains', return_value=True):
            self.assertEqual(helpers.ip2host('10.0.0.1', nameserver='10.0.0.1'), 'dc01.example.test')
            self.assertEqual(helpers.ip2host('10.0.0.1', nameserver='10.0.0.1'), 'dc01.example.test')
        self.assertEqual(fake_resolver.resolve.call_count, 1)
        self.assertTrue(fake_resolver.resolve.call_args.kwargs['tcp'])

    def test_is_valid_fqdn_edge_cases(self):
        self.assertTrue(helpers.is_valid_fqdn('dc01.wonka.lab'))
        self.assertTrue(helpers.is_valid_fqdn('sub-1.example.local'))
        self.assertFalse(helpers.is_valid_fqdn('192.168.1.1'))
        self.assertFalse(helpers.is_valid_fqdn('localhost'))
        self.assertFalse(helpers.is_valid_fqdn('-bad.example.test'))
        self.assertFalse(helpers.is_valid_fqdn(''))

    def test_concurrent_host2ip_is_thread_safe(self):
        fake_resolver = MagicMock()
        fake_resolver.resolve.side_effect = lambda h, *a, **kw: [SimpleNamespace(address='10.0.0.9')]
        with patch.object(helpers.resolver, 'Resolver', return_value=fake_resolver), \
                patch.object(helpers, 'is_proxychains', return_value=False):
            with ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(
                    lambda i: helpers.host2ip(f'host-{i % 5}.example.test', nameserver='10.0.0.1', use_system_ns=False),
                    range(40),
                ))
        self.assertEqual(results, ['10.0.0.9'] * 40)

    def test_explicit_nameserver_is_honored_without_use_system_ns_flag(self):
        fake_resolver = MagicMock()
        fake_resolver.resolve.return_value = [SimpleNamespace(address='10.0.0.42')]
        with patch.object(helpers.resolver, 'Resolver', return_value=fake_resolver) as resolver_cls, \
                patch.object(helpers, 'is_proxychains', return_value=False):
            ip = helpers.host2ip('dc01.example.test', nameserver='10.0.0.1')
        self.assertEqual(ip, '10.0.0.42')
        resolver_cls.assert_called_once_with(configure=False)
        self.assertEqual(fake_resolver.nameservers, ['10.0.0.1'])


if __name__ == '__main__':
    unittest.main()
