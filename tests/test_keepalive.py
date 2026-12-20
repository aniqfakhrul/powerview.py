import unittest
from argparse import Namespace
from unittest.mock import patch

from powerview.utils import connections
from powerview.utils.parsers import arg_parse


class StopConstruction(Exception):
	pass


class KeepaliveTests(unittest.TestCase):
	def ldap_keepalive(self, args, **kwargs):
		with patch.object(connections, 'ConnectionPool') as pool, patch.object(connections, 'SMBConnectionPool', side_effect=StopConstruction):
			with self.assertRaises(StopConstruction):
				connections.CONNECTION(args, **kwargs)
		return pool.call_args.kwargs['keepalive_interval']

	def test_interactive_sessions_keep_alive_every_300_seconds_by_default(self):
		with patch('sys.argv', ['powerview', 'example.test/alice:secret@10.0.0.1']):
			self.assertEqual(arg_parse().keepalive_interval, 300)

	def test_pool_uses_the_interval_and_zero_disables_it(self):
		self.assertEqual(self.ldap_keepalive(Namespace(keepalive_interval=300, query=None)), 300)
		self.assertEqual(self.ldap_keepalive(Namespace(keepalive_interval=0, query=None)), 0)

	def test_one_shot_queries_and_child_connections_skip_keepalive(self):
		self.assertEqual(self.ldap_keepalive(Namespace(keepalive_interval=300, query='Get-Domain')), 0)
		args = Namespace(
			keepalive_interval=300,
			query=None,
			username='alice',
			password='secret',
			domain='example.test',
			lmhash='',
			nthash='',
			use_kerberos=False,
			use_simple_auth=False,
			use_ldap=True,
			use_ldaps=False,
			use_gc=False,
			use_gc_ldaps=False,
			use_adws=False,
			port=None,
			hashes=None,
			auth_aes_key=None,
			no_pass=False,
			nameserver=None,
			ldap_address='10.0.0.1',
			use_system_ns=False,
			stack_trace=False,
			ldap_user_dn=None,
			pfx=None,
			relay=False,
			relay_host=None,
			relay_port=None,
			dc_ip='10.0.0.1',
			obfuscate=False,
		)
		with patch.object(connections, 'ConnectionPool') as ldap_pool, patch.object(connections, 'SMBConnectionPool') as smb_pool:
			child = connections.CONNECTION(args, _is_child=True)
		ldap_pool.assert_not_called()
		smb_pool.assert_not_called()
		self.assertIsNone(child._connection_pool)
		self.assertIsNone(child._smb_pool)

	def test_one_shot_queries_and_explicit_zero_also_disable_smb_keepalive(self):
		for args in (Namespace(keepalive_interval=300, query='Get-Domain'), Namespace(keepalive_interval=0, query=None)):
			with patch.object(connections, 'ConnectionPool'), patch.object(connections, 'SMBConnectionPool', side_effect=StopConstruction) as pool:
				with self.assertRaises(StopConstruction):
					connections.CONNECTION(args)
				self.assertEqual(pool.call_args.kwargs['keepalive_interval'], 0)

	def test_invalid_pool_limits_are_rejected_before_starting_threads(self):
		for kwargs in ({'max_connections': 0}, {'keepalive_interval': -1}, {'cleanup_interval': -1}):
			with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
				connections.ConnectionPool(**kwargs)


if __name__ == '__main__':
	unittest.main()
