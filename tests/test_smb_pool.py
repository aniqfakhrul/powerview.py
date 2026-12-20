import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from powerview.utils.connections import CONNECTION, SMBConnectionPool


def make_smb_conn():
    conn = CONNECTION.__new__(CONNECTION)
    conn.args = SimpleNamespace(ldap_timeout=10, stack_trace=False)
    conn._smb_pool = SMBConnectionPool(max_connections=10, cleanup_interval=0, keepalive_interval=0)
    conn.username = 'alice'
    conn.password = 'secret'
    conn.domain = 'target.test'
    conn.auth_domain = 'home.test'
    conn.lmhash = ''
    conn.nthash = '11' * 16
    conn.auth_aes_key = 'aa' * 32
    conn.use_kerberos = True
    conn.TGT = {'KDC_REP': b'tgt'}
    conn.dc_ip = '10.0.0.1'
    conn.kdcHost = '10.0.0.1'
    conn.nameserver = '10.0.0.1'
    conn.use_system_ns = False
    return conn


class SMBPoolTests(unittest.TestCase):
    def test_pool_isolates_sessions_by_credentials(self):
        conn = make_smb_conn()
        self.addCleanup(conn._smb_pool.shutdown)
        created = []

        def fake_create(host, **kwargs):
            session = MagicMock(name=f"{kwargs['username']}@{host}")
            created.append((host, kwargs['username'], kwargs['password'], kwargs['nthash'], kwargs['_use_kerberos'], kwargs['_explicit_creds']))
            return session

        with patch.object(conn, '_create_smb_connection', side_effect=fake_create):
            default_sess = conn.init_smb_session('srv01.target.test')
            alt_sess = conn.init_smb_session('srv01.target.test', username='bob', password='bobspassword')
            default_again = conn.init_smb_session('srv01.target.test')
            alt_again = conn.init_smb_session('srv01.target.test', username='bob', password='bobspassword')

        self.assertIsNot(default_sess, alt_sess)
        self.assertIs(default_sess, default_again)
        self.assertIs(alt_sess, alt_again)
        # Explicit credentials must NOT inherit primary nthash/aesKey/use_kerberos
        self.assertEqual(created[0][1:], ('alice', 'secret', '11' * 16, True, False))
        self.assertEqual(created[1][1:], ('bob', 'bobspassword', '', False, True))

        stats = conn.get_smb_session_stats()
        self.assertEqual(stats['total_connections'], 2)
        self.assertTrue(all(isinstance(k, str) for k in stats['hosts']))

    def test_timeout_on_445_does_not_retry_port_139(self):
        conn = make_smb_conn()
        self.addCleanup(conn._smb_pool.shutdown)
        conn.use_kerberos = False
        conn.auth_aes_key = None
        with patch('powerview.utils.connections.SMBConnection', side_effect=TimeoutError('timed out')) as factory:
            with self.assertRaises(TimeoutError):
                conn._create_smb_connection('10.0.0.99', timeout=2)
        self.assertEqual(factory.call_count, 1)
        self.assertEqual(factory.call_args.kwargs['sess_port'], 445)

    def test_connection_refused_on_445_falls_back_to_139(self):
        conn = make_smb_conn()
        self.addCleanup(conn._smb_pool.shutdown)
        conn.use_kerberos = False
        conn.auth_aes_key = None
        fallback_sess = MagicMock()
        with patch('powerview.utils.connections.SMBConnection', side_effect=[ConnectionRefusedError('refused'), fallback_sess]) as factory:
            result = conn._create_smb_connection('10.0.0.99', timeout=2)
        self.assertIs(result, fallback_sess)
        self.assertEqual([c.kwargs['sess_port'] for c in factory.call_args_list], [445, 139])

    def test_kerberos_smb_resolves_remote_host_via_nameserver_and_uses_auth_domain(self):
        conn = make_smb_conn()
        self.addCleanup(conn._smb_pool.shutdown)
        smb_instance = MagicMock()
        with patch('powerview.utils.connections.host2ip', return_value='10.0.0.55'), \
                patch('powerview.utils.connections.SMBConnection', return_value=smb_instance) as factory:
            conn._create_smb_connection('srv01.target.test')
        self.assertEqual(factory.call_args.args, ('srv01.target.test', '10.0.0.55'))
        self.assertEqual(factory.call_args.kwargs['myName'], 'localhost')
        # Should authenticate using auth_domain (home.test), not DC's domain (target.test)
        self.assertEqual(smb_instance.kerberosLogin.call_args.args[2], 'home.test')

    def test_keepalive_skips_busy_smb_entry(self):
        pool = SMBConnectionPool(max_connections=5, cleanup_interval=0, keepalive_interval=0)
        self.addCleanup(pool.shutdown)
        smb = MagicMock()
        pool.get_connection('srv01', lambda: smb)
        entry = next(iter(pool._pool.values()))
        self.assertIs(smb._smb_lock, entry._lock)
        # Hold entry lock from another thread to simulate active transfer
        import threading
        entered, release = threading.Event(), threading.Event()
        def holder():
            with entry._lock:
                entered.set()
                release.wait(2)
        t = threading.Thread(target=holder)
        t.start()
        try:
            self.assertTrue(entered.wait(1))
            pool._perform_keepalive()
            smb._SMBConnection.echo.assert_not_called()
            self.assertTrue(entry.is_healthy)
        finally:
            release.set()
            t.join(2)


if __name__ == '__main__':
    unittest.main()
