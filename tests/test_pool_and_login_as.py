import threading
import unittest
from argparse import Namespace
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import ldap3

from powerview.lib.adws.core.connection import Connection as AdwsConnection
from powerview.powerview import PowerView
from powerview.utils.connections import CONNECTION, ConnectionPool
from powerview.utils.session import session_lock
from powerview.web.api.server import APIServer


class ConnectionPoolConcurrencyTests(unittest.TestCase):
    def test_single_flight_deduplicates_concurrent_domain_connects(self):
        pool = ConnectionPool(cleanup_interval=0, keepalive_interval=0)
        self.addCleanup(pool.shutdown)

        entered = threading.Event()
        release = threading.Event()
        factory_calls = 0
        created = SimpleNamespace(is_connection_alive=lambda: True, close=MagicMock())

        def factory():
            nonlocal factory_calls
            factory_calls += 1
            entered.set()
            self.assertTrue(release.wait(2))
            return created

        with ThreadPoolExecutor(max_workers=4) as executor:
            f1 = executor.submit(pool.get_connection, "child.example.test", factory)
            self.assertTrue(entered.wait(2))
            others = [executor.submit(pool.get_connection, "child.example.test", factory) for _ in range(3)]
            release.set()
            results = [f1.result(2)] + [f.result(2) for f in others]

        self.assertEqual(factory_calls, 1)
        self.assertTrue(all(r is created for r in results))
        created.close.assert_not_called()

    def test_dead_connection_from_factory_is_closed_on_verify_failure(self):
        pool = ConnectionPool(cleanup_interval=0, keepalive_interval=0)
        self.addCleanup(pool.shutdown)
        dead = SimpleNamespace(is_connection_alive=lambda: False, close=MagicMock())

        with self.assertRaisesRegex(ConnectionError, "not alive"):
            pool.get_connection("dead.test", lambda: dead, verify_alive=True)

        dead.close.assert_called_once()

    def test_connection_attempts_pruned_inline_when_cleanup_disabled(self):
        pool = ConnectionPool(cleanup_interval=0, keepalive_interval=0)
        self.addCleanup(pool.shutdown)
        pool._attempt_reset_time = 60
        pool._connection_attempts["stale.test"] = (3, 0.0)
        self.assertTrue(pool._can_attempt_connection("stale.test"))
        self.assertNotIn("stale.test", pool._connection_attempts)

    def test_ldap_session_setter_updates_lock_owner_consistently(self):
        owner = CONNECTION.__new__(CONNECTION)
        owner.args = Namespace(stack_trace=False)
        s1 = SimpleNamespace(bound=True)
        s2 = SimpleNamespace(bound=True)
        owner.ldap_session = s1

        alias = CONNECTION.__new__(CONNECTION)
        alias.args = Namespace(stack_trace=False)
        alias.ldap_session = s1
        self.assertIs(session_lock(alias).owner, owner)

        alias.ldap_session = s2
        self.assertIs(owner.ldap_session, s2)
        self.assertIs(alias.ldap_session, s2)

    def test_dead_primary_domain_triggers_reset_instead_of_child(self):
        conn = CONNECTION.__new__(CONNECTION)
        conn.args = Namespace(stack_trace=False)
        conn._connection_pool = ConnectionPool(cleanup_interval=0, keepalive_interval=0)
        self.addCleanup(conn._connection_pool.shutdown)
        conn.get_domain = MagicMock(return_value="example.test")
        conn.is_connection_alive = MagicMock(return_value=False)
        conn.reset_connection = MagicMock(return_value=True)

        result = conn.get_domain_connection("example.test")
        self.assertIs(result, conn)
        conn.reset_connection.assert_called_once_with(fresh=True)

    def test_keep_alive_uses_rootdse_current_time_and_restores_socket_timeout(self):
        conn = CONNECTION.__new__(CONNECTION)
        conn.args = Namespace(stack_trace=False)
        session = ldap3.Connection(ldap3.Server("dc.example.test"))
        session.bound = True
        session.closed = False
        fake_sock = MagicMock()
        fake_sock.gettimeout.return_value = 30
        session.socket = fake_sock
        session.search = MagicMock(return_value=True)
        conn.ldap_server = session.server
        conn.ldap_session = session

        self.assertTrue(conn.keep_alive())
        session.search.assert_called_once_with(
            search_base="",
            search_filter="(objectClass=*)",
            search_scope=ldap3.BASE,
            attributes=[ldap3.NO_ATTRIBUTES],
        )
        self.assertEqual([c.args for c in fake_sock.settimeout.call_args_list], [(5,), (30,)])


class LoginAsAndWebApiTests(unittest.TestCase):
    def test_switch_identity_reregisters_primary_and_supports_tls10_fallback(self):
        conn = CONNECTION.__new__(CONNECTION)
        conn.args = Namespace(stack_trace=False, ldap_timeout=30)
        conn._connection_pool = ConnectionPool(cleanup_interval=0, keepalive_interval=0)
        conn._smb_pool = None
        conn._primary_domain_registered = True
        conn.use_adws = False
        self.addCleanup(conn._connection_pool.shutdown)

        old = MagicMock(spec=ldap3.Connection)
        old.server = MagicMock(ssl=True, host="dc.example.test")
        conn.ldap_session = old

        new_server = MagicMock(ssl=True, host="dc.example.test")
        new_server.info.other = {"defaultNamingContext": ["DC=example,DC=test"]}
        new_session = MagicMock(spec=ldap3.Connection)
        new_session.bound = True
        new_session.closed = False
        new_session.server = new_server

        conn.init_ldap_connection = MagicMock(
            side_effect=[
                ldap3.core.exceptions.LDAPSocketOpenError("SSL handshake failure"),
                (new_server, new_session),
            ]
        )

        conn.switch_identity("example.test", "bob", "Password123!")
        self.assertEqual(conn.init_ldap_connection.call_count, 2)
        self.assertIs(conn.ldap_session, new_session)
        self.assertIn("example.test", conn._connection_pool.get_all_domains())

    def test_switch_identity_supports_adws(self):
        conn = CONNECTION.__new__(CONNECTION)
        conn.args = Namespace(stack_trace=False, ldap_timeout=30)
        conn._connection_pool = None
        conn._smb_pool = None
        conn.use_adws = True
        old = AdwsConnection.__new__(AdwsConnection)
        old.server = SimpleNamespace(host="dc.example.test")
        old.unbind = MagicMock()
        conn.ldap_session = old

        new_server = SimpleNamespace(host="dc.example.test")
        new_session = AdwsConnection.__new__(AdwsConnection)
        new_session.server = new_server
        conn.init_adws_connection = MagicMock(return_value=(new_server, new_session))

        conn.switch_identity("example.test", "bob", "Password123!")
        conn.init_adws_connection.assert_called_once_with(
            "dc.example.test",
            domain="example.test",
            username="bob",
            password="Password123!",
            lmhash="",
            nthash="",
            use_kerberos=False,
        )
        old.unbind.assert_called_once()
        self.assertIs(conn.ldap_session, new_session)

    def test_powerview_login_as_syncs_state_and_clears_domain_instances(self):
        conn = CONNECTION.__new__(CONNECTION)
        conn.args = Namespace(stack_trace=False)
        conn.domain = "example.test"
        conn.username = "alice"
        conn.password = "old"
        conn.lmhash = ""
        conn.nthash = ""
        conn.auth_aes_key = "aa" * 32
        conn.use_kerberos = True
        session = SimpleNamespace(bound=True)
        conn.ldap_session = session
        conn.ldap_server = SimpleNamespace()

        def _fake_switch(domain, username, password, lmhash, nthash):
            conn.domain = domain
            conn.username = username
            conn.password = password
            conn.lmhash = lmhash
            conn.nthash = nthash
            conn.auth_aes_key = None
            conn.use_kerberos = False

        conn.switch_identity = MagicMock(side_effect=_fake_switch)
        conn.who_am_i = MagicMock(return_value="EXAMPLE\\bob")

        pv = PowerView.__new__(PowerView)
        pv.conn = conn
        pv._ldap_session = session
        pv.ldap_server = conn.ldap_server
        pv.args = Namespace(stack_trace=False, no_admin_check=False)
        pv.domain_instances = {"child.example.test": object()}
        pv._unreachable_domains = {"dead.example.test": 999999999.0}
        pv.username = "alice"
        pv.use_kerberos = True
        pv.is_admin = True
        pv._check_admin_status = MagicMock(return_value=False)

        self.assertTrue(pv.login_as(username="bob", password="new", domain="example.test"))
        self.assertEqual(pv.domain_instances, {})
        self.assertEqual(pv._unreachable_domains, {})
        self.assertEqual((pv.username, pv.password, pv.use_kerberos, pv.auth_aes_key), ("bob", "new", False, None))
        self.assertEqual(pv.whoami, "EXAMPLE\\bob")
        self.assertFalse(pv.is_admin)
        pv._check_admin_status.assert_called_once()

    def test_web_api_ldap_close_and_login_as_routes(self):
        conn = CONNECTION.__new__(CONNECTION)
        conn.args = Namespace(stack_trace=False)
        conn.ldap_session = SimpleNamespace(bound=True)
        conn.close = MagicMock(return_value=None)
        conn.who_am_i = MagicMock(return_value="EXAMPLE\\bob")
        conn.get_username = MagicMock(return_value="bob")
        conn.is_connection_alive = MagicMock(return_value=True)
        conn.get_proto = MagicMock(return_value="LDAPS")
        conn.get_ldap_address = MagicMock(return_value="dc.example.test")
        conn.get_nameserver = MagicMock(return_value="10.0.0.1")

        pv = SimpleNamespace(
            conn=conn,
            domain="example.test",
            flatName="EXAMPLE",
            is_admin=False,
            login_as=MagicMock(return_value=True),
            args=Namespace(web_auth=None, username="alice", ldap_address="dc.example.test", stack_trace=False),
        )
        server = APIServer(pv)
        client = server.app.test_client()

        resp_close = client.post("/api/ldap/close")
        self.assertEqual(resp_close.status_code, 200)
        self.assertEqual(resp_close.get_json(), {"status": "OK"})

        resp_login = client.post("/api/login_as", json={"username": "bob", "password": "pw", "domain": "example.test"})
        self.assertEqual(resp_login.status_code, 200)
        body = resp_login.get_json()
        self.assertEqual(body["status"], "success")
        self.assertEqual(body["connection_info"]["status"], "OK")
        conn.is_connection_alive.assert_called_once()

    def test_check_admin_status_accepts_fqdn_whoami_prefix(self):
        pv = PowerView.__new__(PowerView)
        pv.whoami = "example.test\\Administrator"
        pv.flatName = "EXAMPLE"
        pv.domain = "example.test"
        pv.root_dn = "DC=example,DC=test"
        paged = MagicMock(side_effect=[
            [{"attributes": {"distinguishedName": "CN=Administrator,CN=Users,DC=example,DC=test", "adminCount": 1}}],
            [{"attributes": {"tokenGroups": ["S-1-5-21-1-2-3-512"]}}],
        ])
        pv._ldap_session = SimpleNamespace(extend=SimpleNamespace(standard=SimpleNamespace(paged_search=paged)))
        pv.conn = SimpleNamespace(ldap_session=pv._ldap_session, ldap_server=None)
        self.assertTrue(pv._check_admin_status())
        self.assertTrue(pv.is_domainadmin)


if __name__ == "__main__":
    unittest.main()
