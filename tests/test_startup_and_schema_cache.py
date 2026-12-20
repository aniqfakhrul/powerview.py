import os
import subprocess
import sys
import tempfile
import unittest
from argparse import Namespace
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import ldap3
from ldap3.protocol.rfc4512 import DsaInfo

from powerview.lib.adws.core.server import Server as ADWSServer
from powerview.lib.adws import nmf
from powerview.utils import connections
from powerview.utils.connections import CONNECTION, clear_schema_cache


def _make_dsa_info(forest_dn="DC=example,DC=test", schema_entry="CN=Aggregate,CN=Schema,CN=Configuration,DC=example,DC=test"):
    attrs = {
        "rootDomainNamingContext": [forest_dn],
        "defaultNamingContext": [forest_dn],
        "subschemaSubentry": [schema_entry],
        "ldapServiceName": ["example.test:dc01$@EXAMPLE.TEST"],
    }
    raw = {k: [v.encode("utf-8") for v in vals] for k, vals in attrs.items()}
    return DsaInfo(attrs, raw)


class StartupAndSchemaCacheTests(unittest.TestCase):
    def setUp(self):
        clear_schema_cache(include_disk=False)
        self.addCleanup(clear_schema_cache, include_disk=False)

    def test_schema_cache_in_memory_skips_repeat_fetch(self):
        sample_schema = ldap3.Server("offline", get_info=ldap3.OFFLINE_AD_2012_R2).schema
        conn = CONNECTION.__new__(CONNECTION)
        conn.args = Namespace(no_cache=True)

        with tempfile.TemporaryDirectory() as home:
            with patch("os.path.expanduser", return_value=home):
                s1 = ldap3.Server("dc.example.test", get_info=ldap3.DSA, formatter=CONNECTION._get_formatter())
                s1._dsa_info = _make_dsa_info()
                s1._get_schema_info = MagicMock(side_effect=lambda session: s1.attach_schema_info(sample_schema))
                session = SimpleNamespace(strategy=SimpleNamespace(no_real_dsa=False))

                conn._ensure_schema_info(s1, session)
                s1._get_schema_info.assert_called_once_with(session)
                self.assertIs(s1.schema, sample_schema)

                s2 = ldap3.Server("dc2.example.test", get_info=ldap3.DSA, formatter=CONNECTION._get_formatter())
                s2._dsa_info = _make_dsa_info()
                s2._get_schema_info = MagicMock(side_effect=AssertionError("should not re-fetch schema"))

                conn._ensure_schema_info(s2, session)
                s2._get_schema_info.assert_not_called()
                self.assertIs(s2.schema, sample_schema)

    def test_schema_cache_disk_roundtrip_and_corrupt_file_fallback(self):
        sample_schema = ldap3.Server("offline", get_info=ldap3.OFFLINE_AD_2012_R2).schema
        conn = CONNECTION.__new__(CONNECTION)
        conn.args = Namespace(no_cache=False)
        session = SimpleNamespace(strategy=SimpleNamespace(no_real_dsa=False))

        with tempfile.TemporaryDirectory() as home:
            with patch("os.path.expanduser", return_value=home):
                s1 = ldap3.Server("dc.example.test", get_info=ldap3.DSA, formatter=CONNECTION._get_formatter())
                s1._dsa_info = _make_dsa_info()
                s1._get_schema_info = MagicMock(side_effect=lambda sess: s1.attach_schema_info(sample_schema))

                conn._ensure_schema_info(s1, session)
                s1._get_schema_info.assert_called_once()

                # Clear in-memory cache and ensure disk cache serves the next run
                clear_schema_cache(include_disk=False)
                s2 = ldap3.Server("dc.example.test", get_info=ldap3.DSA, formatter=CONNECTION._get_formatter())
                s2._dsa_info = _make_dsa_info()
                s2._get_schema_info = MagicMock(side_effect=AssertionError("disk cache should have hit"))

                conn._ensure_schema_info(s2, session)
                s2._get_schema_info.assert_not_called()
                self.assertIsNotNone(s2.schema)
                self.assertTrue(s2.schema.is_valid())
                self.assertIn("sAMAccountName", s2.schema.attribute_types)

                # Corrupt disk cache and ensure graceful fallback to live fetch
                cache_key = connections._schema_cache_key(s2.info)
                cache_path = connections._schema_cache_path(cache_key)
                with open(cache_path, "w", encoding="utf-8") as f:
                    f.write("{corrupt json")
                clear_schema_cache(include_disk=False)

                s3 = ldap3.Server("dc.example.test", get_info=ldap3.DSA, formatter=CONNECTION._get_formatter())
                s3._dsa_info = _make_dsa_info()
                s3._get_schema_info = MagicMock(side_effect=lambda sess: s3.attach_schema_info(sample_schema))

                conn._ensure_schema_info(s3, session)
                s3._get_schema_info.assert_called_once()
                self.assertIs(s3.schema, sample_schema)

    def test_schema_cache_attaches_to_adws_server(self):
        sample_schema = ldap3.Server("offline", get_info=ldap3.OFFLINE_AD_2012_R2).schema
        conn = CONNECTION.__new__(CONNECTION)
        conn.args = Namespace(no_cache=True)

        dsa = _make_dsa_info()
        key = connections._schema_cache_key(dsa)
        connections._store_cached_schema(key, sample_schema, use_disk=False)

        adws_server = ADWSServer("dc.example.test", get_info=ldap3.DSA, formatter=CONNECTION._get_formatter())
        adws_server._dsa_info = dsa
        adws_server._get_schema_info = MagicMock(side_effect=AssertionError("should attach cached schema"))

        conn._ensure_schema_info(adws_server, SimpleNamespace())
        adws_server._get_schema_info.assert_not_called()
        self.assertIs(adws_server.schema, sample_schema)

    def test_metadata_getters_cached_and_invalidated_on_server_change(self):
        conn = CONNECTION.__new__(CONNECTION)
        conn.domain = "fallback.test"

        info1 = MagicMock()
        info1.to_json.return_value = '{"raw": {"defaultNamingContext": ["DC=one,DC=test"]}}'
        info1.other = {"defaultNamingContext": ["DC=one,DC=test"]}
        schema1 = MagicMock()
        schema1.to_json.return_value = '{"schema_entry": "CN=Schema1"}'
        conn.ldap_server = SimpleNamespace(info=info1, schema=schema1)

        first_info = conn.get_server_info()
        second_info = conn.get_server_info()
        self.assertIs(first_info, second_info)
        info1.to_json.assert_called_once()

        first_schema = conn.get_schema_info()
        second_schema = conn.get_schema_info()
        self.assertIs(first_schema, second_schema)
        schema1.to_json.assert_called_once()

        self.assertEqual(conn.get_domain(), "one.test")
        self.assertEqual(conn.get_domain(), "one.test")

        # Replacing ldap_server invalidates all cached metadata
        info2 = MagicMock()
        info2.to_json.return_value = '{"raw": {"defaultNamingContext": ["DC=two,DC=test"]}}'
        info2.other = {"defaultNamingContext": ["DC=two,DC=test"]}
        schema2 = MagicMock()
        schema2.to_json.return_value = '{"schema_entry": "CN=Schema2"}'
        conn.ldap_server = SimpleNamespace(info=info2, schema=schema2)

        self.assertEqual(conn.get_domain(), "two.test")
        self.assertEqual(conn.get_server_info()["raw"]["defaultNamingContext"], ["DC=two,DC=test"])
        self.assertEqual(conn.get_schema_info()["schema_entry"], "CN=Schema2")

    def test_formatter_and_nmf_record_types_are_reused_constants(self):
        self.assertIs(CONNECTION._get_formatter(), CONNECTION._get_formatter())
        self.assertIs(CONNECTION._get_formatter(), connections._LDAP_FORMATTERS)
        self.assertIs(nmf._NMF_RECORD_TYPES[0x6], nmf.NMFSizedEnvelope)

    def test_kerberos_skips_ccache_disk_read_and_temp_file_on_spnego_and_cached_gssapi_failure(self):
        conn = CONNECTION.__new__(CONNECTION)
        conn.args = Namespace(ldap_timeout=10, no_cache=True)
        conn.use_gc_ldaps = False
        conn.use_ldaps = True
        conn.use_ldap = False
        conn.use_gc = False
        conn.port = 636
        conn.domain = "example.test"
        conn.no_pass = False
        conn.channel_binding = False
        conn.sign_and_seal = False
        conn.sign_and_seal_supported = False
        conn.channel_binding_supported = False
        conn.TGT = {"KDC_REP": b"tgt", "oldSessionKey": b"old", "sessionKey": b"new"}
        conn.TGS = {"KDC_REP": b"tgs", "oldSessionKey": b"old", "sessionKey": b"new"}
        conn._new_ldap3_connection = MagicMock(return_value=MagicMock())
        conn._kerberos_spnego_fallback = MagicMock(return_value=False)
        conn._set_session_security_state = MagicMock()

        server = SimpleNamespace(ssl=True)
        with (
            patch.dict(os.environ, {"KRB5CCNAME": "/nonexistent/ccache"}),
            patch("impacket.krb5.ccache.CCache.loadFile", side_effect=AssertionError("should not read disk ccache")),
            patch("powerview.utils.connections.tempfile.NamedTemporaryFile", side_effect=AssertionError("should not create temp ccache")),
            patch.object(ldap3, "Server", return_value=server),
        ):
            conn.init_ldap_kerberos("dc.example.test", tls=object(), domain="example.test", username="alice")

        conn._kerberos_spnego_fallback.assert_called_once()

        # Now test caching native GSSAPI failure -> subsequent call skips temp ccache creation
        conn2 = CONNECTION.__new__(CONNECTION)
        conn2.args = Namespace(ldap_timeout=10, no_cache=True)
        conn2.use_gc_ldaps = False
        conn2.use_ldaps = True
        conn2.use_ldap = False
        conn2.use_gc = False
        conn2.port = 636
        conn2.domain = "example.test"
        conn2.no_pass = False
        conn2.channel_binding = True
        conn2.sign_and_seal = False
        conn2.sign_and_seal_supported = False
        conn2.channel_binding_supported = False
        conn2.TGT = {"KDC_REP": b"tgt", "oldSessionKey": b"old", "sessionKey": b"new"}
        conn2.TGS = {"KDC_REP": b"tgs", "oldSessionKey": b"old", "sessionKey": b"new"}
        failing_sess = MagicMock()
        failing_sess.bind.side_effect = ldap3.core.exceptions.LDAPAuthMethodNotSupportedResult()
        conn2._new_ldap3_connection = MagicMock(return_value=failing_sess)
        conn2._kerberos_spnego_fallback = MagicMock(return_value=True)
        conn2._set_session_security_state = MagicMock()

        with (
            patch.dict(os.environ, {}, clear=True),
            patch("impacket.krb5.ccache.CCache") as ccache_cls,
            patch.object(ldap3, "Server", return_value=server),
        ):
            ccache_cls.return_value.getCredential.return_value = None
            conn2.init_ldap_kerberos("dc.example.test", tls=object(), domain="example.test", username="alice")

        self.assertFalse(conn2._native_gssapi_supported)

        # Second call should skip NamedTemporaryFile entirely and go directly to SPNEGO
        conn2._kerberos_spnego_fallback.reset_mock()
        with (
            patch.dict(os.environ, {}, clear=True),
            patch("powerview.utils.connections.tempfile.NamedTemporaryFile", side_effect=AssertionError("should skip temp ccache")),
            patch.object(ldap3, "Server", return_value=server),
        ):
            conn2.init_ldap_kerberos("dc.example.test", tls=object(), domain="example.test", username="alice")

        conn2._kerberos_spnego_fallback.assert_called_once()

    def test_lazy_imports_defer_heavy_modules(self):
        script = (
            "import sys, powerview, powerview.powerview; "
            "deferred = ["
            "'powerview.modules.ldapattack', 'powerview.modules.ca', 'powerview.modules.exchange', "
            "'powerview.modules.sccm', 'powerview.modules.gpo', 'powerview.modules.kerberoast', "
            "'powerview.modules.asreproast', 'powerview.modules.shadowcred', 'powerview.lib.tsts', "
            "'powerview.lib.reg', 'powerview.lib.samr', 'chardet', 'powerview.lib.adws.core.connection', "
            "'impacket.dcerpc.v5.dcom.wmi', 'impacket.dcerpc.v5.srvs', 'powerview.lib.ldapx'"
            "]; "
            "loaded = [m for m in deferred if m in sys.modules]; "
            "assert not loaded, f'Unexpected eager imports: {loaded}'"
        )
        proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)

    def test_web_and_accesscontrol_do_not_import_ldapattack_and_impacket_debug_is_silenced(self):
        script = (
            "import logging, sys, tempfile; "
            "from powerview.utils.logging import LOG; "
            "tmp = tempfile.TemporaryDirectory(); "
            "LOG('test', root_folder=tmp.name).setup_logger('DEBUG'); "
            "assert logging.getLogger('impacket').level == logging.INFO; "
            "import powerview.utils.accesscontrol, powerview.web.api.server; "
            "assert 'powerview.modules.ldapattack' not in sys.modules; "
            "assert 'impacket.examples.ntlmrelayx.attacks' not in sys.modules; "
            "tmp.cleanup()"
        )
        proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)


if __name__ == "__main__":
    unittest.main()
