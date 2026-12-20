import datetime
import inspect
import socket
import struct
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from dateutil.relativedelta import relativedelta
from ldap3.utils.ciDict import CaseInsensitiveDict

from powerview.lib.adws import ACCOUNT_MANAGEMENT, ENUMERATION, RESOURCE, RESOURCE_FACTORY
from powerview.lib.adws.core.connection import Connection as ADWSConnection
from powerview.lib.ldap3.extend import CustomStandardExtendedOperations
from powerview.lib.resolver import LDAP, _ymd_diff
from powerview.utils import session as session_mod
from powerview.utils.helpers import get_user_sids
from powerview.utils.query_cache import QueryCache


def _encode_sid(sid_str):
    parts = sid_str.split("-")
    revision = int(parts[1])
    authority = int(parts[2])
    sub_auths = [int(p) for p in parts[3:]]
    header = struct.pack(">BB", revision, len(sub_auths)) + authority.to_bytes(6, "big")
    body = b"".join(struct.pack("<I", sa) for sa in sub_auths)
    return header + body


class TimestampOptimizationTests(unittest.TestCase):
    def test_ymd_diff_matches_relativedelta_across_edge_cases(self):
        utc = datetime.timezone.utc
        pairs = [
            (datetime.datetime(2020, 1, 31, 12, 0, 0, tzinfo=utc), datetime.datetime(2020, 2, 29, 12, 0, 0, tzinfo=utc)),
            (datetime.datetime(2021, 1, 31, 12, 0, 0, tzinfo=utc), datetime.datetime(2021, 2, 28, 12, 0, 0, tzinfo=utc)),
            (datetime.datetime(2021, 1, 31, 12, 0, 0, tzinfo=utc), datetime.datetime(2021, 3, 1, 12, 0, 0, tzinfo=utc)),
            (datetime.datetime(2020, 2, 29, 23, 59, 59, tzinfo=utc), datetime.datetime(2021, 3, 1, 0, 0, 0, tzinfo=utc)),
            (datetime.datetime(2019, 12, 31, 15, 30, 0, tzinfo=utc), datetime.datetime(2026, 12, 20, 10, 0, 0, tzinfo=utc)),
            (datetime.datetime(2026, 5, 10, 14, 0, 0, tzinfo=utc), datetime.datetime(2026, 5, 11, 13, 59, 59, tzinfo=utc)),
            (datetime.datetime(2026, 5, 10, 14, 0, 0, tzinfo=utc), datetime.datetime(2026, 5, 11, 14, 0, 0, tzinfo=utc)),
            (datetime.datetime(2024, 3, 31, 8, 0, 0, tzinfo=utc), datetime.datetime(2024, 5, 1, 7, 59, 0, tzinfo=utc)),
            (datetime.datetime(2026, 1, 1, 0, 0, 0, tzinfo=utc), datetime.datetime(2026, 1, 1, 0, 0, 0, tzinfo=utc)),
        ]
        for start, end in pairs:
            with self.subTest(start=start, end=end):
                rd = relativedelta(end, start)
                self.assertEqual(_ymd_diff(start, end), (rd.years, rd.months, rd.days))

    def test_resolve_generalized_time_formats_and_invalid_values(self):
        res1 = LDAP.resolve_generalized_time("20200115123456.0Z")
        self.assertTrue(res1.startswith("15/01/2020 12:34:56 ("))
        res2 = LDAP.resolve_generalized_time(b"20200115123456Z")
        self.assertTrue(res2.startswith("15/01/2020 12:34:56 ("))
        res3 = LDAP.resolve_generalized_time("20200115123456.123456Z")
        self.assertTrue(res3.startswith("15/01/2020 12:34:56 ("))
        self.assertEqual(LDAP.resolve_generalized_time("not-a-timestamp"), "not-a-timestamp")
        self.assertEqual(LDAP.resolve_generalized_time("20201399123456Z"), "20201399123456Z")


class QueryCacheAndPagedSearchOptimizationTests(unittest.TestCase):
    def test_default_paged_size_is_1000(self):
        sig = inspect.signature(CustomStandardExtendedOperations.paged_search)
        self.assertEqual(sig.parameters["paged_size"].default, 1000)

    def test_fast_clone_preserves_case_insensitive_dict_and_isolates_mutations(self):
        cache = QueryCache()
        attrs = CaseInsensitiveDict({"sAMAccountName": "alice", "memberOf": ["CN=G1,DC=test"]})
        entry = {"type": "searchResEntry", "dn": "CN=alice,DC=test", "attributes": attrs}
        cache.put("DC=test", "(objectClass=user)", "SUBTREE", ["sAMAccountName"], "dc.test", [entry])

        # Mutate caller's original structure
        attrs["sAMAccountName"] = "mutated"
        attrs["memberOf"].append("CN=G2,DC=test")

        hit = cache.get("DC=test", "(objectClass=user)", "SUBTREE", ["sAMAccountName"], "dc.test")
        self.assertIsInstance(hit[0]["attributes"], CaseInsensitiveDict)
        self.assertEqual(hit[0]["attributes"]["samaccountname"], "alice")
        self.assertEqual(hit[0]["attributes"]["memberOf"], ["CN=G1,DC=test"])

        # Mutate returned copy and verify cache remains untouched
        hit[0]["attributes"]["memberOf"].append("CN=G3,DC=test")
        hit2 = cache.get("DC=test", "(objectClass=user)", "SUBTREE", ["sAMAccountName"], "dc.test")
        self.assertEqual(hit2[0]["attributes"]["memberOf"], ["CN=G1,DC=test"])

    def test_vulnerability_findings_are_cached_and_not_recomputed_on_cache_hit(self):
        conn = SimpleNamespace(user="alice")
        server = SimpleNamespace(host="dc.example.test", custom_formatter={})
        ops = CustomStandardExtendedOperations(conn, server=server, no_cache=False, no_vuln_check=False)
        ops.vulnerability_detector = MagicMock()
        ops.vulnerability_detector.detect_vulnerabilities.return_value = [
            {"id": "V1", "description": "Kerberoastable", "severity": "high"}
        ]
        raw_entry = [{"type": "searchResEntry", "dn": "CN=svc,DC=test", "attributes": {"sAMAccountName": "svc"}}]

        with patch("powerview.lib.ldap3.extend.paged_search_generator", return_value=iter(raw_entry)) as search:
            first = ops.paged_search("DC=test", "(sAMAccountName=svc)", attributes=["sAMAccountName"])
            second = ops.paged_search("DC=test", "(sAMAccountName=svc)", attributes=["sAMAccountName"])
            third_no_vuln = ops.paged_search("DC=test", "(sAMAccountName=svc)", attributes=["sAMAccountName"], no_vuln_check=True)

        self.assertEqual(search.call_count, 1)
        # Detector ran ONCE on cache miss, ZERO times on cache hit
        self.assertEqual(ops.vulnerability_detector.detect_vulnerabilities.call_count, 1)
        self.assertEqual(first[0]["attributes"]["vulnerabilities"], ["[V1] Kerberoastable (HIGH)"])
        self.assertEqual(second[0]["attributes"]["vulnerabilities"], ["[V1] Kerberoastable (HIGH)"])
        self.assertNotIn("vulnerabilities", third_no_vuln[0]["attributes"])

    def test_vuln_cache_populates_lazily_if_first_query_skipped_vuln_check(self):
        conn = SimpleNamespace(user="alice")
        server = SimpleNamespace(host="dc.example.test", custom_formatter={})
        ops = CustomStandardExtendedOperations(conn, server=server, no_cache=False, no_vuln_check=False)
        ops.vulnerability_detector = MagicMock()
        ops.vulnerability_detector.detect_vulnerabilities.return_value = [
            {"id": "V2", "description": "AS-REP", "severity": "medium"}
        ]
        raw_entry = [{"type": "searchResEntry", "dn": "CN=u1,DC=test", "attributes": {"sAMAccountName": "u1"}}]

        with patch("powerview.lib.ldap3.extend.paged_search_generator", return_value=iter(raw_entry)):
            r1 = ops.paged_search("DC=test", "(sAMAccountName=u1)", attributes=["sAMAccountName"], no_vuln_check=True)
            r2 = ops.paged_search("DC=test", "(sAMAccountName=u1)", attributes=["sAMAccountName"], no_vuln_check=False)
            r3 = ops.paged_search("DC=test", "(sAMAccountName=u1)", attributes=["sAMAccountName"], no_vuln_check=False)

        self.assertNotIn("vulnerabilities", r1[0]["attributes"])
        self.assertEqual(r2[0]["attributes"]["vulnerabilities"], ["[V2] AS-REP (MEDIUM)"])
        self.assertEqual(r3[0]["attributes"]["vulnerabilities"], ["[V2] AS-REP (MEDIUM)"])
        self.assertEqual(ops.vulnerability_detector.detect_vulnerabilities.call_count, 1)


class TokenGroupsOptimizationTests(unittest.TestCase):
    def test_get_user_sids_uses_single_base_tokengroups_search(self):
        domain_sid = "S-1-5-21-100-200-300"
        user_sid = f"{domain_sid}-1105"
        nested_sid_bytes = _encode_sid(f"{domain_sid}-512")
        direct_sid_str = f"{domain_sid}-1200"

        calls = []

        def fake_paged_search(**kwargs):
            calls.append(kwargs)
            if kwargs["search_scope"] == "SUBTREE":
                return iter([
                    {
                        "dn": "CN=alice,CN=Users,DC=example,DC=test",
                        "attributes": {
                            "distinguishedName": "CN=alice,CN=Users,DC=example,DC=test",
                            "objectSid": user_sid,
                        },
                    }
                ])
            self.assertEqual(kwargs["search_scope"], "BASE")
            self.assertEqual(kwargs["search_base"], "CN=alice,CN=Users,DC=example,DC=test")
            self.assertEqual(kwargs["attributes"], ["tokenGroups"])
            return iter([
                {
                    "attributes": {"tokenGroups": [nested_sid_bytes, direct_sid_str]},
                }
            ])

        ldap_session = SimpleNamespace(
            server=SimpleNamespace(info=SimpleNamespace(other={"defaultNamingContext": ["DC=example,DC=test"]})),
            extend=SimpleNamespace(standard=SimpleNamespace(paged_search=fake_paged_search)),
        )

        sids = set(get_user_sids(domain_sid, user_sid, ldap_session=ldap_session))
        self.assertEqual(len(calls), 2)
        self.assertIn(user_sid, sids)
        self.assertIn(f"{domain_sid}-512", sids)
        self.assertIn(direct_sid_str, sids)
        self.assertIn(f"{domain_sid}-513", sids)


class ADWSPersistentChannelTests(unittest.TestCase):
    def test_interleaved_search_and_modify_reuse_channels_without_reconnecting(self):
        server = SimpleNamespace(host="dc.example.test", port=9389, resource=ENUMERATION, schema=None, custom_formatter=None, custom_validator=None)
        conn = ADWSConnection(server, "alice", "Password123!", "example.test", "", "", check_names=False)

        pairs = [socket.socketpair() for _ in range(4)]
        for s1, s2 in pairs:
            self.addCleanup(s1.close)
            self.addCleanup(s2.close)
        pair_iter = iter(pairs)
        opened_resources = []

        def fake_socket(*args, **kwargs):
            s1, _ = next(pair_iter)
            wrapper = MagicMock(wraps=s1)
            wrapper.connect = MagicMock()
            wrapper.settimeout = MagicMock()
            wrapper.getpeername = s1.getpeername
            wrapper.shutdown = s1.shutdown
            wrapper.close = s1.close
            return wrapper

        def make_nmf(nns, fqdn, port):
            nmf = MagicMock()
            nmf._sock = nns._sock
            nmf.connect.side_effect = lambda res: opened_resources.append(res)
            return nmf

        with (
            patch("powerview.lib.adws.core.connection.socket.socket", side_effect=fake_socket),
            patch.object(conn, "_create_NNS_from_auth", side_effect=lambda s: SimpleNamespace(_sock=s)),
            patch("powerview.lib.adws.core.connection.NMFConnection", side_effect=make_nmf),
        ):
            conn.connect(ENUMERATION)
            conn._ensure_channel(RESOURCE)
            conn._ensure_channel(ENUMERATION)
            conn._ensure_channel(RESOURCE)
            conn._ensure_channel(RESOURCE_FACTORY)
            conn._ensure_channel(ACCOUNT_MANAGEMENT)
            conn._ensure_channel(ENUMERATION)
            conn._ensure_channel(RESOURCE)

            # Each endpoint opened exactly ONCE despite 8 switches
            self.assertEqual(
                opened_resources,
                [
                    "Windows/Enumeration",
                    "Windows/Resource",
                    "Windows/ResourceFactory",
                    "Windows/AccountManagement",
                ],
            )
            self.assertEqual(len(conn._channels), 4)

            # unbind() closes all 4 channels
            conn.unbind()
            self.assertEqual(conn._channels, {})
            self.assertIsNone(conn.socket)
            self.assertIsNone(conn.nmf)
            self.assertTrue(conn.closed)
            for s1, _ in pairs:
                self.assertEqual(s1.fileno(), -1)


class SessionLockFastPathTests(unittest.TestCase):
    def test_existing_session_lock_skips_global_creation_lock(self):
        owner = SimpleNamespace()
        first = session_mod.session_lock(owner)
        failing_lock = MagicMock()
        failing_lock.__enter__.side_effect = AssertionError("should not acquire _creation_lock on fast path")
        with patch.object(session_mod, "_creation_lock", failing_lock):
            second = session_mod.session_lock(owner)
        self.assertIs(first, second)


if __name__ == "__main__":
    unittest.main()
