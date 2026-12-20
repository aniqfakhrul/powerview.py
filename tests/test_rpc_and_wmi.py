import threading
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

from impacket.dcerpc.v5 import rrp, scmr
from impacket.smbconnection import SessionError

from powerview.modules.ca import CAEnum
from powerview.modules.smbclient import SMBClient
from powerview.powerview import PowerView
from powerview.utils.connections import CONNECTION


def _make_connection(**overrides):
    conn = CONNECTION.__new__(CONNECTION)
    conn.args = SimpleNamespace(stack_trace=False)
    conn.stack_trace = False
    conn.username = "alice"
    conn.password = "Secret123!"
    conn.domain = "corp.local"
    conn.auth_domain = "corp.local"
    conn.lmhash = ""
    conn.nthash = ""
    conn.auth_aes_key = None
    conn.TGT = None
    conn.TGS = None
    conn.use_kerberos = False
    conn.kdcHost = "dc01.corp.local"
    conn.dc_ip = "10.0.0.10"
    conn.nameserver = "10.0.0.10"
    conn.use_system_ns = False
    conn._smb_pool = MagicMock()
    conn._wmi_sessions = []
    conn._wmi_lock = threading.Lock()
    conn.dcom = None
    conn.wmi_conn = None
    for k, v in overrides.items():
        setattr(conn, k, v)
    return conn


class RpcMultiplexAndWmiTests(unittest.TestCase):
    def test_named_pipe_multiplexes_over_pooled_smb_and_locks_io(self):
        conn = _make_connection()
        smb_lock = threading.Lock()
        pooled_smb = SimpleNamespace(_smb_lock=smb_lock)
        conn.init_smb_session = MagicMock(return_value=pooled_smb)

        lock_held_during_connect = []
        fake_dce = MagicMock()

        fake_transport = MagicMock()
        def _orig_connect():
            lock_held_during_connect.append(smb_lock.locked())
        fake_transport.connect = _orig_connect
        fake_transport.send = MagicMock()
        fake_transport.recv = MagicMock()
        fake_transport.disconnect = MagicMock()

        def _dce_connect():
            fake_transport.connect()
        fake_dce.connect.side_effect = _dce_connect
        fake_transport.get_dce_rpc.return_value = fake_dce

        with patch("powerview.utils.connections.transport.DCERPCTransportFactory", return_value=fake_transport):
            dce = conn.connectRPCTransport(
                host="10.0.0.20",
                stringBindings=r"ncacn_np:10.0.0.20[\pipe\wkssvc]",
                interface_uuid="uuid-1",
                timeout=7,
            )

        self.assertIs(dce, fake_dce)
        conn.init_smb_session.assert_called_once_with(
            "10.0.0.20", timeout=7, force_new=False, show_exceptions=False
        )
        fake_transport.set_connect_timeout.assert_called_once_with(7)
        fake_transport.set_smb_connection.assert_called_once_with(pooled_smb)
        self.assertEqual(lock_held_during_connect, [True])
        fake_dce.bind.assert_called_once_with("uuid-1")

    def test_named_pipe_retries_once_on_stale_pooled_smb_oserror(self):
        conn = _make_connection()
        stale_smb = SimpleNamespace(_smb_lock=threading.Lock())
        fresh_smb = SimpleNamespace(_smb_lock=threading.Lock())
        conn.init_smb_session = MagicMock(side_effect=[stale_smb, fresh_smb])

        first_dce = MagicMock()
        first_dce.connect.side_effect = BrokenPipeError("stale")
        second_dce = MagicMock()

        t1 = MagicMock()
        t1.get_dce_rpc.return_value = first_dce
        t2 = MagicMock()
        t2.get_dce_rpc.return_value = second_dce

        with patch("powerview.utils.connections.transport.DCERPCTransportFactory", side_effect=[t1, t2]):
            dce = conn.connectRPCTransport(
                host="10.0.0.20",
                stringBindings=r"ncacn_np:10.0.0.20[\pipe\svcctl]",
                interface_uuid="uuid-2",
            )

        self.assertIs(dce, second_dce)
        first_dce.disconnect.assert_called_once()
        conn._smb_pool.invalidate_connection.assert_called_once_with(stale_smb)
        self.assertEqual(conn.init_smb_session.call_count, 2)
        self.assertTrue(conn.init_smb_session.call_args_list[1].kwargs["force_new"])

    def test_auth_false_does_not_force_kerberos_authn_or_pooled_smb(self):
        conn = _make_connection(use_kerberos=True)
        conn.init_smb_session = MagicMock()

        fake_dce = MagicMock()
        fake_transport = MagicMock()
        fake_transport.get_dce_rpc.return_value = fake_dce

        with patch("powerview.utils.connections.transport.DCERPCTransportFactory", return_value=fake_transport):
            dce = conn.connectRPCTransport(
                host="10.0.0.20",
                stringBindings=r"ncacn_np:10.0.0.20[\pipe\lsarpc]",
                auth=False,
                set_authn=True,
                timeout=4,
            )

        self.assertIs(dce, fake_dce)
        conn.init_smb_session.assert_not_called()
        fake_transport.set_kerberos.assert_not_called()
        fake_dce.set_auth_type.assert_not_called()
        fake_dce.set_auth_level.assert_not_called()

    def test_wmi_sessions_tracked_independently_and_targeted_disconnect(self):
        conn = _make_connection()
        dcom1, wmi1 = MagicMock(), MagicMock()
        dcom2, wmi2 = MagicMock(), MagicMock()
        login1, login2 = MagicMock(), MagicMock()
        login1.NTLMLogin.return_value = wmi1
        login2.NTLMLogin.return_value = wmi2

        with patch("powerview.utils.connections.DCOMConnection", side_effect=[dcom1, dcom2]), \
             patch("powerview.utils.connections.wmi.IWbemLevel1Login", side_effect=[login1, login2]):
            r1 = conn.init_wmi_session("host1.corp.local")
            r2 = conn.init_wmi_session("host2.corp.local")

        self.assertEqual(r1, (dcom1, wmi1))
        self.assertEqual(r2, (dcom2, wmi2))
        self.assertEqual(len(conn._wmi_sessions), 2)

        conn.disconnect_wmi_session(dcom=dcom1, wmi_conn=wmi1)
        wmi1.RemRelease.assert_called_once()
        dcom1.disconnect.assert_called_once()
        wmi2.RemRelease.assert_not_called()
        dcom2.disconnect.assert_not_called()

        conn.disconnect_wmi_session()
        wmi2.RemRelease.assert_called_once()
        dcom2.disconnect.assert_called_once()
        self.assertEqual(conn._wmi_sessions, [])


class RpcCallerBugFixTests(unittest.TestCase):
    def _make_pv(self):
        pv = PowerView.__new__(PowerView)
        pv.args = SimpleNamespace(stack_trace=False)
        pv.conn = MagicMock()
        pv.use_kerberos = False
        pv.nameserver = "10.0.0.10"
        pv.use_system_nameserver = False
        return pv

    def test_enable_efsrpc_returns_false_on_exception(self):
        pv = self._make_pv()
        pv.conn.get_dynamic_endpoint.side_effect = RuntimeError("EPM unreachable")
        self.assertFalse(pv.enable_efsrpc(computer="10.0.0.20"))

    def test_get_netloggedon_reraises_non_access_denied_and_disconnects(self):
        pv = self._make_pv()
        fake_dce = MagicMock()
        pv.conn.connectRPCTransport.return_value = fake_dce

        with patch("powerview.powerview.wkst.hNetrWkstaUserEnum", side_effect=RuntimeError("RPC_S_SERVER_UNAVAILABLE")):
            with self.assertRaises(RuntimeError):
                pv.get_netloggedon("10.0.0.20")
        fake_dce.disconnect.assert_called_once()

    def test_get_netcomputerinfo_reraises_non_access_denied_and_disconnects(self):
        pv = self._make_pv()
        fake_dce = MagicMock()
        pv.conn.connectRPCTransport.return_value = fake_dce

        with patch("powerview.powerview.wkst.hNetrWkstaGetInfo", side_effect=RuntimeError("RPC_S_CALL_FAILED")):
            with self.assertRaises(RuntimeError):
                pv.get_netcomputerinfo("10.0.0.20")
        fake_dce.disconnect.assert_called_once()

    def test_add_netservice_uses_rpc_smb_session_key_and_disconnects(self):
        pv = self._make_pv()
        smb_conn = MagicMock()
        smb_conn.getSessionKey.return_value = b"0123456789abcdef"
        rpc_transport = MagicMock()
        rpc_transport.get_smb_connection.return_value = smb_conn
        fake_dce = MagicMock()
        fake_dce.get_rpc_transport.return_value = rpc_transport
        pv.conn.connectRPCTransport.return_value = fake_dce

        with patch("powerview.powerview.scmr.hROpenSCManagerW", return_value={"lpScHandle": "scm"}), \
             patch("powerview.powerview.scmr.hRCreateServiceW", return_value={"ErrorCode": 0, "lpServiceHandle": "svc"}) as create_svc, \
             patch("powerview.powerview.scmr.hRCloseServiceHandle"), \
             patch("powerview.powerview.encryptSecret", return_value=b"ENC") as enc:
            ok = pv.add_netservice("10.0.0.20", "MySvc", "My Service", r"C:\svc.exe", password="pw")

        self.assertTrue(ok)
        pv.conn.init_smb_session.assert_not_called()
        enc.assert_called_once()
        self.assertEqual(enc.call_args.args[0], b"0123456789abcdef")
        self.assertEqual(create_svc.call_args.kwargs["lpPassword"], b"ENC")
        fake_dce.disconnect.assert_called_once()

    def test_get_namedpipes_disconnects_and_passes_timeout(self):
        pv = self._make_pv()
        unauth_dce = MagicMock()
        auth_dce = MagicMock()
        pv.conn.connectRPCTransport.side_effect = [None, auth_dce]
        args = SimpleNamespace(computer="10.0.0.20", computername=None, server=None, name="samr", timeout=3, threads=1)

        entries = pv.get_namedpipes(args)
        self.assertEqual(len(entries), 1)
        auth_dce.disconnect.assert_called_once()
        for call in pv.conn.connectRPCTransport.call_args_list:
            self.assertEqual(call.kwargs["timeout"], 3)

    def test_get_localuser_reuses_single_samr_connection_for_multiple_identities(self):
        pv = self._make_pv()
        user_info = {
            "UserName": "u", "FullName": "", "HomeDirectory": "", "WorkStations": "",
            "AdminComment": "", "UserAccountControl": 0, "PasswordLastSet": 0,
            "PasswordMustChange": 0, "LastLogon": 0, "LogonCount": 0,
            "LocalGroups": [], "GlobalGroups": [],
        }
        fake_dce = MagicMock()
        with patch("powerview.powerview.SamrObject") as samr_cls, \
             patch("powerview.powerview.samr.hSamrCloseHandle") as close_h, \
             patch("powerview.powerview.get_time_string", return_value="Never"):
            inst = samr_cls.return_value
            inst.connect.return_value = fake_dce
            inst.open_handle.return_value = "samr-handle"
            inst.get_object_rid.side_effect = [500, 1001]
            inst.get_local_user.return_value = user_info

            entries = pv.get_localuser("10.0.0.20", identity=["Administrator", "alice"])

        self.assertEqual(len(entries), 2)
        inst.connect.assert_called_once()
        inst.open_handle.assert_called_once()
        close_h.assert_called_once_with(fake_dce, "samr-handle")
        fake_dce.disconnect.assert_called_once()

    def test_ca_get_rrp_config_binds_once_and_disconnects_on_error(self):
        pv = self._make_pv()
        pv.conn.nameserver = "10.0.0.10"
        pv.conn.use_system_ns = False
        fake_dce = MagicMock()
        pv.conn.connectRPCTransport.side_effect = [SessionError(0xC0000022), fake_dce]

        ca = CAEnum.__new__(CAEnum)
        ca.powerview = pv

        with patch("powerview.modules.ca.host2ip", return_value="10.0.0.30"), \
             patch("powerview.modules.ca.rrp.hOpenLocalMachine", side_effect=RuntimeError("reg fail")):
            with self.assertRaises(ValueError):
                ca.get_rrp_config("ca01.corp.local", "CorpCA")

        self.assertEqual(pv.conn.connectRPCTransport.call_count, 2)
        self.assertEqual(pv.conn.connectRPCTransport.call_args.kwargs["interface_uuid"], rrp.MSRPC_UUID_RRP)
        fake_dce.connect.assert_not_called()
        fake_dce.bind.assert_not_called()
        fake_dce.disconnect.assert_called_once()

    def test_smbclient_srvsvc_acquires_lock_and_disconnects(self):
        smb_lock = threading.Lock()
        lock_states = []
        raw_client = SimpleNamespace(
            getRemoteName=lambda: "host",
            getRemoteHost=lambda: "10.0.0.20",
            _smb_lock=smb_lock,
        )
        client = SMBClient(raw_client)
        fake_dce = MagicMock()
        fake_transport = MagicMock()
        fake_transport.get_dce_rpc.return_value = fake_dce

        def _fake_add(dce, level, info):
            lock_states.append(smb_lock.locked())
            return {"ErrorCode": 0}

        with patch("powerview.modules.smbclient.transport.SMBTransport", return_value=fake_transport), \
             patch("powerview.modules.smbclient.srvs.hNetrShareAdd", side_effect=_fake_add):
            ok = client.add_share("TestShare", r"C:\Temp")

        self.assertTrue(ok)
        self.assertEqual(lock_states, [True])
        self.assertFalse(smb_lock.locked())
        fake_dce.disconnect.assert_called_once()


if __name__ == "__main__":
    unittest.main()
