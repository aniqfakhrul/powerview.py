import datetime
import hashlib
import ssl
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import ldap3
from ldap3.core.exceptions import LDAPInvalidCredentialsResult, LDAPStrongerAuthRequiredResult

from powerview.utils.connections import CONNECTION, ConnectionSetupError, tls_channel_binding_token
from powerview.utils.parsers import arg_parse

TARGET = 'example.test/alice:secret@10.0.0.1'
CB_ERROR = 'AcceptSecurityContext error, data 80090346, v65f4'


def parse(*flags):
    with patch('sys.argv', ['powerview', TARGET, *flags]):
        return arg_parse()


def make_conn(use_ssl=True, **overrides):
    conn = CONNECTION.__new__(CONNECTION)
    conn.args = SimpleNamespace(ldap_timeout=30)
    conn.use_ldaps = use_ssl
    conn.use_ldap = not use_ssl
    conn.use_gc = False
    conn.use_gc_ldaps = False
    conn.port = None
    conn.hashes = None
    conn.no_pass = False
    conn.auth_method = ldap3.NTLM
    conn.channel_binding = True
    conn.sign_and_seal = True
    conn.channel_binding_supported = True
    conn.sign_and_seal_supported = True
    conn.channel_binding_active = False
    conn.sign_and_seal_active = False
    for key, value in overrides.items():
        setattr(conn, key, value)
    return conn


class ParserTests(unittest.TestCase):
    def test_hash_input_preserves_both_halves_and_accepts_nt_only(self):
        lm, nt = 'a' * 32, 'b' * 32
        args = parse('--hashes', f'{lm}:{nt}')
        self.assertEqual(args.lmhash, lm.upper())
        self.assertEqual(args.nthash, nt.upper())
        for value in (nt, ':' + nt):
            self.assertEqual(parse('--hashes', value).nthash, nt.upper())

    def test_aes_key_enables_kerberos_in_the_parsed_configuration(self):
        self.assertTrue(parse('--aes-key', 'a' * 32).use_kerberos)

    def test_adws_rejects_simple_auth_instead_of_silently_using_ntlm(self):
        connection = CONNECTION(parse('--use-adws', '--use-simple-auth', '-q', 'Get-Domain'))
        self.addCleanup(connection.close)
        with patch.object(connection, 'init_adws_session', side_effect=AssertionError('unexpected network access')):
            with self.assertRaisesRegex(ConnectionSetupError, 'SIMPLE.*ADWS'):
                connection.init_ldap_session()

    def test_channel_binding_and_sign_and_seal_are_on_by_default(self):
        args = parse()
        self.assertTrue(args.channel_binding)
        self.assertTrue(args.sign_and_seal)

    def test_no_flags_opt_out(self):
        args = parse('--no-channel-binding', '--no-sign-and-seal')
        self.assertFalse(args.channel_binding)
        self.assertFalse(args.sign_and_seal)

    def test_opt_outs_combine_with_auth_types(self):
        args = parse('--use-simple-auth', '--no-channel-binding', '--no-sign-and-seal')
        self.assertTrue(args.use_simple_auth)
        self.assertFalse(args.channel_binding)


class SecurityKwargsTests(unittest.TestCase):
    def test_ntlm_gets_channel_binding_over_tls_and_sealing_over_plain_ldap(self):
        conn = make_conn()
        self.assertEqual(conn._security_kwargs(True, ldap3.NTLM), {'channel_binding': ldap3.TLS_CHANNEL_BINDING})
        self.assertEqual(conn._security_kwargs(False, ldap3.NTLM), {'session_security': ldap3.ENCRYPT})

    def test_kerberos_gets_sealing_only_on_plain_ldap(self):
        conn = make_conn()
        self.assertEqual(conn._security_kwargs(True, ldap3.SASL, ldap3.KERBEROS), {})
        self.assertEqual(conn._security_kwargs(False, ldap3.SASL, ldap3.KERBEROS), {'session_security': ldap3.ENCRYPT})

    def test_simple_and_certificate_binds_get_nothing(self):
        conn = make_conn()
        for use_ssl in (True, False):
            self.assertEqual(conn._security_kwargs(use_ssl, ldap3.SIMPLE), {})
            self.assertEqual(conn._security_kwargs(use_ssl, ldap3.SASL, ldap3.EXTERNAL), {})

    def test_opt_outs_and_overrides(self):
        conn = make_conn(channel_binding=False, sign_and_seal=False)
        self.assertEqual(conn._security_kwargs(True, ldap3.NTLM), {})
        self.assertEqual(conn._security_kwargs(False, ldap3.NTLM), {})
        conn = make_conn()
        self.assertEqual(conn._security_kwargs(True, ldap3.NTLM, channel_binding=False), {})
        self.assertEqual(conn._security_kwargs(False, ldap3.NTLM, sign_and_seal=False), {})

    def test_unsupported_ldap3_disables_both(self):
        conn = make_conn(channel_binding_supported=False, sign_and_seal_supported=False)
        self.assertEqual(conn._security_kwargs(True, ldap3.NTLM), {})
        self.assertEqual(conn._security_kwargs(False, ldap3.NTLM), {})

    def test_bare_instances_default_to_secure(self):
        conn = CONNECTION.__new__(CONNECTION)
        conn.channel_binding_supported = True
        conn.sign_and_seal_supported = True
        self.assertIn('channel_binding', conn._security_kwargs(True, ldap3.NTLM))


class ChannelBindingTokenTests(unittest.TestCase):
    def make_cert(self, algorithm):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'dc.example.test')])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
                .sign(key, getattr(hashes, algorithm)()))
        return cert.public_bytes(serialization.Encoding.DER)

    def expected(self, der, hash_name):
        application_data = b'tls-server-end-point:' + hashlib.new(hash_name, der).digest()
        return hashlib.md5(b'\x00' * 16 + len(application_data).to_bytes(4, 'little') + application_data).digest()

    def test_uses_the_certificate_signature_hash(self):
        der = self.make_cert('SHA384')
        self.assertEqual(tls_channel_binding_token(der), self.expected(der, 'sha384'))

    def test_sha256_certificate(self):
        der = self.make_cert('SHA256')
        self.assertEqual(tls_channel_binding_token(der), self.expected(der, 'sha256'))

    def test_md5_and_sha1_certificates_are_upgraded_to_sha256(self):
        # cryptography no longer signs with SHA-1
        from cryptography.hazmat.primitives import hashes
        der = self.make_cert('SHA256')
        for algorithm in (hashes.SHA1(), hashes.MD5()):
            with patch('cryptography.x509.load_der_x509_certificate', return_value=SimpleNamespace(signature_hash_algorithm=algorithm)):
                self.assertEqual(tls_channel_binding_token(der), self.expected(der, 'sha256'))


class LdapsTlsTests(unittest.TestCase):
    def make_session_conn(self):
        conn = make_conn()
        conn.use_kerberos = False
        conn.do_certificate = False
        conn.relay = False
        conn.use_adws = False
        conn.username, conn.password, conn.lmhash, conn.nthash = 'alice', 'secret', '', ''
        conn.domain, conn.targetDomain, conn.kdcHost = 'example.test', None, None
        conn.ldap_address, conn.auth_aes_key = '10.0.0.1', None
        return conn

    def bound(self):
        server = MagicMock()
        server.info.other = {'defaultNamingContext': ['DC=example,DC=test']}
        return server, MagicMock()

    def test_first_attempt_negotiates_modern_tls(self):
        tls = CONNECTION._ldaps_tls()
        self.assertEqual(tls.version, ssl.PROTOCOL_TLS_CLIENT)
        self.assertEqual(tls.validate, ssl.CERT_NONE)
        self.assertIsNone(tls.ciphers)

    def test_legacy_retry_is_tls10(self):
        tls = CONNECTION._ldaps_tls(legacy=True)
        self.assertEqual(tls.version, ssl.PROTOCOL_TLSv1)
        self.assertEqual(tls.ciphers, 'ALL:@SECLEVEL=0')

    def test_ntlm_and_simple_servers_use_the_given_tls(self):
        tls = CONNECTION._ldaps_tls()
        for auth_method in (ldap3.NTLM, ldap3.SIMPLE):
            with self.subTest(auth_method=auth_method):
                server = MagicMock(ssl=True)
                with patch.object(ldap3, 'Server', return_value=server) as server_type, \
                        patch.object(ldap3, 'Connection', side_effect=lambda s, **kw: FakeSession(kw)):
                    make_conn().init_ldap_connection('dc.example.test', tls, 'example.test', 'alice', 'secret', auth_method=auth_method)
                self.assertIs(server_type.call_args.kwargs['tls'], tls)

    def test_anonymous_server_uses_the_given_tls(self):
        tls = CONNECTION._ldaps_tls()
        conn = make_conn()
        with patch.object(ldap3, 'Server') as server_type, patch.object(ldap3, 'Connection') as connection_type:
            connection_type.return_value.bind.return_value = False
            with self.assertRaises(ConnectionSetupError):
                conn.init_ldap_anonymous('dc.example.test', tls)
        self.assertIs(server_type.call_args.kwargs['tls'], tls)

    def test_tls_handshake_failure_retries_with_legacy_tls10(self):
        conn = self.make_session_conn()
        conn.init_ldap_connection = MagicMock(side_effect=[ldap3.core.exceptions.LDAPSocketOpenError('handshake failed'), self.bound()])
        conn.init_ldap_session()
        first, retry = (call.args[1] for call in conn.init_ldap_connection.call_args_list)
        self.assertEqual(first.version, ssl.PROTOCOL_TLS_CLIENT)
        self.assertEqual(retry.version, ssl.PROTOCOL_TLSv1)

    def test_explicit_ldaps_refuses_plaintext_downgrade(self):
        conn = self.make_session_conn()
        conn._explicit_tls_proto = True
        failure = ldap3.core.exceptions.LDAPSocketOpenError('handshake failed')
        conn.init_ldap_connection = MagicMock(side_effect=[failure, failure])
        with self.assertRaisesRegex(ConnectionSetupError, 'refusing plaintext downgrade'):
            conn.init_ldap_session()
        self.assertTrue(conn.use_ldaps)
        self.assertFalse(conn.use_ldap)
        self.assertEqual(conn.init_ldap_connection.call_count, 2)

    def test_tcp_timeout_skips_legacy_tls_retry(self):
        conn = self.make_session_conn()
        conn._explicit_tls_proto = True
        conn.init_ldap_connection = MagicMock(side_effect=ldap3.core.exceptions.LDAPSocketOpenError('timed out'))
        with self.assertRaises(ConnectionSetupError):
            conn.init_ldap_session()
        self.assertEqual(conn.init_ldap_connection.call_count, 1)

    def test_schannel_over_ldaps_binds_and_honors_user_dn(self):
        conn = make_conn(use_ssl=True, ldap_user_dn='CN=alice,DC=example,DC=test')
        tls = MagicMock()
        server = MagicMock(ssl=True)
        session = MagicMock(result={'result': 0}, bound=True, closed=False)
        with patch.object(ldap3, 'Server', return_value=server), \
                patch.object(conn, '_new_ldap3_connection', return_value=session) as factory:
            conn.init_ldap_schannel_connection('dc.example.test', tls)
        kwargs = factory.call_args.kwargs
        self.assertEqual(kwargs['auto_bind'], ldap3.AUTO_BIND_NO_TLS)
        self.assertEqual(kwargs['sasl_credentials'], 'dn:CN=alice,DC=example,DC=test')

    def test_falls_back_to_plain_ldap_when_both_tls_attempts_fail(self):
        conn = self.make_session_conn()
        failure = ldap3.core.exceptions.LDAPSocketOpenError('handshake failed')
        conn.init_ldap_connection = MagicMock(side_effect=[failure, failure, self.bound()])
        conn.init_ldap_session()
        self.assertIsNone(conn.init_ldap_connection.call_args_list[2].args[1])
        self.assertTrue(conn.use_ldap)
        self.assertFalse(conn.use_ldaps)

    def kerberos_socket_failure(self, tls):
        conn = make_conn(use_ssl=tls is not None)
        conn.TGT = {'KDC_REP': b'tgt', 'oldSessionKey': b'old', 'sessionKey': b'session'}
        conn.TGS = {'KDC_REP': b'tgs', 'oldSessionKey': b'old', 'sessionKey': b'session'}
        conn.stack_trace = False
        session = MagicMock()
        session.bind.side_effect = ldap3.core.exceptions.LDAPSocketOpenError('socket ssl wrapping error: [Errno 54] Connection reset by peer')
        with patch.dict('os.environ', {}, clear=True), \
                patch('impacket.krb5.ccache.CCache') as cache_type, \
                patch.object(ldap3, 'Server', return_value=MagicMock(ssl=tls is not None)), \
                patch.object(ldap3, 'Connection', return_value=session):
            cache_type.return_value.getCredential.return_value = None
            conn.init_ldap_kerberos('dc.example.test', tls, 'example.test', 'alice', 'secret')

    def test_kerberos_tls_socket_error_reaches_the_tls_fallback(self):
        with self.assertRaises(ldap3.core.exceptions.LDAPSocketOpenError):
            self.kerberos_socket_failure(CONNECTION._ldaps_tls())

    def test_kerberos_plain_socket_error_is_a_setup_error(self):
        with self.assertRaises(ConnectionSetupError):
            self.kerberos_socket_failure(None)

    def test_kerberos_falls_back_to_plain_ldap_when_both_tls_attempts_fail(self):
        conn = self.make_session_conn()
        conn.use_kerberos = True
        conn.ldap_address = 'dc.example.test'
        failure = ldap3.core.exceptions.LDAPSocketOpenError('handshake failed')
        conn.init_ldap_kerberos = MagicMock(side_effect=[failure, failure, self.bound()])
        conn.init_ldap_session()
        first, retry, plain = (call.args[1] for call in conn.init_ldap_kerberos.call_args_list)
        self.assertEqual((first.version, retry.version, plain), (ssl.PROTOCOL_TLS_CLIENT, ssl.PROTOCOL_TLSv1, None))
        self.assertTrue(conn.use_ldap)

    def test_kerberos_reconnect_expands_only_a_matching_short_domain(self):
        for domain, target, expected in (
            ('EXAMPLE', None, 'example.test'),
            ('OTHER', None, 'OTHER'),
            ('EXAMPLE', 'example.test', 'EXAMPLE'),
        ):
            conn = self.make_session_conn()
            conn.use_kerberos = True
            conn.ldap_address = 'dc.example.test'
            conn.domain = conn.auth_domain = domain
            conn.targetDomain = target
            conn.init_ldap_kerberos = MagicMock(return_value=self.bound())
            conn.init_ldap_session()
            conn.init_ldap_session()
            self.assertEqual([call.args[2] for call in conn.init_ldap_kerberos.call_args_list], [domain, expected])


class FakeSession:
    def __init__(self, kwargs, error=None):
        self.kwargs = kwargs
        self.error = error
        self.session_security = kwargs.get('session_security')
        self.channel_binding = kwargs.get('channel_binding')
        self.result = {'message': CB_ERROR if error is LDAPInvalidCredentialsResult else '', 'description': 'error'}

    def bind(self):
        if self.error is LDAPInvalidCredentialsResult:
            raise LDAPInvalidCredentialsResult(result=49, description='invalidCredentials', message=CB_ERROR)
        if self.error is not None:
            raise self.error()
        return True


class InitLdapConnectionTests(unittest.TestCase):
    def bind(self, conn, errors, auth_method=ldap3.NTLM):
        calls = []
        errors = list(errors)

        def connection(server, **kwargs):
            calls.append(kwargs)
            return FakeSession(kwargs, errors.pop(0) if errors else None)

        server = MagicMock(ssl=conn.use_ldaps)
        conn._ntlm_spnego_bind = MagicMock(side_effect=lambda session, *args: session.bind())
        with patch.object(ldap3, 'Server', return_value=server), patch.object(ldap3, 'Connection', side_effect=connection):
            conn.init_ldap_connection('dc.example.test', MagicMock() if conn.use_ldaps else None, 'example.test', 'alice', 'secret', auth_method=auth_method)
        return calls

    def test_ldaps_ntlm_sends_channel_binding(self):
        conn = make_conn()
        calls = self.bind(conn, [None])
        self.assertEqual(calls[0]['channel_binding'], ldap3.TLS_CHANNEL_BINDING)
        self.assertTrue(conn.channel_binding_active)
        self.assertFalse(conn.sign_and_seal_active)

    def test_ldap_ntlm_seals(self):
        conn = make_conn(use_ssl=False)
        calls = self.bind(conn, [None])
        self.assertEqual(calls[0]['session_security'], ldap3.ENCRYPT)
        self.assertNotIn('channel_binding', calls[0])
        self.assertTrue(conn.sign_and_seal_active)

    def test_rejected_channel_binding_token_retries_without_it(self):
        conn = make_conn()
        with self.assertLogs(level='WARNING'):
            calls = self.bind(conn, [LDAPInvalidCredentialsResult, None])
        self.assertIn('channel_binding', calls[0])
        self.assertNotIn('channel_binding', calls[1])
        self.assertFalse(conn.channel_binding_active)

    def test_token_rejected_on_enforcing_dc_does_not_blame_the_opt_out_flag(self):
        conn = make_conn()
        with self.assertLogs(level='WARNING'), self.assertRaises(ConnectionSetupError) as raised:
            self.bind(conn, [LDAPInvalidCredentialsResult, LDAPInvalidCredentialsResult])
        self.assertIn('rejected the channel binding token', str(raised.exception))
        self.assertNotIn('--no-channel-binding', str(raised.exception))

    def test_enforced_channel_binding_with_opt_out_explains_the_fix(self):
        conn = make_conn(channel_binding=False)
        with self.assertRaisesRegex(ConnectionSetupError, '--no-channel-binding'):
            self.bind(conn, [LDAPInvalidCredentialsResult])

    def test_enforced_signing_with_opt_out_explains_the_fix(self):
        conn = make_conn(use_ssl=False, sign_and_seal=False)
        with self.assertRaisesRegex(ConnectionSetupError, '--no-sign-and-seal'):
            self.bind(conn, [LDAPStrongerAuthRequiredResult])

    def test_simple_bind_on_signing_enforced_ldap(self):
        conn = make_conn(use_ssl=False)
        with self.assertLogs(level='WARNING'), self.assertRaisesRegex(ConnectionSetupError, 'SIMPLE'):
            self.bind(conn, [LDAPStrongerAuthRequiredResult], auth_method=ldap3.SIMPLE)


class SpnegoNtlmBindTests(unittest.TestCase):
    def negotiate(self, use_ssl, security):
        from impacket.ntlm import NTLMAuthNegotiate
        sent = []
        session = MagicMock(closed=False, version=3)
        session.server.tls.peer_certificate = None
        session.post_send_single_response.return_value = [{'result': 49, 'description': 'invalidCredentials'}]
        with patch.object(ldap3.operation.bind, 'bind_operation', side_effect=lambda *a: sent.append(a) or a):
            with self.assertRaises(ConnectionSetupError):
                make_conn(use_ssl=use_ssl)._ntlm_spnego_bind(session, 'wonka.lab', 'alice', 'secret', '', '', security)
        version, authentication, name, password, mechanism, credentials = sent[0]
        negotiate = NTLMAuthNegotiate()
        negotiate.fromString(credentials)
        return mechanism, name, negotiate, credentials

    def test_sealed_negotiate_matches_windows_explicit_credentials(self):
        mechanism, name, negotiate, raw = self.negotiate(False, {'session_security': ldap3.ENCRYPT})
        self.assertEqual((mechanism, name), ('GSS-SPNEGO', ''))
        self.assertEqual(negotiate['flags'], 0xe20882b7)
        self.assertEqual((negotiate['host_name'], negotiate['domain_name']), (b'', b''))
        self.assertEqual(raw[32:40], bytes([10, 0]) + (26100).to_bytes(2, 'little') + b'\x00\x00\x00\x0f')

    def test_authenticate_carries_the_workstation_name(self):
        from impacket.ntlm import NTLMAuthChallengeResponse
        sent = []
        session = MagicMock(closed=False, version=3)
        session.server.tls.peer_certificate = None
        from impacket.ntlm import NTLMAuthChallenge, AV_PAIRS, NTLMSSP_AV_HOSTNAME, NTLMSSP_AV_DOMAINNAME, NTLMSSP_AV_DNS_HOSTNAME
        av = AV_PAIRS()
        av[NTLMSSP_AV_DOMAINNAME] = 'WONKA'.encode('utf-16le')
        av[NTLMSSP_AV_HOSTNAME] = 'DC01'.encode('utf-16le')
        av[NTLMSSP_AV_DNS_HOSTNAME] = 'dc01.wonka.lab'.encode('utf-16le')
        message = NTLMAuthChallenge()
        message['flags'] = 0xe2898235
        message['challenge'] = b'\x01' * 8
        message['domain_name'] = 'WONKA'.encode('utf-16le')
        message['Version'] = b'\x0a\x00\xf4\x65\x00\x00\x00\x0f'
        message['TargetInfoFields'] = av.getData()
        message['TargetInfoFields_offset'] = 56 + len(message['domain_name'])
        message['domain_offset'] = 56
        challenge = message.getData()
        session.post_send_single_response.side_effect = [
            [{'result': 14, 'saslCreds': challenge}],
            [{'result': 49, 'description': 'invalidCredentials'}],
        ]
        # Not circular: fails if the name is read at import time (before the patch), leaking the real hostname
        with patch.object(ldap3.operation.bind, 'bind_operation', side_effect=lambda *a: sent.append(a) or a), \
                patch('powerview.utils.connections.socket.gethostname', return_value='localhost'):
            make_conn()._ntlm_spnego_bind(session, 'wonka.lab', 'alice', 'secret', '', '', {})
        authenticate = NTLMAuthChallengeResponse()
        authenticate.fromString(sent[1][5])
        self.assertEqual(authenticate['host_name'].decode('utf-16le'), 'localhost')

    def test_mic_is_computed_over_a_zero_filled_mic_field(self):
        import impacket.ntlm as ntlm
        from impacket.ntlm import NTLMAuthChallenge, AV_PAIRS, NTLMSSP_AV_HOSTNAME, NTLMSSP_AV_DOMAINNAME, NTLMSSP_AV_DNS_HOSTNAME
        av = AV_PAIRS()
        av[NTLMSSP_AV_DOMAINNAME] = 'WONKA'.encode('utf-16le')
        av[NTLMSSP_AV_HOSTNAME] = 'DC01'.encode('utf-16le')
        av[NTLMSSP_AV_DNS_HOSTNAME] = 'dc01.wonka.lab'.encode('utf-16le')
        message = NTLMAuthChallenge()
        message['flags'] = 0xe2898235
        message['challenge'] = b'\x01' * 8
        message['domain_name'] = 'WONKA'.encode('utf-16le')
        message['Version'] = b'\x0a\x00\xf4\x65\x00\x00\x00\x0f'
        message['TargetInfoFields'] = av.getData()
        message['TargetInfoFields_offset'] = 56 + len(message['domain_name'])
        message['domain_offset'] = 56
        challenge = message.getData()
        sent, mic_inputs = [], []
        real_hmac = ntlm.hmac_md5
        def record(key, data):
            if data.startswith(b'NTLMSSP\x00\x01'):
                mic_inputs.append(data)
            return real_hmac(key, data)
        session = MagicMock(closed=False, version=3)
        session.server.tls.peer_certificate = None
        session.post_send_single_response.side_effect = [[{'result': 14, 'saslCreds': challenge}], [{'result': 49}]]
        with patch.object(ldap3.operation.bind, 'bind_operation', side_effect=lambda *a: sent.append(a) or a), \
                patch.object(ntlm, 'hmac_md5', side_effect=record):
            make_conn()._ntlm_spnego_bind(session, 'wonka.lab', 'alice', 'secret', '', '', {})
        negotiate, authenticate = sent[0][5], sent[1][5]
        self.assertEqual(len(mic_inputs), 1)
        self.assertEqual(mic_inputs[0], negotiate + challenge + authenticate[:72] + b'\x00' * 16 + authenticate[88:])

    def test_tls_negotiate_drops_sign_and_seal(self):
        from impacket.ntlm import NTLMSSP_NEGOTIATE_SIGN, NTLMSSP_NEGOTIATE_SEAL
        negotiate = self.negotiate(True, {'channel_binding': ldap3.TLS_CHANNEL_BINDING})[2]
        self.assertFalse(negotiate['flags'] & (NTLMSSP_NEGOTIATE_SIGN | NTLMSSP_NEGOTIATE_SEAL))
        self.assertEqual(negotiate['flags'], 0xe2088287)

    def test_protocol_failure_falls_back_to_sicily(self):
        conn = make_conn()
        conn._ntlm_spnego_bind = MagicMock(side_effect=ValueError('bad NTLM challenge'))
        session = MagicMock()
        session.bind.return_value = True
        self.assertTrue(conn._ntlm_bind(session, 'example.test', 'alice', 'secret', '', '', {}))
        session.bind.assert_called_once()

    def test_server_refusal_reports_the_server_message(self):
        message = '00002029: LdapErr: DSID-0C0906A1, comment: Cannot bind using sign/seal on a connection on which TLS or SSL is in effect, data 0, v65f4' + chr(0)
        conn = make_conn()
        conn._ntlm_spnego_bind = MagicMock(side_effect=ldap3.core.exceptions.LDAPUnwillingToPerformResult(result=53, description='unwillingToPerform', message=message))
        with patch.object(ldap3, 'Server', return_value=MagicMock(ssl=True)), patch.object(ldap3, 'Connection'):
            with self.assertRaisesRegex(ConnectionSetupError, 'Cannot bind using sign/seal') as raised:
                conn.init_ldap_connection('dc.example.test', MagicMock(), 'example.test', 'alice', 'secret')
        self.assertNotIn(chr(0), str(raised.exception))

    def test_credential_and_socket_errors_do_not_fall_back(self):
        for error in (LDAPInvalidCredentialsResult(result=49, description='invalidCredentials', message='data 52e'),
                      ldap3.core.exceptions.LDAPSocketOpenError('reset')):
            with self.subTest(error=type(error).__name__):
                conn = make_conn()
                conn._ntlm_spnego_bind = MagicMock(side_effect=error)
                session = MagicMock()
                with self.assertRaises(type(error)):
                    conn._ntlm_bind(session, 'example.test', 'alice', 'secret', '', '', {})
                session.bind.assert_not_called()


class HiddenHostnameTests(unittest.TestCase):
    def test_installed_once_and_hides_the_real_hostname(self):
        import socket
        from powerview.utils import connections
        with patch.object(socket, 'gethostname', connections._original_gethostname):
            connections._hide_local_hostname()
            installed = socket.gethostname
            connections._hide_local_hostname()
            self.assertIs(socket.gethostname, installed)
            self.assertEqual(socket.gethostname(), 'localhost')

    def test_existing_override_is_left_alone(self):
        import socket
        from powerview.utils import connections
        custom = lambda: 'CUSTOM'
        with patch.object(socket, 'gethostname', custom):
            connections._hide_local_hostname()
            self.assertIs(socket.gethostname, custom)


class SpnegoNtlmSealTests(unittest.TestCase):
    FLAGS = 0xe2888235

    def server_seal(self, key, message, seq, handle):
        from impacket import ntlm
        sealed, signature = ntlm.SEAL(self.FLAGS, ntlm.SIGNKEY(self.FLAGS, key, 'Server'), None, message, message, seq, handle)
        return signature.getData() + sealed

    def test_unseals_server_messages_and_verifies_their_signatures(self):
        from impacket import ntlm
        from Cryptodome.Cipher import ARC4
        from powerview.utils.connections import SpnegoNtlmSeal
        key = b'K' * 16
        client = SpnegoNtlmSeal(self.FLAGS, key)
        server = ARC4.new(ntlm.SEALKEY(self.FLAGS, key, 'Server')).encrypt
        for seq, message in enumerate((b'first response', b'second response')):
            self.assertEqual(client.unseal(self.server_seal(key, message, seq, server)), message)

    def test_replayed_or_out_of_order_sequence_is_rejected(self):
        from impacket import ntlm
        from Cryptodome.Cipher import ARC4
        from powerview.utils.connections import SpnegoNtlmSeal
        key = b'K' * 16
        client = SpnegoNtlmSeal(self.FLAGS, key)
        server = ARC4.new(ntlm.SEALKEY(self.FLAGS, key, 'Server')).encrypt
        first = self.server_seal(key, b'first', 0, server)
        self.assertEqual(client.unseal(first), b'first')
        with self.assertRaises(ldap3.core.exceptions.LDAPSignatureVerificationFailedError):
            client.unseal(first)
        with self.assertRaises(ldap3.core.exceptions.LDAPSignatureVerificationFailedError):
            client.unseal(b'short')

    def test_tampered_message_is_rejected(self):
        from impacket import ntlm
        from Cryptodome.Cipher import ARC4
        from powerview.utils.connections import SpnegoNtlmSeal
        key = b'K' * 16
        client = SpnegoNtlmSeal(self.FLAGS, key)
        sealed = bytearray(self.server_seal(key, b'search result', 0, ARC4.new(ntlm.SEALKEY(self.FLAGS, key, 'Server')).encrypt))
        sealed[-1] ^= 0x01
        with self.assertRaises(ldap3.core.exceptions.LDAPSignatureVerificationFailedError):
            client.unseal(bytes(sealed))


class ReconnectTests(unittest.TestCase):
    def test_cross_domain_adws_reconnect_keeps_the_credential_domain(self):
        server = MagicMock()
        server.info.other = {'defaultNamingContext': ['DC=parent,DC=test']}
        for flags in ((), ('-k',)):
            conn = CONNECTION(parse('--use-adws', *flags, '-q', 'Get-Domain'))
            self.addCleanup(conn.close)
            conn.set_ldap_address('dc.parent.test')
            with patch.object(conn, 'init_adws_connection', return_value=(server, MagicMock())) as bind:
                conn.init_ldap_session()
                conn.init_ldap_session()
            self.assertEqual(conn.domain, 'parent.test')
            self.assertEqual([call.args[:2] for call in bind.call_args_list], [('dc.parent.test', 'example.test')] * 2)

    def test_cross_domain_retry_keeps_the_credential_domain(self):
        args = parse('--use-ldap', '-q', 'Get-Domain')
        args.domain = 'child.example.test'
        conn = CONNECTION(args)
        self.addCleanup(conn.close)
        server = MagicMock(ssl=False)
        server.info.other = {'defaultNamingContext': ['DC=example,DC=test']}
        first, retry = MagicMock(bound=True), MagicMock(bound=True)
        for session in (first, retry):
            session.extend.standard.who_am_i.return_value = r'u:CHILD\alice'
        first.is_connection_alive.return_value = False
        retry.is_connection_alive.return_value = True
        with (
            patch('powerview.utils.connections.get_principal_dc_address', return_value='dc.example.test'),
            patch.object(ldap3, 'Server', return_value=server),
            patch.object(CONNECTION, '_new_ldap3_connection', side_effect=[first, retry]) as ldap,
            patch.object(CONNECTION, '_ntlm_bind', return_value=True),
        ):
            trusted = conn.get_domain_connection('example.test')
        self.assertEqual(trusted.domain, 'example.test')
        self.assertEqual([call.kwargs['user'] for call in ldap.call_args_list], [r'child.example.test\alice'] * 2)

    def test_kerberos_reconnect_keeps_the_client_and_service_realms_separate(self):
        args = parse('-k', '--no-pass', '-q', 'Get-Domain')
        args.domain = args.username = args.password = ''
        conn = CONNECTION(args)
        self.addCleanup(conn.close)
        conn.set_domain('child.example.test')
        conn.set_targetDomain('example.test')
        conn.set_ldap_address('dc.example.test')
        conn.TGS = MagicMock()
        server = MagicMock(ssl=True)
        server.info.other = {'defaultNamingContext': ['DC=example,DC=test']}
        with (
            patch.dict('os.environ', {'KRB5CCNAME': 'dummy'}),
            patch('impacket.krb5.ccache.CCache.loadFile') as load,
            patch('tempfile.NamedTemporaryFile'),
            patch.object(ldap3, 'Server', return_value=server),
            patch.object(conn, '_new_ldap3_connection') as ldap,
        ):
            cache = load.return_value
            cache.principal.components = [{'data': b'alice'}]
            cache.principal.realm = {'data': b'CHILD.EXAMPLE.TEST'}
            cache.getCredential.return_value = None
            ldap.return_value.extend.standard.who_am_i.return_value = r'u:CHILD\alice'
            conn.init_ldap_session()
            conn.init_ldap_session()
        self.assertEqual([call.kwargs['user'] for call in ldap.call_args_list], ['alice@CHILD.EXAMPLE.TEST'] * 2)
        self.assertEqual({call.args[0] for call in cache.getCredential.call_args_list}, {
            'krbtgt/CHILD.EXAMPLE.TEST@CHILD.EXAMPLE.TEST', 'ldap/dc.example.test@EXAMPLE.TEST',
        })
        krbtgt_calls = [c for c in cache.getCredential.call_args_list if c.args[0].startswith('krbtgt/')]
        self.assertTrue(krbtgt_calls and all(c.kwargs.get('anySPN') is False for c in krbtgt_calls))

    def test_kerberos_netbios_domain_binds_as_the_realm_the_kdc_issued(self):
        from impacket.krb5.asn1 import AS_REP, seq_set
        from impacket.krb5.types import Principal
        from pyasn1.codec.der import encoder

        rep = AS_REP()
        rep['pvno'], rep['msg-type'], rep['crealm'] = 5, 11, 'EXAMPLE.TEST'
        seq_set(rep, 'cname', Principal('alice', type=1).components_to_asn1)
        rep['ticket']['tkt-vno'], rep['ticket']['realm'] = 5, 'EXAMPLE.TEST'
        seq_set(rep['ticket'], 'sname', Principal('krbtgt/EXAMPLE.TEST', type=2).components_to_asn1)
        for part in (rep['ticket']['enc-part'], rep['enc-part']):
            part['etype'], part['cipher'] = 18, b'x'

        args = parse('-k', '-q', 'Get-Domain')
        args.domain, args.username, args.password = 'EXAMPLE', 'alice', 'secret'
        conn = CONNECTION(args)
        self.addCleanup(conn.close)
        conn.set_ldap_address('dc.example.test')
        server = MagicMock(ssl=True)
        server.info.other = {'defaultNamingContext': ['DC=example,DC=test']}
        with (
            patch.dict('os.environ', clear=False) as env,
            patch('powerview.lib.krb5.kerberosv5.getKerberosTGT', return_value=(encoder.encode(rep), None, None, None)),
            patch('powerview.lib.krb5.kerberosv5.getKerberosTGS', return_value=(b'tgs', None, None, None)) as tgs,
            patch('impacket.krb5.ccache.CCache') as ccache_cls,
            patch('tempfile.NamedTemporaryFile'),
            patch.object(ldap3, 'Server', return_value=server),
            patch.object(conn, '_new_ldap3_connection') as ldap,
        ):
            env.pop('KRB5CCNAME', None)
            ccache_cls.return_value.getCredential.return_value = None
            conn.init_ldap_session()
        self.assertEqual(ldap.call_args.kwargs['user'], 'alice@EXAMPLE.TEST')
        self.assertEqual(tgs.call_args.args[1], 'EXAMPLE.TEST')

    def test_kerberos_sessions_reconnect_fresh_instead_of_rebinding(self):
        from powerview.lib.krb5.gss import SecurityContext
        from powerview.lib.ldap3.sasl import SaslSocket
        for sealed, closed in ((True, False), (True, True), (False, False)):
            with self.subTest(sealed=sealed, closed=closed):
                conn = make_conn()
                conn.args = SimpleNamespace(ldap_timeout=30, stack_trace=False)
                session = MagicMock(spec=ldap3.Connection)
                session.authentication = ldap3.SASL
                session.sasl_mechanism = ldap3.KERBEROS
                session.krb_ctx = MagicMock(spec=SecurityContext) if sealed else None
                session.socket = MagicMock(spec=SaslSocket) if sealed and not closed else None
                session.session_security = None
                conn.ldap_session = session
                conn.init_ldap_session = MagicMock(return_value=(MagicMock(), session))
                conn.is_connection_alive = MagicMock(return_value=True)
                self.assertTrue(conn._reset_connection(max_retries=1, fresh=False))
                session.rebind.assert_not_called()
                conn.init_ldap_session.assert_called_once()
                conn._set_session_security_state(session)
                self.assertEqual(conn.sign_and_seal_active, sealed and not closed)

    def test_simple_sessions_still_rebind(self):
        conn = make_conn()
        conn.args = SimpleNamespace(ldap_timeout=30, stack_trace=False)
        session = MagicMock(spec=ldap3.Connection)
        session.authentication = ldap3.SIMPLE
        session.sasl_mechanism = None
        conn.ldap_session = session
        conn.init_ldap_session = MagicMock()
        conn.is_connection_alive = MagicMock(return_value=True)
        self.assertTrue(conn._reset_connection(max_retries=1, fresh=False))
        session.rebind.assert_called_once()
        conn.init_ldap_session.assert_not_called()

    def test_ntlm_sessions_reconnect_fresh_instead_of_rebinding(self):
        conn = make_conn()
        conn.args = SimpleNamespace(ldap_timeout=30, stack_trace=False)
        session = MagicMock(spec=ldap3.Connection)
        session.authentication = ldap3.NTLM
        conn.ldap_session = session
        conn.init_ldap_session = MagicMock(return_value=(MagicMock(), session))
        conn.is_connection_alive = MagicMock(return_value=True)
        self.assertTrue(conn._reset_connection(max_retries=1, fresh=False))
        session.rebind.assert_not_called()
        conn.init_ldap_session.assert_called_once()


class SwitchIdentityTests(unittest.TestCase):
    def conn_with_session(self):
        conn = make_conn()
        conn.use_kerberos, conn.do_certificate, conn.auth_method = True, True, ldap3.SASL
        conn.TGT, conn.TGS, conn.auth_aes_key = {'KDC_REP': b'x'}, {'KDC_REP': b'y'}, 'aa' * 32
        old = MagicMock(spec=ldap3.Connection)
        old.server = MagicMock(ssl=True, host='dc.example.test')
        conn.ldap_session = old
        return conn, old

    def test_failed_switch_keeps_the_current_session(self):
        conn, old = self.conn_with_session()
        conn.init_ldap_connection = MagicMock(side_effect=ConnectionSetupError('invalidCredentials'))
        with self.assertRaises(ConnectionSetupError):
            conn.switch_identity('example.test', 'bob', 'wrong')
        self.assertIs(conn.ldap_session, old)
        old.unbind.assert_not_called()
        self.assertTrue(conn.use_kerberos)

    def test_successful_switch_replaces_the_session_and_identity(self):
        conn, old = self.conn_with_session()
        new_server, new_session = MagicMock(), MagicMock()
        conn.init_ldap_connection = MagicMock(return_value=(new_server, new_session))
        conn.switch_identity('example.test', 'bob', '', 'aad3b435b51404eeaad3b435b51404ee', '11' * 16)
        self.assertEqual(conn.init_ldap_connection.call_args.args[0], 'dc.example.test')
        self.assertEqual(conn.init_ldap_connection.call_args.kwargs['auth_method'], ldap3.NTLM)
        self.assertIs(conn.ldap_session, new_session)
        old.unbind.assert_called_once()
        self.assertEqual((conn.username, conn.password, conn.nthash), ('bob', '', '11' * 16))
        self.assertEqual(conn.auth_domain, 'example.test')
        self.assertEqual((conn.use_kerberos, conn.do_certificate, conn.auth_method), (False, False, ldap3.NTLM))
        self.assertEqual((conn.TGT, conn.TGS, conn.auth_aes_key), (None, None, None))

class KerberosFallbackTests(unittest.TestCase):
    def fallback(self, conn, use_ssl, side_effect):
        conn._kerberos_spnego_bind = MagicMock(side_effect=side_effect)
        result = conn._kerberos_spnego_fallback(MagicMock(), 'dc.example.test', 'alice', 'secret', 'example.test', '', '', '', None, use_ssl)
        return result, [c.kwargs['channel_binding'] for c in conn._kerberos_spnego_bind.call_args_list]

    def test_sends_channel_binding_over_tls(self):
        result, calls = self.fallback(make_conn(), True, [True])
        self.assertTrue(result)
        self.assertEqual(calls, [True])

    def test_rejected_token_retries_without_channel_binding(self):
        error = LDAPInvalidCredentialsResult(result=49, description='invalidCredentials', message=CB_ERROR)
        with self.assertLogs(level='WARNING'):
            result, calls = self.fallback(make_conn(), True, [error, False])
        self.assertFalse(result)
        self.assertEqual(calls, [True, False])

    def test_token_rejected_twice_reports_rejection(self):
        error = LDAPInvalidCredentialsResult(result=49, description='invalidCredentials', message=CB_ERROR)
        with self.assertLogs(level='WARNING'), self.assertRaisesRegex(ConnectionSetupError, 'rejected the channel binding token'):
            self.fallback(make_conn(), True, [error, error])

    def test_opt_out_on_enforcing_dc_explains_the_fix(self):
        error = LDAPInvalidCredentialsResult(result=49, description='invalidCredentials', message=CB_ERROR)
        with self.assertRaisesRegex(ConnectionSetupError, '--no-channel-binding'):
            self.fallback(make_conn(channel_binding=False), True, [error])

    def test_signing_enforced_on_plain_ldap(self):
        with self.assertRaisesRegex(ConnectionSetupError, 'LDAP signing is enforced by the server'):
            self.fallback(make_conn(use_ssl=False), False, [LDAPStrongerAuthRequiredResult()])

    def test_seal_setup_failure_is_a_setup_error(self):
        from powerview.lib.krb5.gss import GSSError
        with self.assertRaisesRegex(ConnectionSetupError, 'Kerberos sign and seal setup failed'):
            self.fallback(make_conn(use_ssl=False), False, [GSSError('Expected a Kerberos AP-REP token')])


class KerberosChannelBindingChecksumTests(unittest.TestCase):
    def test_authenticator_checksum_carries_the_channel_binding_token(self):
        from impacket.krb5 import constants
        from impacket.krb5.asn1 import AP_REQ, Authenticator, TGS_REP, seq_set
        from impacket.krb5.crypto import Key, _enctype_table
        from impacket.krb5.types import Principal
        from pyasn1.codec.der import decoder, encoder
        from powerview.lib.krb5.kerberosv5 import getKerberosType1

        cipher = _enctype_table[constants.EncryptionTypes.aes256_cts_hmac_sha1_96.value]
        session_key = Key(cipher.enctype, b'K' * 32)
        tgs = TGS_REP()
        tgs['pvno'] = 5
        tgs['msg-type'] = int(constants.ApplicationTagNumbers.TGS_REP.value)
        tgs['crealm'] = 'EXAMPLE.TEST'
        seq_set(tgs, 'cname', Principal('alice', type=constants.PrincipalNameType.NT_PRINCIPAL.value).components_to_asn1)
        ticket = tgs['ticket']
        ticket['tkt-vno'] = 5
        ticket['realm'] = 'EXAMPLE.TEST'
        seq_set(ticket, 'sname', Principal('ldap/dc.example.test', type=constants.PrincipalNameType.NT_SRV_INST.value).components_to_asn1)
        ticket['enc-part']['etype'] = cipher.enctype
        ticket['enc-part']['cipher'] = b'opaque'
        tgs['enc-part']['etype'] = cipher.enctype
        tgs['enc-part']['cipher'] = b'opaque'

        token = b'\xab' * 16
        timestamp = datetime.datetime(2026, 10, 18, 12, 34, 56, 123456, tzinfo=datetime.timezone.utc)
        _, _, blob = getKerberosType1('alice', '', 'EXAMPLE.TEST', '', '', TGS={'KDC_REP': encoder.encode(tgs), 'cipher': cipher, 'sessionKey': session_key},
                                      targetName='dc.example.test', useCache=False, dce_style=False, targetService='ldap',
                                      mutual_auth=False, channel_binding_value=token, authenticator_time=timestamp)

        from impacket.spnego import SPNEGO_NegTokenInit
        ap_req = decoder.decode(SPNEGO_NegTokenInit(blob)['MechToken'], asn1Spec=AP_REQ())[0]
        plain = cipher.decrypt(session_key, 11, bytes(ap_req['authenticator']['cipher']))
        authenticator = decoder.decode(plain, asn1Spec=Authenticator())[0]
        self.assertEqual(str(authenticator['ctime']), '20261018123456Z')
        self.assertEqual(int(authenticator['cusec']), 123456)
        checksum = bytes(authenticator['cksum']['checksum'])
        self.assertEqual(checksum[4:20], token)
        self.assertEqual(int.from_bytes(checksum[20:24], 'little'), 0)


if __name__ == '__main__':
    unittest.main()
