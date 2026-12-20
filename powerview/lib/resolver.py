import datetime

from ldap3.protocol.formatters.formatters import format_sid
from impacket.ldap.ldaptypes import SR_SECURITY_DESCRIPTOR
from impacket.uuid import bin_to_string

from powerview.utils.constants import (
	UAC_DICT,
	LDAP_ERROR_STATUS,
	SUPPORTED_sAMAccountType,
	SUPPORTED_ENCRYPTION_TYPES,
	switcher_trustDirection,
	switcher_trustType,
	switcher_trustAttributes,
	PWD_FLAGS,
	FOREST_TRUST_INFO,
	switcher_dsa_delegated_msa_state
)
from powerview.utils.helpers import filetime_to_str

_DAYS_IN_MONTH = (0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)

def _days_in_month(year: int, month: int) -> int:
	if month == 2 and (year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)):
		return 29
	return _DAYS_IN_MONTH[month]

def _ymd_diff(start: datetime.datetime, end: datetime.datetime) -> tuple[int, int, int]:
	"""Compute exact calendar (years, months, days) between start and end (end >= start)."""
	months_total = (end.year - start.year) * 12 + (end.month - start.month)
	anchor_day = min(start.day, _days_in_month(end.year, end.month))
	time_borrow = 1 if (end.hour, end.minute, end.second, end.microsecond) < (start.hour, start.minute, start.second, start.microsecond) else 0
	if end.day > anchor_day or (end.day == anchor_day and not time_borrow):
		months_diff = months_total
		days = end.day - anchor_day - time_borrow
	else:
		months_diff = months_total - 1
		prev_month = end.month - 1
		prev_year = end.year
		if prev_month == 0:
			prev_month = 12
			prev_year -= 1
		prev_dim = _days_in_month(prev_year, prev_month)
		prev_anchor_day = min(start.day, prev_dim)
		days = (prev_dim - prev_anchor_day) + end.day - time_borrow
	if months_diff < 0:
		return 0, 0, 0
	years, months = divmod(months_diff, 12)
	return years, months, days

_REVERSE_UAC = {value: key for key, value in UAC_DICT.items()}

class UAC:
	@staticmethod
	def parse_value(uac_value):
		uac_value = int(uac_value)
		flags = []

		for key, value in UAC_DICT.items():
			if uac_value & key:
				flags.append(value)

		return flags

	@staticmethod
	def parse_value_tolist(uac_value):
		uac_value = int(uac_value)
		flags = []

		for key, value in UAC_DICT.items():
			if uac_value & key:
				flags.append([value, key])

		return flags

	@staticmethod
	def parse_uac_namestrings_to_value(uac_names, return_type=list):
		"""Convert UAC flag names to numeric value
		Args:
			uac_names (str): UAC flag names
		Returns:
			int or list[int]: Combined UAC numeric value
		"""
		if not uac_names:
			return [0] if return_type is list else 0
		if isinstance(uac_names, str):
			names = [name.strip() for name in uac_names.split(",")]
		elif isinstance(uac_names, list):
			names = [name.strip() for name in uac_names]
		else:
			raise TypeError("uac_names must be a string or a list")

		uac_value = 0

		for name in names:
			if name in _REVERSE_UAC:
				uac_value |= _REVERSE_UAC[name]
			else:
				raise ValueError(f"Invalid UAC name: {name}")

		if return_type is list:
			return [uac_value]
		if return_type is int:
			return int(uac_value)
		return uac_value

class ENCRYPTION_TYPE:
	@staticmethod
	def parse_value(enc_value):
		enc_value = int(enc_value)
		flags = []

		for key, value in SUPPORTED_ENCRYPTION_TYPES.items():
			if enc_value & key:
				flags.append(value)

		return flags

class sAMAccountType:
	@staticmethod
	def parse_value(enc_value):
		enc_value = int(enc_value)

		if enc_value in SUPPORTED_sAMAccountType:
			return SUPPORTED_sAMAccountType[enc_value]
		else:
			return enc_value

class LDAP:
	@staticmethod
	def resolve_pKIExpirationPeriod(data):
		try:
			return filetime_to_str(data)
		except Exception:
			return data

	@staticmethod
	def resolve_delegated_msa_state(data):
		if isinstance(data, list):
			return switcher_dsa_delegated_msa_state.get(int(data[0]))
		elif isinstance(data, bytes):
			return switcher_dsa_delegated_msa_state.get(int(data.decode()))
		else:
			return switcher_dsa_delegated_msa_state.get(int(data))

	@staticmethod
	def resolve_pKIOverlapPeriod(data):
		try:
			return filetime_to_str(data)
		except Exception:
			return data

	@staticmethod
	def resolve_msDSTrustForestTrustInfo(data):
		sids = []
		parser = FOREST_TRUST_INFO(data)
		for record in parser['Records']:
			try:
				sids.append(record['Data']['Sid'].formatCanonical())
			except KeyError:
				pass
		return sids

	@staticmethod
	def resolve_msDSAllowedToActOnBehalfOfOtherIdentity(data):
		sids = []
		sd = SR_SECURITY_DESCRIPTOR(data=data)
		dacl = sd['Dacl']
		if dacl and hasattr(dacl, 'aces') and len(dacl.aces) > 0:
			for ace in dacl.aces:
				sids.append(ace['Ace']['Sid'].formatCanonical())
			return sids
		else:
			return data

	@staticmethod
	def resolve_err_status(error_status):
		return LDAP_ERROR_STATUS.get(error_status)

	@staticmethod
	def resolve_enc_type(enc_type):
		if isinstance(enc_type, list):
			return ENCRYPTION_TYPE.parse_value(enc_type[0])
		elif isinstance(enc_type, bytes):
			return ENCRYPTION_TYPE.parse_value(enc_type.decode())
		else:
			return ENCRYPTION_TYPE.parse_value(enc_type)

	@staticmethod
	def resolve_samaccounttype(enc_type):
		if isinstance(enc_type, list):
			return sAMAccountType.parse_value(enc_type[0])
		elif isinstance(enc_type, bytes):
			return sAMAccountType.parse_value(enc_type.decode())
		else:
			return sAMAccountType.parse_value(enc_type)

	@staticmethod
	def resolve_uac(uac_val):
		# resolve userAccountControl
		if isinstance(uac_val, list):
			val =  UAC.parse_value(uac_val[0])
		elif isinstance(uac_val, bytes):
			val = UAC.parse_value(uac_val.decode())
		else:
			val = UAC.parse_value(uac_val)

		return val

	@staticmethod
	def parse_uac_name_to_value(uac_names, delimiter=','):
		"""Convert UAC flag names to numeric value
		Args:
			uac_names (str): Comma-separated UAC flag names
		Returns:
			int: Combined UAC numeric value
		"""
		if not uac_names:
			return 0
			
		uac_value = 0
		names = [name.strip() for name in uac_names.split(delimiter)]

		for name in names:
			if name in _REVERSE_UAC:
				uac_value |= _REVERSE_UAC[name]

		return uac_value

	@staticmethod
	def ldap2datetime(ts):
		if isinstance(ts, datetime.datetime):
			return ts
		ts_int = int(ts)
		if ts_int >= 9223372036854775807:
			return "Never"
		seconds, rem = divmod(ts_int, 10_000_000)
		microseconds = rem // 10
		try:
			dt = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc) + datetime.timedelta(seconds=seconds, microseconds=microseconds)
		except OverflowError:
			return "Never"
		return f"{dt.day:02d}/{dt.month:02d}/{dt.year:04d} {dt.hour:02d}:{dt.minute:02d}:{dt.second:02d} ({LDAP.human_readable_time_diff(dt)})"

	@staticmethod
	def human_readable_time_diff(target_date):
		now = datetime.datetime.now(target_date.tzinfo)
		if target_date > now:
			years, months, days = _ymd_diff(now, target_date)
			if years > 0:
				return f"in {years} year{'s' if years > 1 else ''}, {months} month{'s' if months > 1 else ''}"
			if months > 0:
				return f"in {months} month{'s' if months > 1 else ''}, {days} day{'s' if days > 1 else ''}"
			if days > 0:
				return f"in {days} day{'s' if days > 1 else ''}"
			return "today"

		years, months, days = _ymd_diff(target_date, now)

		if years > 0:
			return f"{years} year{'s' if years > 1 else ''}, {months} month{'s' if months > 1 else ''} ago"
		elif months > 0:
			return f"{months} month{'s' if months > 1 else ''}, {days} day{'s' if days > 1 else ''} ago"
		elif days > 0:
			return f"{days} day{'s' if days > 1 else ''} ago"
		else:
			return "today"

	@staticmethod
	def resolve_generalized_time(ldap_time):
		if isinstance(ldap_time, datetime.datetime):
			dt = ldap_time
		else:
			if isinstance(ldap_time, bytes):
				ldap_time = ldap_time.decode()
			if not isinstance(ldap_time, str):
				return ldap_time
			n = len(ldap_time)
			try:
				if n >= 15 and ldap_time[-1] == 'Z' and ldap_time[:14].isdigit():
					if n == 15:
						us = 0
					elif ldap_time[14] == '.' and n > 16 and ldap_time[15:-1].isdigit():
						frac = ldap_time[15:-1]
						us = int(frac[:6].ljust(6, '0'))
					else:
						return ldap_time
					dt = datetime.datetime(
						int(ldap_time[0:4]),
						int(ldap_time[4:6]),
						int(ldap_time[6:8]),
						int(ldap_time[8:10]),
						int(ldap_time[10:12]),
						int(ldap_time[12:14]),
						us,
						tzinfo=datetime.timezone.utc,
					)
				else:
					return ldap_time
			except ValueError:
				return ldap_time

		return f"{dt.day:02d}/{dt.month:02d}/{dt.year:04d} {dt.hour:02d}:{dt.minute:02d}:{dt.second:02d} ({LDAP.human_readable_time_diff(dt)})"

	@staticmethod
	def bin_to_guid(guid):
		return "{%s}" % bin_to_string(guid).lower()

	@staticmethod
	def bin_to_sid(sid):
		return format_sid(sid)

	@staticmethod
	def formatGMSApass(managedPassword):
		from powerview.modules.msa import MSA
		return MSA.decrypt(managedPassword)

	@staticmethod
	def parseMSAMembership(secDesc):
		from powerview.modules.msa import MSA
		return MSA.read_acl(secDesc)

	@staticmethod
	def resolve_pwdProperties(flag):
		raw_text = flag.decode() if isinstance(flag, bytes) else str(flag)
		try:
			val = int(raw_text)
		except (ValueError, TypeError):
			return flag
		props = [name for bit, name in PWD_FLAGS.items() if val & bit]
		return f"({val}) {', '.join(props)}" if props else raw_text

class TRUST:
	@staticmethod
	def resolve_trustDirection(flag):
		flag = int(flag)
		name = switcher_trustDirection.get(flag)
		return [name] if name else []

	@staticmethod
	def resolve_trustType(flag):
		flag = int(flag)
		name = switcher_trustType.get(flag)
		return [name] if name else []

	@staticmethod
	def resolve_trustAttributes(flag):
		flag = int(flag)
		attributes = []
		for bit, name in switcher_trustAttributes.items():
			if flag & bit:
				attributes.append(name)
		return attributes

class EXCHANGE:
	@staticmethod
	def resolve_msExchVersion(version_num):
		"""
		Convert an msExchVersion number to human-readable Exchange version
		
		Args:
			version_num: The msExchVersion value as a string or integer
			
		Returns:
			String with decoded version information
		"""
		try:
			if isinstance(version_num, list):
				version_num = version_num[0]
			elif isinstance(version_num, bytes):
				version_num = version_num.decode()
				
			version_num = int(version_num)
			
			# Extract components
			major_version = (version_num >> 48) & 0xFFFF
			minor_version = (version_num >> 32) & 0xFFFF
			build = (version_num >> 16) & 0xFFFF
			revision = version_num & 0xFFFF
			
			# Determine Exchange version
			exchange_version = ""
			if major_version == 15:
				if minor_version >= 2:
					exchange_version = "Exchange 2019"
				elif minor_version == 1:
					exchange_version = "Exchange 2016"
				elif minor_version == 0:
					exchange_version = "Exchange 2013"
			elif major_version == 14:
				exchange_version = "Exchange 2010"
			elif major_version == 8:
				exchange_version = "Exchange 2007"
			elif major_version == 6:
				exchange_version = "Exchange 2003"
			else:
				exchange_version = f"Unknown Exchange (Version {major_version})"
			
			version_str = f"{major_version}.{minor_version}.{build}.{revision}"
			return f"{exchange_version} ({version_str})"
		except (ValueError, TypeError) as e:
			return f"Unknown format: {version_num}"
