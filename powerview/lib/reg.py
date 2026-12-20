#!/usr/bin/env python3
# original script: https://gist.github.com/GeisericII/6849bc86620c7a764d88502df5187bd0

import logging
import re
import time
from impacket.dcerpc.v5 import rrp
from impacket.dcerpc.v5.dtypes import READ_CONTROL
from impacket.smbconnection import SessionError
import binascii

class RemoteOperations:
	KNOWN_PROTOCOLS = {
		139: {'bindstr': r'ncacn_np:%s[\pipe\winreg]', 'set_host': True},
		445: {'bindstr': r'ncacn_np:%s[\pipe\winreg]', 'set_host': True},
	}

	def __init__(self, connection, port=445):
		self.connection = connection
		self.port = port
		self.pipetriggered = False

	def __strip_root_key(self, dce, keyName):
		try:
			rootKey = keyName.split('\\')[0]
			subKey = '\\'.join(keyName.split('\\')[1:])
		except Exception:
			raise Exception('Error parsing keyName %s' % keyName)
		if rootKey.upper() == 'HKLM':
			ans = rrp.hOpenLocalMachine(dce)
		elif rootKey.upper() == 'HKCU':
			ans = rrp.hOpenCurrentUser(dce)
		elif rootKey.upper() == 'HKU':
			ans = rrp.hOpenUsers(dce)
		elif rootKey.upper() == 'HKCR':
			ans = rrp.hOpenClassesRoot(dce)
		else:
			raise Exception('Invalid root key %s ' % rootKey)
		hRootKey = ans['phKey']
		return hRootKey, subKey

	# stolen from impacket.examples.reg
	def triggerWinReg(self, target):
		# original idea from https://twitter.com/splinter_code/status/1715876413474025704
		smbConn = self.connection.init_smb_session(target)
		tid = smbConn.connectTree('IPC$')
		fid = None
		try:
			fid = smbConn.openFile(tid, r'\winreg', 0x12019f, creationOption=0x40, fileAttributes=0x80)
		except SessionError:
			# STATUS_PIPE_NOT_AVAILABLE error is expected
			pass
		finally:
			if fid is not None:
				try:
					smbConn.closeFile(tid, fid)
				except Exception:
					pass
			try:
				smbConn.disconnectTree(tid)
			except Exception:
				pass
		# give remote registry time to start
		self.pipetriggered = True
		time.sleep(1)

	def connect(self, target):
		stringBinding = self.KNOWN_PROTOCOLS[self.port]['bindstr'] % target
		try:
			dce = self.connection.connectRPCTransport(host=target, stringBindings=stringBinding, interface_uuid=rrp.MSRPC_UUID_RRP, raise_exceptions=True)
			return dce
		except SessionError as e:
			if str(e).find('STATUS_PIPE_NOT_AVAILABLE') >= 0 or str(e).find('STATUS_OBJECT_NAME_NOT_FOUND') >= 0:
				logging.warning("Trying to trigger the Remote Registry...")
				time.sleep(1)
				if not self.pipetriggered:
					self.triggerWinReg(target)
					return self.connect(target)
				else:
					logging.error("Failed to bind")
					return None
			else:
				logging.error(str(e))
				return None
		except Exception as e:
			logging.error(str(e))
			if not self.pipetriggered:
				self.triggerWinReg(target)
				return self.connect(target)
			return None

	# stolen from impacket.examples.reg
	def add(self, dce, keyName: str, valueName: str, valueType: str, valueData: str):
		hRootKey, subKey = self.__strip_root_key(dce, keyName)
		ans2 = None
		try:
			ans2 = rrp.hBaseRegOpenKey(dce, hRootKey, subKey,
                                           samDesired=READ_CONTROL | rrp.KEY_SET_VALUE | rrp.KEY_CREATE_SUB_KEY)

			dwType = getattr(rrp, valueType, None)

			if dwType is None or not valueType.startswith('REG_'):
				raise Exception('Error parsing value type %s' % valueType)

			if dwType == rrp.REG_MULTI_SZ:
				vd = '\0'.join(valueData) if isinstance(valueData, (list, tuple)) else str(valueData)
				encoded_value = vd + 2 * '\0'
				valueDataToPrint = vd.replace('\0', '\n\t\t')
			else:
				if isinstance(valueData, (list, tuple)):
					vd = valueData[0] if len(valueData) > 0 else ''
				else:
					vd = valueData
				if dwType in (
					rrp.REG_DWORD, rrp.REG_DWORD_BIG_ENDIAN, rrp.REG_DWORD_LITTLE_ENDIAN,
					rrp.REG_QWORD, rrp.REG_QWORD_LITTLE_ENDIAN
				):
					encoded_value = int(vd)
				elif dwType == rrp.REG_BINARY:
					bin_value_len = len(vd)
					bin_value_len += (bin_value_len & 1)
					encoded_value = binascii.a2b_hex(vd.ljust(bin_value_len, '0'))
				else:
					encoded_value = str(vd) + "\0"
				valueDataToPrint = encoded_value

			ans3 = rrp.hBaseRegSetValue(
				dce, ans2['phkResult'], valueName, dwType, encoded_value
			)

			if ans3['ErrorCode'] == 0:
				logging.debug('Registry key modification successful: %s\\%s [%s] = %s' % (
					keyName, valueName, valueType, valueDataToPrint
				))
				return True
			else:
				logging.error('Registry modification failed with error 0x%08x for %s\\%s [%s] = %s' % (
					ans3['ErrorCode'], keyName, valueName, valueType, valueDataToPrint
				))
				return False
		finally:
			if ans2 is not None:
				try:
					rrp.hBaseRegCloseKey(dce, ans2['phkResult'])
				except Exception:
					pass
			try:
				rrp.hBaseRegCloseKey(dce, hRootKey)
			except Exception:
				pass

	def query_logged_on(self, dce):
		sidRegex = "^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+$"
		resp = rrp.hOpenUsers(dce)
		hKey = resp['phKey']
		users = list()
		index = 0
		try:
			while True:
				try:
					resp = rrp.hBaseRegEnumKey(dce, hKey, index)
					userSid = resp['lpNameOut'][:-1]
					res = re.match(sidRegex, userSid)
					if res:
						users.append(userSid)
					index += 1
				except Exception:
					break
		finally:
			try:
				rrp.hBaseRegCloseKey(dce, hKey)
			except Exception:
				pass
			try:
				dce.disconnect()
			except Exception:
				pass

		return users