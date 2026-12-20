#!/usr/bin/env python3
from flask import jsonify, request, Response, stream_with_context, g
import logging
import ntpath
import os
import sys
from tempfile import TemporaryDirectory
import threading
from datetime import date,datetime
import shlex
import fnmatch
from argparse import Namespace
from powerview.web.api.helpers import make_serializable
from powerview.web.api.dashboard import SECTIONS as DASHBOARD_SECTIONS, dashboard_section
from powerview.utils.parsers import powerview_arg_parse
from powerview.utils.constants import UAC_DICT
import types
from werkzeug.serving import WSGIRequestHandler, make_server
from powerview.web.frontend import create_web_app, register_frontend
from powerview.lib.ldap3.extend import CustomExtendedOperationsRoot
from powerview.utils.obfuscation import ObfuscationError, ObfuscationSettings, obfuscation_arguments
from powerview.modules.smbclient import SMBClient
from powerview.lib.tsts import TSHandler
from powerview.utils.helpers import is_ipaddress, is_valid_fqdn, host2ip, is_valid_sid, sanitize_component
from powerview.utils.schema import SchemaCatalog
from powerview.utils.session import session_lock
import re

SCHEMA_NAME = re.compile(r'^[A-Za-z][A-Za-z0-9-]*$')
ACCOUNT_ACTIONS = {'unlock': 'unlock_adaccount', 'enable': 'enable_adaccount', 'disable': 'disable_adaccount'}
import json

class APIServer:
	def __init__(self, powerview, host="127.0.0.1", port=5000):
		self.app = create_web_app(__name__)
		
		self.basic_auth = None
		web_auth = powerview.args.web_auth
		if web_auth is not None:
			username = web_auth.get('web_auth_user')
			password = web_auth.get('web_auth_password')
			if not username or not password:
				raise ValueError("Web authentication requires a nonempty username and password")
			try:
				from flask_basicauth import BasicAuth
				self.app.config['BASIC_AUTH_USERNAME'] = username
				self.app.config['BASIC_AUTH_PASSWORD'] = password
				self.basic_auth = BasicAuth(self.app)
			except ImportError:
				logging.error("flask_basicauth is not installed. Please install it using 'pip install flask-basicauth'")
				sys.exit(1)
		
		self.powerview = powerview
		self.host = host
		self.port = port
		self.status = False
		self.smb_session_params = {}
		self.schema_attributes = {}
		
		domain = getattr(self.powerview.args, 'domain', None) or self.powerview.flatName
		folder_name = sanitize_component(domain.split('.')[0].lower()) or 'default-log'
		username = sanitize_component(self.powerview.args.username.lower())
		file_name = f'{date.today()}-{username}.log' if username else f'{date.today()}.log'
		self.log_file_path = os.path.join(os.path.expanduser('~/.powerview/logs/'), folder_name, file_name)
		self.history_file_path = os.path.join(os.path.expanduser('~/.powerview/logs/'), folder_name, '.powerview_history')
		log_handler = getattr(self.powerview, 'log_handler', None)
		if log_handler is not None:
			self.log_file_path = os.path.join(log_handler.logs_folder, log_handler.file_name)
			self.history_file_path = log_handler.history_file

		self.app.before_request(self._check_api_origin)
		self.app.before_request(self._acquire_session)
		self.app.teardown_request(self._release_session)
		self._register_routes()

	def _check_api_origin(self):
		if not request.path.startswith('/api/') or request.method in {'GET', 'HEAD', 'OPTIONS'}:
			return
		site = request.headers.get('Sec-Fetch-Site')
		origin = request.headers.get('Origin')
		if site == 'same-origin':
			return
		if site in {'cross-site', 'same-site'} or (origin is not None and origin != request.host_url.rstrip('/')):
			return jsonify({'error': 'Browser requests must originate from this PowerView instance'}), 403

	def _acquire_session(self):
		if not request.path.startswith('/api/') or request.endpoint in {None, 'health', 'history', 'logs', 'constants'}:
			return
		lock = session_lock(self.powerview)
		lock.acquire()
		g.powerview_session_lock = lock

	def _release_session(self, error=None):
		lock = g.pop('powerview_session_lock', None)
		if lock is not None:
			lock.release()

	def _register_routes(self):
		def add_route_with_auth(rule, endpoint, view_func, **options):
			decorated_view = view_func
			if self.basic_auth:
				decorated_view = self.basic_auth.required(view_func)
			self.app.add_url_rule(rule, endpoint, decorated_view, **options)

		register_frontend(add_route_with_auth)
		add_route_with_auth('/api/server/info', 'server_info', self.handle_server_info, methods=['GET'])
		add_route_with_auth('/api/dashboard/<section>', 'dashboard_section', self.handle_dashboard_section, methods=['GET'])
		add_route_with_auth('/api/server/schema', 'schema_info', self.handle_schema_info, methods=['GET'])
		add_route_with_auth('/api/schema/attributes', 'schema_attributes', self.handle_schema_attributes, methods=['GET'])
		add_route_with_auth('/api/account/<action>', 'account_action', self.handle_account_action, methods=['POST'])
		add_route_with_auth('/api/set/settings', 'set_settings', self.handle_set_settings, methods=['POST'])
		add_route_with_auth('/api/get/<method_name>', 'get_operation', self.handle_get_operation, methods=['GET', 'POST'])
		add_route_with_auth('/api/set/<method_name>', 'set_operation', self.handle_set_operation, methods=['POST'])
		add_route_with_auth('/api/add/<method_name>', 'add_operation', self.handle_add_operation, methods=['POST'])
		add_route_with_auth('/api/invoke/<method_name>', 'invoke_operation', self.handle_invoke_operation, methods=['POST'])
		add_route_with_auth('/api/remove/<method_name>', 'remove_operation', self.handle_remove_operation, methods=['POST'])
		add_route_with_auth('/api/start/<method_name>', 'start_operation', self.handle_start_operation, methods=['POST'])
		add_route_with_auth('/api/stop/<method_name>', 'stop_operation', self.handle_stop_operation, methods=['POST'])
		add_route_with_auth('/api/convertfrom/<method_name>', 'convert_from_operation', self.handle_convert_from_operation, methods=['POST'])
		add_route_with_auth('/api/convertto/<method_name>', 'convert_to_operation', self.handle_convert_to_operation, methods=['POST'])
		add_route_with_auth('/api/get/domaininfo', 'domaininfo', self.handle_domaininfo, methods=['GET'])
		add_route_with_auth('/health', 'health', self.handle_health, methods=['GET'])
		add_route_with_auth('/api/connectioninfo', 'connectioninfo', self.handle_connection_info, methods=['GET'])
		add_route_with_auth('/api/logs', 'logs', self.generate_log_stream, methods=['GET'])
		add_route_with_auth('/api/history', 'history', self.render_history, methods=['GET'])
		add_route_with_auth('/api/ldap/rebind', 'ldap_rebind', self.handle_ldap_rebind, methods=['POST'])
		add_route_with_auth('/api/ldap/close', 'ldap_close', self.handle_ldap_close, methods=['POST'])
		add_route_with_auth('/api/execute', 'execute_command', self.execute_command, methods=['POST'])
		add_route_with_auth('/api/constants', 'constants', self.handle_constants, methods=['GET'])
		add_route_with_auth('/api/clear-cache', 'clear_cache', self.handle_clear_cache, methods=['POST'])
		add_route_with_auth('/api/settings', 'settings', self.handle_settings, methods=['GET'])
		add_route_with_auth('/api/plugins', 'plugins_list', self.handle_plugins_list, methods=['GET'])
		add_route_with_auth('/api/plugins/<plugin_name>/enable', 'plugin_enable', self.handle_plugin_enable, methods=['POST'])
		add_route_with_auth('/api/plugins/<plugin_name>/disable', 'plugin_disable', self.handle_plugin_disable, methods=['POST'])
		add_route_with_auth('/api/smb/connect', 'smb_connect', self.handle_smb_connect, methods=['POST'])
		add_route_with_auth('/api/smb/reconnect', 'smb_reconnect', self.handle_smb_reconnect, methods=['POST'])
		add_route_with_auth('/api/smb/disconnect', 'smb_disconnect', self.handle_smb_disconnect, methods=['POST'])
		add_route_with_auth('/api/smb/shares', 'smb_shares', self.handle_smb_shares, methods=['POST'])
		add_route_with_auth('/api/smb/add-share', 'smb_add_share', self.handle_smb_add_share, methods=['POST'])
		add_route_with_auth('/api/smb/delete-share', 'smb_delete_share', self.handle_smb_delete_share, methods=['POST'])
		add_route_with_auth('/api/smb/ls', 'smb_ls', self.handle_smb_ls, methods=['POST'])
		add_route_with_auth('/api/smb/mv', 'smb_mv', self.handle_smb_mv, methods=['POST'])
		add_route_with_auth('/api/smb/get', 'smb_get', self.handle_smb_get, methods=['POST'])
		add_route_with_auth('/api/smb/put', 'smb_put', self.handle_smb_put, methods=['POST'])
		add_route_with_auth('/api/smb/cat', 'smb_cat', self.handle_smb_cat, methods=['POST'])
		add_route_with_auth('/api/smb/rm', 'smb_rm', self.handle_smb_rm, methods=['POST'])
		add_route_with_auth('/api/smb/mkdir', 'smb_mkdir', self.handle_smb_mkdir, methods=['POST'])
		add_route_with_auth('/api/smb/rmdir', 'smb_rmdir', self.handle_smb_rmdir, methods=['POST'])
		add_route_with_auth('/api/smb/search', 'smb_search', self.handle_smb_search, methods=['POST'])
		add_route_with_auth('/api/smb/search-stream', 'smb_search_stream', self.handle_smb_search_stream, methods=['GET'])
		add_route_with_auth('/api/smb/sessions', 'smb_sessions', self.handle_smb_sessions, methods=['GET'])
		add_route_with_auth('/api/login_as', 'login_as', self.handle_login_as, methods=['POST'])
		add_route_with_auth('/api/smb/properties', 'smb_properties', self.handle_smb_properties, methods=['POST'])
		add_route_with_auth('/api/smb/set-security', 'smb_set_security', self.handle_smb_set_security, methods=['POST'])
		add_route_with_auth('/api/smb/remove-security', 'smb_remove_security', self.handle_smb_remove_security, methods=['POST'])
		add_route_with_auth('/api/smb/set-share-security', 'smb_set_share_security', self.handle_smb_set_share_security, methods=['POST'])
		add_route_with_auth('/api/smb/remove-share-security', 'smb_remove_share_security', self.handle_smb_remove_share_security, methods=['POST'])
		add_route_with_auth('/api/computer/restart', 'computer_restart', self.handle_computer_restart, methods=['POST'])
		add_route_with_auth('/api/computer/shutdown', 'computer_shutdown', self.handle_computer_shutdown, methods=['POST'])
		add_route_with_auth('/api/computer/tasklist', 'computer_tasklist', self.handle_computer_tasklist, methods=['POST'])

	def set_status(self, status):
		self.status = status

	def get_status(self):
		return self.status

	def handle_get_operation(self, method_name):
		return self.handle_operation(f"get_{method_name}")

	def handle_set_operation(self, method_name):
		return self.handle_operation(f"set_{method_name}")

	def handle_add_operation(self, method_name):
		return self.handle_operation(f"add_{method_name}")

	def handle_invoke_operation(self, method_name):
		return self.handle_operation(f"invoke_{method_name}")

	def handle_remove_operation(self, method_name):
		return self.handle_operation(f"remove_{method_name}")

	def handle_convert_from_operation(self, method_name):
		return self.handle_operation(f"convertfrom_{method_name}")

	def handle_convert_to_operation(self, method_name):
		return self.handle_operation(f"convertto_{method_name}")

	def handle_start_operation(self, method_name):
		return self.handle_operation(f"start_{method_name}")

	def handle_stop_operation(self, method_name):
		return self.handle_operation(f"stop_{method_name}")

	def handle_constants(self):
		get_param = request.args.get('get', '')
		if get_param.lower() == 'uac':
			return jsonify(UAC_DICT)
		return jsonify({})

	def handle_domaininfo(self):
		domain_info = {
			'domain': self.powerview.domain,
			'root_dn': self.powerview.root_dn,
			'dc_dnshostname': self.powerview.dc_dnshostname,
			'flatName': self.powerview.flatName,
		}
		return jsonify(domain_info)

	def handle_dashboard_section(self, section):
		if section not in DASHBOARD_SECTIONS:
			return jsonify({'error': 'Unknown dashboard section.'}), 404
		try:
			days = int(request.args.get('days', 90))
		except ValueError:
			return jsonify({'error': 'The inactivity threshold must be a number of days.'}), 400
		fresh = request.args.get('fresh') in ('1', 'true')
		try:
			return jsonify(dashboard_section(self.powerview, section, fresh=fresh, days=days))
		except Exception as e:
			logging.error(f'Powerview dashboard: {section}: {e}')
			return jsonify({'error': str(e)}), 400
	
	def handle_clear_cache(self):
		success = self.powerview.clear_cache()
		return jsonify({'status': 'OK' if success else 'KO'}), 200 if success else 400
	
	def handle_settings(self):
		settings = {name: getattr(self.powerview.args, name, False) for name in ('no_cache', 'no_vuln_check', 'raw')}
		settings.update(obfuscation_arguments(self.powerview.conn.obfuscation))
		return jsonify(settings)

	def handle_plugins_list(self):
		registry = getattr(self.powerview, 'plugin_registry', None)
		if not registry:
			return jsonify([])
		return jsonify(registry.list_plugins())

	def handle_plugin_enable(self, plugin_name):
		registry = getattr(self.powerview, 'plugin_registry', None)
		if not registry:
			return jsonify({'error': 'Plugin system not loaded'}), 400
		if registry.enable_plugin(plugin_name):
			return jsonify({'status': 'OK', 'message': f"Plugin '{plugin_name}' enabled"})
		return jsonify({'error': f"Plugin '{plugin_name}' not found"}), 404

	def handle_plugin_disable(self, plugin_name):
		registry = getattr(self.powerview, 'plugin_registry', None)
		if not registry:
			return jsonify({'error': 'Plugin system not loaded'}), 400
		if registry.disable_plugin(plugin_name):
			return jsonify({'status': 'OK', 'message': f"Plugin '{plugin_name}' disabled"})
		return jsonify({'error': f"Plugin '{plugin_name}' not found"}), 404

	def handle_server_info(self):
		server_info = self.powerview.conn.get_server_info()
		return jsonify(server_info)

	def handle_schema_info(self):
		schema_info = self.powerview.conn.get_schema_info()
		return jsonify(schema_info)
		
	def handle_schema_attributes(self):
		class_name = request.args.get('class', '').strip()
		if not SCHEMA_NAME.match(class_name):
			return jsonify({'error': 'Provide an object class name, for example ?class=user.'}), 400
		catalog = SchemaCatalog.from_server(getattr(self.powerview, 'ldap_server', None))
		if not catalog.available:
			return jsonify({'available': False, 'class': class_name, 'attributes': []})
		if not catalog.has_class(class_name):
			return jsonify({'error': f'Object class {class_name} is not defined in the schema.'}), 404
		class_name = catalog.canonical_class(class_name)
		key = class_name.casefold()
		if key not in self.schema_attributes:
			self.schema_attributes[key] = [attribute.to_dict() for attribute in catalog.class_attributes(class_name)]
		return jsonify({'available': True, 'class': class_name, 'attributes': self.schema_attributes[key]})

	def handle_account_action(self, action):
		method_name = ACCOUNT_ACTIONS.get(action)
		if not method_name:
			return jsonify({'error': f'Unsupported account action: {action}'}), 404
		body = request.get_json(silent=True)
		if not isinstance(body, dict):
			return jsonify({'error': 'Arguments must be a JSON object'}), 400
		identity = body.get('identity')
		searchbase = body.get('searchbase')
		if not isinstance(identity, str) or not identity.strip():
			return jsonify({'error': 'Provide the account identity, for example its distinguished name.'}), 400
		arguments = {'identity': identity.strip(), 'no_cache': True}
		if isinstance(searchbase, str) and searchbase.strip():
			arguments['searchbase'] = searchbase.strip()
		try:
			return jsonify(getattr(self.powerview, method_name)(**arguments) is True)
		except Exception as e:
			if self.powerview.args.stack_trace:
				raise e
			logging.error(f"Powerview API Error: {method_name}: {str(e)}")
			return jsonify({'error': str(e)}), 400

	def handle_set_settings(self):
		try:
			settings = self._obfuscation_from_request(request.json)
			no_cache = request.json.get('no_cache', self.powerview.args.no_cache)
			no_vuln_check = request.json.get('no_vuln_check', self.powerview.args.no_vuln_check)
			logging.info(f"obfuscate: {settings is not None}, no_cache: {no_cache}, no_vuln_check: {no_vuln_check}")
			
			self.powerview.conn.set_obfuscation(settings)
			vars(self.powerview.args).update(obfuscation_arguments(settings))
			self.powerview.args.no_cache = no_cache
			self.powerview.args.no_vuln_check = no_vuln_check

			self.powerview.custom_paged_search = CustomExtendedOperationsRoot(
				self.powerview.ldap_session,
				server=self.powerview.ldap_server,
				no_cache=no_cache,
				no_vuln_check=no_vuln_check,
				use_adws=self.powerview.args.use_adws,
				raw=self.powerview.args.raw,
			)
			self.powerview.ldap_session.extend.standard = self.powerview.custom_paged_search.standard

			return jsonify({'status': 'OK'})
		except ObfuscationError as e:
			return jsonify({'error': f'Invalid obfuscation settings: {e}'}), 400
		except Exception as e:
			logging.error(f"Error setting settings: {str(e)}")
			return jsonify({'error': str(e)}), 400

	def _obfuscation_from_request(self, values):
		current = self.powerview.conn.obfuscation
		value = values.get('obfuscate', current is not None)
		if 'obfuscate' in values:
			if value is None or value is False or value == '':
				return None
			if value is not True and not isinstance(value, str):
				raise ObfuscationError("obfuscate must be a boolean or a filter chain")
		arguments = obfuscation_arguments(current)
		arguments.update(values)
		if isinstance(value, str):
			arguments['obfuscate_filter'] = value
		return ObfuscationSettings.from_args(Namespace(**arguments))

	def handle_connection_info(self):
		return jsonify({
			'domain': self.powerview.conn.get_domain(),
			'username': self.powerview.conn.get_username(),
			'status': 'OK' if self.powerview.conn.is_connection_alive() else 'KO',
			'protocol': self.powerview.conn.get_proto(),
			'ldap_address': self.powerview.conn.get_ldap_address(),
			'nameserver': self.powerview.conn.get_nameserver(),
		})

	def execute_command(self):
		properties = [
			''
		]
		try:
			command = request.json.get('command', '')
			if not command:
				return jsonify({'error': 'No command provided'}), 400

			try:
				cmd = shlex.split(command)
			except ValueError as e:
				logging.error(f"Command parsing error: {str(e)}")
				return jsonify({'error': f'Command parsing error: {str(e)}'}), 400

			pv_args = powerview_arg_parse(cmd)

			if pv_args is None:
				return jsonify({'error': 'Invalid command or arguments'}), 400

			if not pv_args.module:
				return jsonify({'error': 'No module specified in the command'}), 400

			result = self.powerview.execute(pv_args)

			serializable_result = make_serializable(result)

			# Return the result along with pv_args
			return jsonify({'result': serializable_result, 'pv_args': vars(pv_args)}), 200

		except Exception as e:
			logging.error(f"Error executing command: {str(e)}")
			return jsonify({'error': str(e)}), 500

	def handle_health(self):
		return jsonify({'status': 'ok'})

	def handle_ldap_rebind(self):
		success = self.powerview.conn.reset_connection()
		return jsonify({'status': 'OK' if success else 'KO'}), 200 if success else 400

	def handle_ldap_close(self):
		try:
			result = self.powerview.conn.close()
			success = True if result is None else bool(result)
			return jsonify({'status': 'OK' if success else 'KO'}), 200 if success else 400
		except Exception as e:
			logging.error(f"Error closing LDAP connection: {str(e)}")
			return jsonify({'status': 'KO', 'error': str(e)}), 500

	def render_history(self):
		try:
			with open(self.history_file_path, 'r') as history_file:
				history_lines = history_file.readlines()
				last_50_lines = history_lines[-50:]
				history = [line.strip() for line in last_50_lines]
			return jsonify({'result': history})
		except Exception as e:
			return jsonify({'error': str(e)}), 500

	def generate_log_stream(self):
		try:
			page = int(request.args.get('page', 1))
			limit = int(request.args.get('limit', 10))

			max_limit = 100
			if page < 1 or not 1 <= limit <= max_limit:
				raise ValueError(f"Page must be positive and limit must be between 1 and {max_limit}")

			with open(self.log_file_path, 'r') as log_file:
				all_logs = log_file.readlines()

			total_logs = len(all_logs)
			end = max(0, total_logs - ((page - 1) * limit))
			start = max(0, end - limit)

			paginated_logs = all_logs[start:end][::-1]  # Reverse the order to get the most recent logs first

			formatted_logs = []
			for log in paginated_logs:
				parts = log.split(' ', 3)
				if len(parts) >= 4:
					timestamp = parts[0] + ' ' + parts[1]
					user = parts[2]
					log_type = parts[3].split(' ', 1)[0]
					debug_message = parts[3].split(' ', 1)[1].strip() if len(parts[3].split(' ', 1)) > 1 else ''
					formatted_logs.append({
						'timestamp': timestamp.strip('[]'),
						'user': user,
						'log_type': log_type,
						'debug_message': debug_message
					})

			return jsonify({'logs': formatted_logs, 'total': total_logs, 'page': page, 'limit': limit})
		except ValueError as e:
			return jsonify({'error': str(e)}), 400
		except Exception as e:
			return jsonify({'error': str(e)}), 500

	def handle_operation(self, full_method_name):
		method = getattr(self.powerview, full_method_name, None)
		
		if not method:
			return jsonify({'error': f'Method {full_method_name} not found'}), 404

		params = request.args.to_dict() if request.method == 'GET' else request.get_json()
		if params is None:
			params = {}
		if not isinstance(params, dict):
			return jsonify({'error': 'Arguments must be a JSON object'}), 400

		if 'properties' in params and isinstance(params['properties'], str):
			params['properties'] = [p.strip() for p in params['properties'].split(',')]

		if 'args' in params:
			if not isinstance(params['args'], dict):
				return jsonify({'error': 'args must be a JSON object'}), 400
			params['args'] = Namespace(**params['args'])
		
		try:
			result = method(**params)
			if isinstance(result, types.GeneratorType):
				result = list(result)
			serializable_result = make_serializable(result)
			return jsonify(serializable_result)
		except Exception as e:
			if self.powerview.args.stack_trace:
				raise e
			else:
				logging.error(f"Powerview API Error: {full_method_name}: {str(e)}")
			return jsonify({'error': str(e)}), 400

	def start(self):
		class QuietRequestHandler(WSGIRequestHandler):
			def log_request(self, *args, **kwargs):
				pass

		try:
			server = make_server(self.host, self.port, self.app, threaded=True, request_handler=QuietRequestHandler)
		except (OSError, SystemExit) as error:
			# Werkzeug can raise SystemExit on bind failure. The directory CLI can still run.
			logging.error("Could not start the PowerView web server on %s:%s (%s)", self.host, self.port, error)
			return

		def serve():
			try:
				server.serve_forever()
			finally:
				self.set_status(False)
				server.server_close()

		self.api_server_thread = threading.Thread(target=serve, daemon=True)
		self.port = server.port
		self.set_status(True)
		try:
			self.api_server_thread.start()
		except RuntimeError:
			self.set_status(False)
			server.server_close()
			raise
		logging.info("PowerView web listening on %s:%s", self.host, self.port)

	def handle_smb_connect(self):
		try:
			data = request.json
			computer_input = data.get('computer')
			if not computer_input:
				return jsonify({'error': 'Computer name/IP is required'}), 400

			computer = computer_input.lower()
			username = data.get('username')
			password = data.get('password')
			nthash = data.get('nthash')
			lmhash = data.get('lmhash')
			aesKey = data.get('aesKey')
			domain = data.get('domain')

			if username and ('/' in username or '\\' in username):
				domain, username = username.replace('/', '\\').split('\\')
			
			resolved_host = self.powerview._resolve_host(computer)
			if resolved_host is None:
				return jsonify({'error': 'FQDN must be used for kerberos authentication'}), 400

			host = resolved_host
			logging.debug(f"[SMB Connect] Using resolved host: {host}")

			client = self.powerview.conn.init_smb_session(
				host,
				username=username,
				password=password,
				nthash=nthash,
				lmhash=lmhash,
				aesKey=aesKey,
				domain=domain
			)

			if not client:
				return jsonify({'error': f'Failed to connect to {host}'}), 400

			params = {
				'host': host,
				'input': computer,
				'username': username,
				'password': password,
				'nthash': nthash,
				'lmhash': lmhash,
				'aesKey': aesKey,
				'domain': domain,
			}
			self.smb_session_params[computer] = params
			self.smb_session_params[host.lower()] = params

			return jsonify({'status': 'connected', 'host': host})

		except Exception as e:
			logging.error(f"SMB Connect Error: {str(e)}")
			return jsonify({'error': str(e)}), 500

	def handle_smb_reconnect(self):
		try:
			data = request.json
			computer_input = data.get('computer')
			if not computer_input:
				return jsonify({'error': 'Computer name/IP is required'}), 400
			computer = computer_input.lower()

			stored = self.smb_session_params.get(computer)
			resolved_host = self.powerview._resolve_host(computer)
			if not stored and resolved_host:
				stored = self.smb_session_params.get(str(resolved_host).lower())

			if resolved_host is None and self.powerview.conn.use_kerberos:
				host = (stored or {}).get('host')
				if not host:
					return jsonify({'error': 'FQDN must be used for kerberos authentication'}), 400
			else:
				host = resolved_host or computer

			kwargs = {}
			if stored:
				kwargs = {
					'username': stored.get('username'),
					'password': stored.get('password'),
					'nthash': stored.get('nthash'),
					'lmhash': stored.get('lmhash'),
					'aesKey': stored.get('aesKey'),
					'domain': stored.get('domain'),
				}

			client = self.powerview.conn.init_smb_session(host, force_new=True, **kwargs)
			logging.debug(f"SMB Reconnect: Successfully reconnected to {host}")
			return jsonify({'status': 'reconnected', 'host': host, 'used_stored_creds': bool(stored)})
		except Exception as e:
			logging.error(f"SMB Reconnect: Failed to reconnect: {str(e)}")
			return jsonify({'error': 'Failed to reconnect'}), 500

	def _get_smb_client(self, host):
		stored = self.smb_session_params.get(host.lower()) if host else None
		if stored and any(stored.get(k) is not None for k in ('username', 'password', 'nthash', 'lmhash', 'aesKey', 'domain')):
			return self.powerview.conn.init_smb_session(
				stored.get('host') or host,
				username=stored.get('username'),
				password=stored.get('password'),
				nthash=stored.get('nthash'),
				lmhash=stored.get('lmhash'),
				aesKey=stored.get('aesKey'),
				domain=stored.get('domain'),
			)
		return self.powerview.conn.init_smb_session(host)

	def handle_smb_disconnect(self):
		try:
			data = request.json
			computer = data.get('computer').lower()
			
			if not computer:
				return jsonify({'error': 'Computer name/IP is required'}), 400

			stored = self.smb_session_params.pop(computer, None)
			if stored and stored.get('host'):
				self.smb_session_params.pop(stored['host'].lower(), None)
				self.powerview.conn.remove_smb_connection(stored['host'])
			self.powerview.conn.remove_smb_connection(computer)
			return jsonify({'status': 'disconnected'})
		except Exception as e:
			logging.error(f"SMB Disconnect Error: {str(e)}")
			return jsonify({'error': str(e)}), 500

	def handle_smb_shares(self):
		try:
			data = request.json
			host = data.get('computer').lower()
			
			if not host:
				return jsonify({'error': 'Computer name/IP is required'}), 400

			try:
				client = self._get_smb_client(host)
			except Exception as e:
				return jsonify({'error': 'No active SMB session. Please connect first'}), 400

			smb_client = SMBClient(client)
			shares = smb_client.shares()

			# Format shares similar to get_netshare
			formatted_shares = []
			for share in shares:
				entry = {
					"Name": share['shi1_netname'][:-1],
					"Remark": share['shi1_remark'][:-1],
					"Address": host
				}
				formatted_shares.append({"attributes": entry})

			return jsonify(formatted_shares)

		except Exception as e:
			logging.error(f"SMB Shares Error: {str(e)}")
			return jsonify({'error': str(e)}), 500

	def handle_smb_add_share(self):
		try:
			data = request.json
			computer = data.get('computer', '').lower()
			share_name = data.get('share_name')
			share_path = data.get('share_path')
			
			if not all([computer, share_name, share_path]):
				return jsonify({'error': 'Computer name/IP, share name, and share path are required'}), 400

			try:
				client = self._get_smb_client(computer)
			except Exception as e:
				return jsonify({'error': 'No active SMB session. Please connect first'}), 400

			smb_client = SMBClient(client)
			
			try:
				result = smb_client.add_share(share_name, share_path)
				if result:
					return jsonify({
						'status': 'success', 
						'message': f'Share "{share_name}" created successfully at path "{share_path}"'
					}), 200
				else:
					return jsonify({'error': 'Failed to create share'}), 500
			except Exception as e:
				return jsonify({'error': f'Failed to create share: {str(e)}'}), 500

		except Exception as e:
			logging.error(f"[SMB ADD SHARE] Error: {str(e)}")
			return jsonify({'error': str(e)}), 500

	def handle_smb_delete_share(self):
		try:
			data = request.json
			computer = data.get('computer', '').lower()
			share = data.get('share')
			
			if not all([computer, share]):
				return jsonify({'error': 'Computer name/IP and share name are required'}), 400

			try:
				client = self._get_smb_client(computer)
			except Exception as e:
				return jsonify({'error': 'No active SMB session. Please connect first'}), 400

			smb_client = SMBClient(client)
			
			try:
				result = smb_client.delete_share(share)
				if result:
					return jsonify({'status': 'success', 'message': 'Share deleted successfully'}), 200
				else:
					return jsonify({'error': 'Failed to delete share'}), 500
			except Exception as e:
				return jsonify({'error': f'Failed to delete share: {str(e)}'}), 500

		except Exception as e:
			logging.error(f"[SMB DELETE SHARE] Error: {str(e)}")
			return jsonify({'error': str(e)}), 500

	def handle_smb_ls(self):
		try:
			data = request.json
			host = data.get('computer').lower()
			share = data.get('share')
			path = data.get('path', '')
			
			if not host or not share:
				return jsonify({'error': 'Computer name/IP and share name are required'}), 400

			try:
				client = self._get_smb_client(host)
			except Exception as e:
				return jsonify({'error': 'No active SMB session. Please connect first'}), 400
			
			smb_client = SMBClient(client)
			
			files = smb_client.ls(share, path)
			logging.debug(f"[SMB LS] Listing {path} on {host} with share {share}")
			
			file_list = []
			for f in files:
				name = f.get_longname()
				if name in ['.', '..']:
					continue
				
				file_info = {
					"name": name,
					"size": f.get_filesize(),
					"is_directory": f.is_directory(),
					"created": str(f.get_ctime()),
					"modified": str(f.get_mtime()),
					"accessed": str(f.get_atime())
				}
				file_list.append(file_info)

			return jsonify(file_list)

		except Exception as e:
			logging.error(f"[SMB LS] Error: {str(e)}")
			return jsonify({'error': str(e)}), 500

	def handle_smb_mv(self):
		try:
			data = request.json
			computer = data.get('computer').lower()
			share = data.get('share')
			source = data.get('source')
			destination = data.get('destination')

			if not all([computer, share, source, destination]):
				return jsonify({'error': 'Missing required parameters'}), 400
				
			try:
				client = self._get_smb_client(computer)
			except Exception as e:
				return jsonify({'error': 'No active SMB session. Please connect first'}), 400

			smb_client = SMBClient(client)

			smb_client.mv(share, source, destination)	
			return jsonify({'message': 'File moved successfully'})
	
		except Exception as e:
			logging.error(f"[SMB MV] Error: {str(e)}")
			return jsonify({'error': str(e)}), 500

	def handle_smb_get(self):
		try:
			data = request.json
			host = data.get('computer').lower()
			share = data.get('share')
			path = data.get('path')
			
			if not host or not share or not path:
				return jsonify({'error': 'Computer name/IP, share name, and file path are required'}), 400

			try:
				client = self._get_smb_client(host)
			except Exception as e:
				return jsonify({'error': 'No active SMB session. Please connect first'}), 400

			smb_client = SMBClient(client)
			
			try:
				file_content = smb_client.get(share, path)
				
				# Get the filename from the path
				filename = os.path.basename(path)
				
				# Create a response with the file content
				response = Response(
					file_content,
					mimetype='application/octet-stream',
					headers={
						'Content-Disposition': f'attachment; filename="{filename}"',
						'Content-Length': len(file_content)
					}
				)
				
				return response

			except Exception as e:
				logging.error(f"[SMB GET] Error reading file {path}: {str(e)}")
				return jsonify({'error': f'Failed to read file: {str(e)}'}), 500

		except Exception as e:
			logging.error(f"[SMB GET] Error: {str(e)}")
			return jsonify({'error': str(e)}), 500

	def handle_smb_put(self):
		try:
			computer = request.form.get('computer', '').lower()
			share = request.form.get('share')
			file = request.files.get('file')
			current_path = request.form.get('path', '')
			
			if not computer or not share:
				return jsonify({'error': 'Computer name/IP and share name are required'}), 400

			filename = file.filename if file is not None else None
			if not filename or ntpath.basename(filename) != filename or filename in {'.', '..'}:
				return jsonify({'error': 'Provide a file with a plain filename'}), 400

			try:
				client = self._get_smb_client(computer)
			except Exception as e:
				return jsonify({'error': 'No active SMB session. Please connect first'}), 400

			smb_client = SMBClient(client)
			
			remote_target_path = ntpath.join(current_path.strip('/').replace('/', '\\'), filename)
			with TemporaryDirectory() as staging_dir:
				temp_path = os.path.join(staging_dir, 'upload')
				file.save(temp_path)
				smb_client.put(share, remote_target_path, temp_path)
			return jsonify({'message': 'File uploaded successfully'})

		except Exception as e:
			logging.error(f"[SMB PUT] Error: {str(e)}")
			return jsonify({'error': str(e)}), 500

	def handle_smb_cat(self):
		try:
			data = request.json
			computer = data.get('computer').lower()
			share = data.get('share')
			path = data.get('path')

			if not all([computer, share, path]):
				return jsonify({'error': 'Missing required parameters'}), 400

			try:
				client = self._get_smb_client(computer)
			except Exception as e:
				return jsonify({'error': 'No active SMB session. Please connect first'}), 400

			smb_client = SMBClient(client)
			content = smb_client.cat(share, path)
			if content is None or len(content) == 0:
				return jsonify({'error': 'Failed to read file content'}), 500

			return content, 200

		except Exception as e:
			logging.error(f"Error reading file content: {str(e)}")
			return jsonify({'error': str(e)}), 500

	def handle_smb_rm(self):
		try:
			data = request.json
			computer = data.get('computer').lower()
			share = data.get('share')
			path = data.get('path')

			if not all([computer, share, path]):
				return jsonify({'error': 'Missing required parameters'}), 400

			try:
				client = self._get_smb_client(computer)
			except Exception as e:
				return jsonify({'error': 'No active SMB session. Please connect first'}), 400

			smb_client = SMBClient(client)
			
			try:
				# Delete file over SMB
				smb_client.rm(share, path)
				return jsonify({'message': 'File deleted successfully'})
			except Exception as e:
				return jsonify({'error': f'Failed to delete file: {str(e)}'}), 500

		except Exception as e:
			logging.error(f"[SMB RM] Error: {str(e)}")
			return jsonify({'error': str(e)}), 500

	def handle_smb_mkdir(self):
		try:
			data = request.json
			computer = data.get('computer').lower()
			share = data.get('share')
			path = data.get('path')

			if not all([computer, share, path]):
				return jsonify({'error': 'Missing required parameters'}), 400

			try:
				client = self._get_smb_client(computer)
			except Exception as e:
				return jsonify({'error': 'No active SMB session. Please connect first'}), 400

			smb_client = SMBClient(client)
			
			try:
				# Create directory over SMB
				smb_client.mkdir(share, path)
				return jsonify({'message': 'Directory created successfully'})
			except Exception as e:
				return jsonify({'error': f'Failed to create directory: {str(e)}'}), 500

		except Exception as e:
			logging.error(f"[SMB MKDIR] Error: {str(e)}")
			return jsonify({'error': str(e)}), 500

	def handle_smb_rmdir(self):
		try:
			data = request.json
			computer = data.get('computer').lower()
			share = data.get('share')
			path = data.get('path')

			if not all([computer, share, path]):
				return jsonify({'error': 'Missing required parameters'}), 400

			try:
				client = self._get_smb_client(computer)
			except Exception as e:
				return jsonify({'error': 'No active SMB session. Please connect first'}), 400

			smb_client = SMBClient(client)
			
			try:
				# Delete directory over SMB
				smb_client.rmdir(share, path)
				return jsonify({'message': 'Directory deleted successfully'})
			except Exception as e:
				return jsonify({'error': f'Failed to delete directory: {str(e)}'}), 500

		except Exception as e:
			logging.error(f"[SMB RMDIR] Error: {str(e)}")
			return jsonify({'error': str(e)}), 500

	def handle_smb_search(self):
		try:
			data = request.json
			host = data.get('computer', '').lower()
			share = data.get('share')
			query = data.get('query')
			depth = int(data.get('depth', 3))
			start_path = data.get('start_path', '')
			use_regex = data.get('use_regex', False)
			content_search = data.get('content_search', False)
			case_sensitive = data.get('case_sensitive', False)
			cred_hunt = data.get('cred_hunt', False)
			item_type = data.get('item_type', 'all')
			max_file_size = int(data.get('max_file_size', 5 * 1024 * 1024))  # Default 5MB
			file_extensions = data.get('file_extensions', ['.txt', '.cfg', '.conf', '.config', '.xml', '.json', '.ini', '.ps1', '.bat', '.cmd', '.vbs', '.js', '.html', '.htm', '.log', '.sql', '.yml', '.yaml'])
			
			# If cred_hunt mode is enabled, set predefined patterns and options
			if cred_hunt:
				content_search = True
				use_regex = True
				if not query:
					query = r"(?i)(password|passwd|pwd|pass|cred|credential|secret|key|token|api[-_]?key|admin|root|adm)[=:].*"
				credential_file_patterns = [
					"id_rsa", "id_dsa", ".npmrc", ".pypirc", "credentials.json", "credentials.xml", "creds.txt", 
					"password", "passwd", "htpasswd", ".rdp", ".pgpass", ".git-credentials", "debug.log", 
					"web.config", ".env", "oauth", "wallet.dat", "*.pfx", "*.p12", "*.pkcs12", "*.key"
				]
				special_files = [".bash_history", ".zsh_history", ".netrc", "hosts", "authorized_keys", "known_hosts"]
			
			# Sanitize and normalize paths to prevent traversal attacks
			if '..' in start_path:
				start_path = start_path.replace('..', '')
			start_path = start_path.replace('\\\\', '\\').replace('//', '/')
			
			if not host or not share:
				return jsonify({'error': 'Computer and share are required'}), 400
				
			if not query and not cred_hunt:
				return jsonify({'error': 'Query is required or cred_hunt must be enabled'}), 400

			try:
				client = self._get_smb_client(host)
			except Exception as e:
				return jsonify({'error': 'No active SMB session. Please connect first'}), 400

			smb_client = SMBClient(client)
			
			mode = "cred_hunt" if cred_hunt else "content+regex" if content_search and use_regex else "content" if content_search else "regex" if use_regex else "pattern"
			case_mode = "case-sensitive" if case_sensitive else "case-insensitive"
			logging.info(f"[SMB SEARCH] Starting {mode} ({case_mode}) search on {host}\\{share} (depth {depth}){' for pattern ' + query if query else ''}")
			
			found_items = []
			visited_paths = set()
			error_paths = set()
			
			# Compile regex if using regex search
			regex_pattern = None
			if use_regex:
				try:
					import re
					regex_flags = re.MULTILINE
					if not case_sensitive:
						regex_flags |= re.IGNORECASE
					regex_pattern = re.compile(query, regex_flags)
				except re.error:
					return jsonify({'error': 'Invalid regex pattern'}), 400

			def is_credential_file(file_name):
				if not cred_hunt:
					return False
					
				file_lower = file_name.lower()
				
				# Check exact matches for special filenames
				if file_lower in special_files:
					return True
					
				# Check credential file patterns
				for pattern in credential_file_patterns:
					if fnmatch.fnmatch(file_lower, pattern):
						return True
						
				return False

			def should_check_content(file_name, file_size):
				if not content_search and not cred_hunt:
					return False
				
				if file_size > max_file_size:
					return False
				
				if is_credential_file(file_name):
					return True
					
				file_ext = os.path.splitext(file_name.lower())[1]
				return file_ext in file_extensions

			def search_content(file_path, item_name, item_details):
				try:
					file_content = smb_client.cat(share, file_path)
					if not file_content:
						return False
						
					is_credential_match = is_credential_file(item_name)
					if is_credential_match:
						item_details["match_type"] = "credential_file"
						item_details["is_credential_file"] = True
						
					try:
						# Try to decode as UTF-8 first
						text_content = file_content.decode('utf-8', errors='replace')
					except (UnicodeDecodeError, AttributeError):
						try:
							# If that fails, try Latin-1
							text_content = file_content.decode('latin-1', errors='replace')
						except:
							# If all fails, use raw bytes search
							if use_regex and regex_pattern:
								return bool(regex_pattern.search(str(file_content))) or is_credential_match
							else:
								return (query in str(file_content) if case_sensitive else query.lower() in str(file_content).lower()) or is_credential_match
					
					if use_regex and regex_pattern:
						match = regex_pattern.search(text_content)
						if match:
							# Add match context to the result
							start = max(0, match.start() - 50)
							end = min(len(text_content), match.end() + 50)
							match_context = text_content[start:end]
							item_details["content_match"] = match_context.strip()
							item_details["match_position"] = match.start()
							return True
					elif query:
						if case_sensitive:
							if query in text_content:
								# Find the first occurrence and add context
								pos = text_content.find(query)
								start = max(0, pos - 50)
								end = min(len(text_content), pos + len(query) + 50)
								match_context = text_content[start:end]
								item_details["content_match"] = match_context.strip()
								item_details["match_position"] = pos
								return True
						else:
							if query.lower() in text_content.lower():
								# Find the first occurrence and add context
								pos = text_content.lower().find(query.lower())
								start = max(0, pos - 50)
								end = min(len(text_content), pos + len(query) + 50)
								match_context = text_content[start:end]
								item_details["content_match"] = match_context.strip()
								item_details["match_position"] = pos
								return True
							
					return is_credential_match
				except Exception as e:
					logging.debug(f"[SMB CONTENT SEARCH] Error reading {file_path}: {str(e)}")
					return False

			def search_recursive(current_path, current_depth):
				if current_depth > depth:
					return
					
				if current_path in visited_paths:
					return
					
				visited_paths.add(current_path)
				
				path_log = current_path if current_path else '\\' 
				logging.debug(f"[SMB SEARCH] Searching {path_log} (depth {current_depth})")

				try:
					items = smb_client.ls(share, current_path)
					for item in items:
						item_name = item.get_longname()
						if item_name in ['.', '..']:
							continue

						temp_path = os.path.join(current_path, item_name)
						full_item_path = temp_path.replace('/', '\\') 
						if full_item_path.startswith('\\') and not current_path:
							full_item_path = full_item_path[1:]

						# Create item details dictionary
						item_details = {
							"name": item_name,
							"path": full_item_path,
							"is_directory": item.is_directory(),
							"size": item.get_filesize(),
							"created": str(item.get_ctime()),
							"modified": str(item.get_mtime()),
							"accessed": str(item.get_atime()),
							"share": share,
							"match_type": "name"
						}

						# Skip based on item type filter
						if (item_type == 'files' and item.is_directory()) or (item_type == 'directories' and not item.is_directory()):
							if item.is_directory():
								# Still search directories even if we're only looking for files
								search_recursive(full_item_path, current_depth + 1)
							continue

						# Check for credential files first
						if not item.is_directory() and cred_hunt and is_credential_file(item_name):
							cred_file_details = item_details.copy()
							cred_file_details["match_type"] = "credential_file"
							cred_file_details["is_credential_file"] = True
							logging.debug(f"[SMB SEARCH] Found credential file: {full_item_path}")
							found_items.append(cred_file_details)

						# Check filename match
						if query:
							name_match = False
							if use_regex and regex_pattern:
								name_match = bool(regex_pattern.search(item_name))
							else:
								if case_sensitive:
									name_match = fnmatch.fnmatch(item_name, query)
								else:
									name_match = fnmatch.fnmatch(item_name.lower(), query.lower())
							
							# Add item if filename matches
							if name_match:
								logging.debug(f"[SMB SEARCH] Found name match: {full_item_path}")
								found_items.append(item_details.copy())
						
						# Check content match for files only
						if not item.is_directory() and should_check_content(item_name, item.get_filesize()):
							content_match_details = item_details.copy()
							content_match_details["match_type"] = "content"
							
							if search_content(full_item_path, item_name, content_match_details):
								match_type = "content match" if "content_match" in content_match_details else "credential file"
								logging.debug(f"[SMB SEARCH] Found {match_type} in: {full_item_path}")
								found_items.append(content_match_details)

						# Continue recursion if it's a directory
						if item.is_directory():
							search_recursive(full_item_path, current_depth + 1)
				except Exception as e:
					error_paths.add(current_path)
					logging.debug(f"[SMB SEARCH] Error accessing path {current_path}: {str(e)}")

			search_recursive(start_path, 0)
			
			total_items = len(found_items)
			if cred_hunt:
				logging.info(f"[SMB SEARCH] Found {total_items} potential credential files/matches")
			else:
				logging.info(f"[SMB SEARCH] Found {total_items} matching items for '{query}'")
			
			if error_paths:
				logging.debug(f"[SMB SEARCH] Encountered access errors in {len(error_paths)} paths")
			
			return jsonify({
				'items': found_items,
				'total': total_items,
				'search_info': {
					'pattern': query,
					'search_mode': mode,
					'case_sensitive': case_sensitive,
					'content_search': content_search,
					'cred_hunt': cred_hunt,
					'share': share,
					'host': host,
					'max_depth': depth,
					'item_type': item_type,
					'paths_searched': len(visited_paths),
					'error_paths': len(error_paths),
					'file_extensions_searched': file_extensions if content_search else None
				}
			})

		except Exception as e:
			logging.error(f"[SMB SEARCH] Error: {str(e)}")
			return jsonify({'error': str(e)}), 500

	def handle_login_as(self):
		"""Handles requests to the /api/login_as endpoint."""
		try:
			data = request.json
			username = data.get('username')
			password = data.get('password')
			domain = data.get('domain')
			lmhash = data.get('lmhash')
			nthash = data.get('nthash')
			auth_aes_key = data.get('auth_aes_key')

			if not username:
				return jsonify({'error': 'Username is required'}), 400

			success = self.powerview.login_as(
				username=username,
				password=password,
				domain=domain,
				lmhash=lmhash,
				nthash=nthash,
				auth_aes_key=auth_aes_key
			)

			if success:
				try:
					current_identity = self.powerview.conn.who_am_i()
					message = f"Successfully logged in as {current_identity}"
					connection_info = {
						'domain': self.powerview.domain,
						'username': self.powerview.conn.get_username(),
						'is_admin': self.powerview.is_admin,
						'status': 'OK' if self.powerview.conn.is_connection_alive() else 'KO',
						'protocol': self.powerview.conn.get_proto(),
						'ldap_address': self.powerview.conn.get_ldap_address(),
						'nameserver': self.powerview.conn.get_nameserver(),
					}
					return jsonify({'status': 'success', 'message': message, 'connection_info': connection_info}), 200
				except Exception as inner_e:
					logging.error(f"Error fetching identity after login_as for {username}: {str(inner_e)}")
					return jsonify({'status': 'success', 'message': f"Login attempt for {username} processed, but failed to confirm new identity."}), 200
			else:
				message = f"Failed to login as {username}@{domain or self.powerview.domain}. Check credentials or permissions."
				logging.warning(message)
				return jsonify({'status': 'failure', 'error': message}), 401 # Use 401 for authentication failure

		except Exception as e:
			logging.error(f"Unexpected exception during login_as for {username}: {str(e)}")
			return jsonify({'error': f"An unexpected error occurred during login: {str(e)}"}), 500

	def handle_smb_sessions(self):
		try:
			stats = self.powerview.conn.get_smb_session_stats()
			
			sessions = {}
			if 'hosts' in stats:
				for host, host_stats in stats['hosts'].items():
					sessions[host] = {
						'computer': host,
						'connected': host_stats.get('is_alive', False),
						'last_used': datetime.fromtimestamp(host_stats.get('last_used', 0)).strftime('%Y-%m-%d %H:%M:%S') if 'last_used' in host_stats else 'N/A',
						'use_count': host_stats.get('use_count', 0),
						'age': host_stats.get('age', 0),
						'last_check': datetime.fromtimestamp(host_stats.get('last_check_time', 0)).strftime('%Y-%m-%d %H:%M:%S') if 'last_check_time' in host_stats else 'N/A'
					}
			
			return jsonify({'sessions': sessions})
		except Exception as e:
			logging.error(f"Error fetching SMB sessions: {str(e)}")
			return jsonify({'error': str(e)}), 500

	def handle_smb_search_stream(self):
		"""Server-Sent Event progressive search wrapper around handle_smb_search logic."""
		try:
			# Grab and normalise parameters from query-string
			args = request.args
			host = args.get('computer', '').lower()
			share = args.get('share')
			query = args.get('query', '')
			start_path = args.get('start_path', '')
			depth = int(args.get('depth', 3))
			use_regex = args.get('use_regex', 'false').lower() == 'true'
			content_search = args.get('content_search', 'false').lower() == 'true'
			case_sensitive = args.get('case_sensitive', 'false').lower() == 'true'
			cred_hunt = args.get('cred_hunt', 'false').lower() == 'true'
			item_type = args.get('item_type', 'all')

			if not host or not share:
				return jsonify({'error': 'Computer and share are required'}), 400

			try:
				client = self._get_smb_client(host)
			except Exception as e:
				return jsonify({'error': 'No active SMB session. Please connect first'}), 400

			smb_client = SMBClient(client)

			# Prepare helpers
			import re, fnmatch, os
			regex_pattern = None
			if use_regex and query:
				flags = re.MULTILINE | (0 if case_sensitive else re.IGNORECASE)
				try:
					regex_pattern = re.compile(query, flags)
				except re.error:
					return jsonify({'error': 'Invalid regex pattern'}), 400

			def name_match(filename):
				if not query:
					return False
				if use_regex and regex_pattern:
					return bool(regex_pattern.search(filename))
				if case_sensitive:
					return fnmatch.fnmatch(filename, query)
				return fnmatch.fnmatch(filename.lower(), query.lower())

			def content_match(path, filename):
				if not content_search and not cred_hunt:
					return False, None
				try:
					blob = smb_client.cat(share, path)
					if not blob:
						return False, None
					try:
						text = blob.decode('utf-8', errors='replace')
					except Exception:
						text = str(blob)

					if cred_hunt:
						return True, None
					if query:
						if use_regex and regex_pattern:
							m = regex_pattern.search(text)
							if m:
								return True, text[m.start():m.end()+100]
						else:
							needle = query if case_sensitive else query.lower()
							hay = text if case_sensitive else text.lower()
							idx = hay.find(needle)
							if idx != -1:
								return True, text[idx:idx+100]
					return False, None
				except Exception:
					return False, None

			def event_stream():
				visited = set()
				stack = [(start_path, 0)]
				total = 0
				while stack:
					current_path, cur_depth = stack.pop()
					if cur_depth > depth or current_path in visited:
						continue
					visited.add(current_path)
					try:
						items = smb_client.ls(share, current_path)
					except Exception:
						continue
					for itm in items:
						name = itm.get_longname()
						if name in ['.', '..']:
							continue
						full_path = os.path.join(current_path, name).replace('/', '\\')
						if full_path.startswith('\\') and not current_path:
							full_path = full_path[1:]

						is_directory = itm.is_directory()
						item_details = {
							'name': name,
							'path': full_path,
							'is_directory': is_directory,
							'size': itm.get_filesize(),
							'share': share,
							'match_type': 'name'
						}

						# Skip based on item type filter
						if (item_type == 'files' and is_directory) or (item_type == 'directories' and not is_directory):
							if is_directory:
								# Still search directories even if we're only looking for files
								stack.append((full_path, cur_depth + 1))
							continue

						matched = False
						if name_match(name):
							matched = True
						elif not is_directory:
							cm, ctx = content_match(full_path, name)
							if cm:
								matched = True
								item_details['match_type'] = 'content'
								if ctx:
									item_details['content_match'] = ctx

						if matched:
							yield f"data: {json.dumps({'type':'found','item': item_details})}\n\n"
							total += 1

						if is_directory:
							stack.append((full_path, cur_depth + 1))

				yield f"data: {json.dumps({'type':'done','total': total})}\n\n"

			headers = {
				'Content-Type': 'text/event-stream',
				'Cache-Control': 'no-cache',
				'X-Accel-Buffering': 'no'
			}
			self._release_session()
			return Response(stream_with_context(event_stream()), headers=headers)
		except Exception as e:
			logging.error(f"[SMB SEARCH STREAM] Error: {str(e)}")
			return jsonify({'error': str(e)}), 500

	def handle_smb_properties(self):
		try:
			data = request.json
			computer = data.get('computer').lower()
			share = data.get('share')
			path = data.get('path')

			if not computer or not share:
				return jsonify({'error': 'Missing required parameters'}), 400

			try:
				client = self._get_smb_client(computer)
			except Exception as e:
				return jsonify({'error': 'No active SMB session. Please connect first'}), 400

			smb_client = SMBClient(client)

			if not path:
				share_info = smb_client.share_info(share)
				def convert_bytes(obj):
					if isinstance(obj, dict):
						return {k: convert_bytes(v) for k, v in obj.items()}
					elif isinstance(obj, list):
						return [convert_bytes(i) for i in obj]
					elif isinstance(obj, bytes):
						return obj.decode('utf-8')
					return obj
				share_info = convert_bytes(share_info)
				if share_info.get('sd_info'):
					share_info['owner'] = self.powerview.convertfrom_sid(share_info['sd_info'].get('OwnerSid'))
					share_info['group'] = self.powerview.convertfrom_sid(share_info['sd_info'].get('GroupSid'))
					share_info['dacl'] = share_info['sd_info'].get('Dacl')
					for ace in share_info['dacl'] or []:
						ace['trustee'] = self.powerview.convertfrom_sid(ace['trustee'])
				return jsonify(share_info)

			try:
				file_info = smb_client.get_file_info(share, path)
				file_info['owner'] = self.powerview.convertfrom_sid(file_info['sd_info']['OwnerSid'])
				file_info['group'] = self.powerview.convertfrom_sid(file_info['sd_info']['GroupSid'])
				file_info['dacl'] = file_info['sd_info']['Dacl']
				for ace in file_info['dacl']:
					ace['trustee'] = self.powerview.convertfrom_sid(ace['trustee'])
				for ts_field in ['created', 'modified', 'accessed']:
					if ts_field in file_info:
						try:
							ts_str = file_info[ts_field]
							file_info[ts_field + '_formatted'] = ts_str
						except Exception as e:
							logging.debug(f"Could not format timestamp {ts_field}: {str(e)}")
				try:
					path = path.replace('/', '\\')
					file_info['full_path'] = f"\\\\{computer}\\{share}\\{path}"
					file_info['computer'] = computer
					file_info['share'] = share
				except Exception as attr_err:
					logging.warning(f"Could not get additional file attributes: {str(attr_err)}")
				return jsonify(file_info)
			except Exception as e:
				return jsonify({'error': f'Failed to get file properties: {str(e)}'}), 500

		except Exception as e:
			logging.error(f"[SMB PROPERTIES] Error: {str(e)}")
			return jsonify({'error': str(e)}), 500

	def handle_smb_set_security(self):
		try:
			data = request.json
			computer = data.get('computer', '').lower()
			share = data.get('share')
			path = data.get('path')
			username = data.get('username')
			mask = data.get('mask', 'fullcontrol').lower()
			ace_type = data.get('ace_type', 'allow').lower()
			
			if not all([computer, share, path, username]):
				return jsonify({'error': 'Missing required parameters. Computer, share, path, and username are required.'}), 400
				
			if ace_type not in ['allow', 'deny']:
				return jsonify({'error': 'Invalid ace_type. Must be "allow" or "deny".'}), 400

			if mask not in ['fullcontrol', 'modify', 'readandexecute', 'readandwrite', 'read', 'write']:
				return jsonify({'error': 'Invalid mask. Must be "fullcontrol", "modify", "readandexecute", "readandwrite", "read", or "write".'}), 400

			try:
				client = self._get_smb_client(computer)
			except Exception as e:
				return jsonify({'error': 'No active SMB session. Please connect first.'}), 400

			if is_valid_sid(username):
				sid = username
			else:
				sid = self.powerview.convertto_sid(username)
			
			if sid is None or not is_valid_sid(sid):
				return jsonify({'error': f'Username {username} is not found in the domain. Use a SID instead.'}), 400

			smb_client = SMBClient(client)
			
			try:
				result = smb_client.set_file_security(share, path, sid, ace_type, mask)
				if result:
					return jsonify({'status': 'success', 'message': 'File security set successfully'}), 200
				else:
					return jsonify({'error': 'Failed to set file security'}), 500
			except Exception as e:
				return jsonify({'error': f'Failed to set file security: {str(e)}'}), 500

		except Exception as e:
			logging.error(f"[SMB SET SECURITY] Error: {str(e)}")
			return jsonify({'error': str(e)}), 500

	def handle_smb_remove_security(self):
		try:
			data = request.json
			computer = data.get('computer', '').lower()
			share = data.get('share')
			path = data.get('path')
			username = data.get('username')
			mask = data.get('mask')
			ace_type = data.get('ace_type')
			
			if not all([computer, share, path, username]):
				return jsonify({'error': 'Missing required parameters. Computer, share, path, and username are required.'}), 400

			try:
				client = self._get_smb_client(computer)
			except Exception as e:
				return jsonify({'error': 'No active SMB session. Please connect first.'}), 400

			if is_valid_sid(username):
				sid = username
			else:
				sid = self.powerview.convertto_sid(username)
			
			if sid is None or not is_valid_sid(sid):
				return jsonify({'error': f'Username {username} is not found in the domain. Use a SID instead.'}), 400

			smb_client = SMBClient(client)
			
			try:
				result = smb_client.remove_file_security(share, path, sid, mask, ace_type)
				if result:
					return jsonify({'status': 'success', 'message': 'ACE removed successfully'}), 200
				else:
					return jsonify({'error': 'No matching ACEs found to remove'}), 404
			except Exception as e:
				return jsonify({'error': f'Failed to remove ACE: {str(e)}'}), 500

		except Exception as e:
			logging.error(f"[SMB REMOVE SECURITY] Error: {str(e)}")
			return jsonify({'error': str(e)}), 500

	def handle_smb_set_share_security(self):
		try:
			data = request.json
			computer = data.get('computer', '').lower()
			share = data.get('share')
			username = data.get('username')
			mask = data.get('mask', 'fullcontrol').lower()
			ace_type = data.get('ace_type', 'allow').lower()
			
			if not all([computer, share, username]):
				return jsonify({'error': 'Missing required parameters. Computer, share, and username are required.'}), 400
				
			if ace_type not in ['allow', 'deny']:
				return jsonify({'error': 'Invalid ace_type. Must be "allow" or "deny".'}), 400

			if mask not in ['fullcontrol', 'modify', 'readandexecute', 'readandwrite', 'read', 'write']:
				return jsonify({'error': 'Invalid mask. Must be "fullcontrol", "modify", "readandexecute", "readandwrite", "read", or "write".'}), 400

			try:
				client = self._get_smb_client(computer)
			except Exception as e:
				return jsonify({'error': 'No active SMB session. Please connect first.'}), 400

			if is_valid_sid(username):
				sid = username
			else:
				sid = self.powerview.convertto_sid(username)
			
			if sid is None or not is_valid_sid(sid):
				return jsonify({'error': f'Username {username} is not found in the domain. Use a SID instead.'}), 400

			smb_client = SMBClient(client)
			
			try:
				result = smb_client.set_share_security(share, sid, mask, ace_type)
				if result:
					permission_name = mask.title().replace('and', ' & ')
					action = 'granted' if ace_type == 'allow' else 'denied'
					return jsonify({
						'status': 'success', 
						'message': f'{permission_name} permission {action} for {username} on share {share}'
					}), 200
				else:
					return jsonify({'error': 'Failed to set share security'}), 500
			except Exception as e:
				return jsonify({'error': f'Failed to set share security: {str(e)}'}), 500

		except Exception as e:
			logging.error(f"[SMB SET SHARE SECURITY] Error: {str(e)}")
			return jsonify({'error': str(e)}), 500

	def handle_smb_remove_share_security(self):
		try:
			data = request.json
			computer = data.get('computer', '').lower()
			share = data.get('share')
			username = data.get('username')
			mask = data.get('mask')
			ace_type = data.get('ace_type')
			
			if not all([computer, share, username]):
				return jsonify({'error': 'Missing required parameters. Computer, share, and username are required.'}), 400

			try:
				client = self._get_smb_client(computer)
			except Exception as e:
				return jsonify({'error': 'No active SMB session. Please connect first.'}), 400

			if is_valid_sid(username):
				sid = username
			else:
				sid = self.powerview.convertto_sid(username)
			
			if sid is None or not is_valid_sid(sid):
				return jsonify({'error': f'Username {username} is not found in the domain. Use a SID instead.'}), 400

			smb_client = SMBClient(client)
			
			try:
				result = smb_client.remove_share_security(share, sid, mask, ace_type)
				if result:
					return jsonify({'status': 'success', 'message': 'Share security removed successfully'}), 200
				else:
					return jsonify({'error': 'No matching ACEs found to remove'}), 404
			except Exception as e:
				return jsonify({'error': f'Failed to remove share security: {str(e)}'}), 500

		except Exception as e:
			logging.error(f"[SMB REMOVE SHARE SECURITY] Error: {str(e)}")
			return jsonify({'error': str(e)}), 500

	def handle_computer_restart(self):
		try:
			data = request.json or {}
			computer_input = data.get('computer')
			if not computer_input:
				return jsonify({'error': 'Computer name/IP is required'}), 400
			username = data.get('username')
			password = data.get('password')
			domain = data.get('domain')
			lmhash = data.get('lmhash')
			nthash = data.get('nthash')
			if username and ('/' in username or '\\' in username):
				domain, username = username.replace('/', '\\').split('\\', 1)
			if username and not (password or lmhash or nthash):
				return jsonify({'error': 'Password or hash is required when specifying a username'}), 400
			resolved_host = self.powerview._resolve_host(computer_input)
			if resolved_host is None:
				return jsonify({'error': 'FQDN must be used for kerberos authentication'}), 400
			host = resolved_host
			smbConn = self.powerview.conn.init_smb_session(
				host,
				username=username,
				password=password,
				domain=domain,
				lmhash=lmhash,
				nthash=nthash,
				show_exceptions=False
			)
			if not smbConn:
				return jsonify({'error': f'Failed to connect to {host}'}), 400
			ts = TSHandler(smb_connection=smbConn, target_ip=host, doKerberos=self.powerview.use_kerberos, stack_trace=self.powerview.args.stack_trace)
			success = ts.do_shutdown(logoff=True, shutdown=False, reboot=True, poweroff=False)
			if success:
				return jsonify({'status': 'OK', 'message': f'Restart signal sent to {host}'}), 200
			return jsonify({'error': f'Failed to restart {host}'}), 500
		except Exception as e:
			logging.error(f"[RESTART COMPUTER] Error: {str(e)}")
			return jsonify({'error': str(e)}), 500

	def handle_computer_shutdown(self):
		try:
			data = request.json or {}
			computer_input = data.get('computer')
			if not computer_input:
				return jsonify({'error': 'Computer name/IP is required'}), 400
			username = data.get('username')
			password = data.get('password')
			domain = data.get('domain')
			lmhash = data.get('lmhash')
			nthash = data.get('nthash')
			if username and ('/' in username or '\\' in username):
				domain, username = username.replace('/', '\\').split('\\', 1)
			if username and not (password or lmhash or nthash):
				return jsonify({'error': 'Password or hash is required when specifying a username'}), 400
			resolved_host = self.powerview._resolve_host(computer_input)
			if resolved_host is None:
				return jsonify({'error': 'FQDN must be used for kerberos authentication'}), 400
			host = resolved_host
			smbConn = self.powerview.conn.init_smb_session(
				host,
				username=username,
				password=password,
				domain=domain,
				lmhash=lmhash,
				nthash=nthash,
				show_exceptions=False
			)
			if not smbConn:
				return jsonify({'error': f'Failed to connect to {host}'}), 400
			ts = TSHandler(smb_connection=smbConn, target_ip=host, doKerberos=self.powerview.use_kerberos, stack_trace=self.powerview.args.stack_trace)
			success = ts.do_shutdown(logoff=True, shutdown=True, reboot=False, poweroff=False)
			if success:
				return jsonify({'status': 'OK', 'message': f'Shutdown signal sent to {host}'}), 200
			return jsonify({'error': f'Failed to shutdown {host}'}), 500
		except Exception as e:
			logging.error(f"[SHUTDOWN COMPUTER] Error: {str(e)}")
			return jsonify({'error': str(e)}), 500

	def handle_computer_tasklist(self):
		try:
			data = request.json or {}
			computer_input = data.get('computer')
			if not computer_input:
				return jsonify({'error': 'Computer name/IP is required'}), 400
			username = data.get('username')
			password = data.get('password')
			domain = data.get('domain')
			lmhash = data.get('lmhash')
			nthash = data.get('nthash')
			pid = data.get('pid')
			name = data.get('name')
			if isinstance(pid, str) and pid.isdigit():
				pid = int(pid)
			if username and ('/' in username or '\\' in username):
				domain, username = username.replace('/', '\\').split('\\', 1)
			if username and not (password or lmhash or nthash):
				return jsonify({'error': 'Password or hash is required when specifying a username'}), 400
			resolved_host = self.powerview._resolve_host(computer_input)
			if resolved_host is None:
				return jsonify({'error': 'FQDN must be used for kerberos authentication'}), 400
			host = resolved_host
			smbConn = self.powerview.conn.init_smb_session(
				host,
				username=username,
				password=password,
				domain=domain,
				lmhash=lmhash,
				nthash=nthash,
				show_exceptions=False
			)
			if not smbConn:
				return jsonify({'error': f'Failed to connect to {host}'}), 400
			ts = TSHandler(smb_connection=smbConn, target_ip=host, doKerberos=self.powerview.use_kerberos, stack_trace=self.powerview.args.stack_trace)
			result = ts.do_tasklist(pid=pid, name=name)
			return jsonify(make_serializable(result))
		except Exception as e:
			logging.error(f"[TASKLIST COMPUTER] Error: {str(e)}")
			return jsonify({'error': str(e)}), 500
