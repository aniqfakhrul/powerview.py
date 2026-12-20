#!/usr/bin/env python3
import os
import logging
import sys
from datetime import date, datetime, timedelta
try:
    import gnureadline as readline
except ImportError:
    import readline

DEBUG = 'DEBUG'

class CustomFormatter(logging.Formatter):
    grey = '\033[2;37m'
    green = '\033[92m'
    yellow = '\033[93m'
    red = '\033[91m'
    bold_red = '\x1b[31;1m'
    reset = '\033[0m'

    def __init__(self, fmt):
        super().__init__()
        self.fmt = fmt
        self._formatters = {
            logging.DEBUG: logging.Formatter(self.grey + self.fmt + self.reset, "%Y-%m-%d %H:%M:%S"),
            logging.INFO: logging.Formatter(self.green + self.fmt + self.reset, "%Y-%m-%d %H:%M:%S"),
            logging.WARNING: logging.Formatter(self.yellow + self.fmt + self.reset, "%Y-%m-%d %H:%M:%S"),
            logging.ERROR: logging.Formatter(self.red + self.fmt + self.reset, "%Y-%m-%d %H:%M:%S"),
            logging.CRITICAL: logging.Formatter(self.bold_red + self.fmt + self.reset, "%Y-%m-%d %H:%M:%S"),
        }
        self._default_formatter = logging.Formatter(self.fmt, "%Y-%m-%d %H:%M:%S")

    def format(self, record):
        formatter = self._formatters.get(record.levelno, self._default_formatter)
        return formatter.format(record)

class HistoryConsole:
    def __init__(self, histfile="~/.powerview/.powerview_history"):
        self.histfile = os.path.expanduser(histfile)
        self.init_history()

    def init_history(self, histfile=None):
        if not histfile:
            histfile = self.histfile

        try:
            readline.clear_history()
            if os.path.exists(histfile):
                readline.read_history_file(histfile)
        except FileNotFoundError:
            logging.error(f"History file not found: {histfile}")
        except IOError as e:
            logging.error(f"Error reading history file {histfile}: {e}")

    def save_history(self, histfile=None):
        if not histfile:
            histfile = self.histfile

        try:
            readline.write_history_file(histfile)
        except IOError as e:
            logging.error(f"Error writing history file {histfile}: {e}")

class LOG:
    LOG_RETENTION_DAYS = 30

    def __init__(self, folder_name, root_folder=None, username=None):
        if not root_folder:
            if os.name == 'nt':
                self.root_folder = os.path.join(os.environ.get('APPDATA', os.path.expanduser('~')), "powerview")
            else:
                self.root_folder = os.path.join(os.path.expanduser('~'), ".powerview")
        else:
            self.root_folder = root_folder

        self.folder_name = folder_name.lower()

        self.logs_folder = os.path.join(self.root_folder, "logs", self.folder_name)

        if not os.path.exists(self.logs_folder):
            self.create_folder()

        if username:
            self.file_name = "%s-%s.log" % (date.today(), username)
        else:
            self.file_name = "%s.log" % date.today()

        # stderr, not logging.info: LOG.__init__ runs before setup_logger()
        # and emitting through the root logger here would configure it early.
        print("Logging directory is set to %s" % (self.logs_folder), file=sys.stderr)

        self._cleanup_old_logs()

        self.history_file = os.path.join(self.logs_folder, ".powerview_history")
        self.history_console = HistoryConsole(self.history_file)

    def save_history(self):
        self.history_console.save_history()

    def _cleanup_old_logs(self):
        cutoff = datetime.now() - timedelta(days=self.LOG_RETENTION_DAYS)
        try:
            for entry in os.scandir(self.logs_folder):
                if not entry.name.endswith('.log'):
                    continue
                try:
                    if datetime.fromtimestamp(entry.stat().st_mtime) < cutoff:
                        os.remove(entry.path)
                except OSError:
                    pass
        except OSError:
            pass

    def create_folder(self, folder=None):
        folder = folder if folder else self.logs_folder
        return os.makedirs(folder, exist_ok=True)
    
    def setup_logger(self, level=logging.INFO):
        if level == DEBUG:
            level = logging.DEBUG

        logger = logging.getLogger()
        logger.setLevel(logging.DEBUG)
        # Keep impacket's import-time plugin discovery debug noise out of -d output.
        logging.getLogger('impacket').setLevel(logging.INFO)

        for handler in list(logger.handlers):
            if getattr(handler, '_powerview_handler', False):
                logger.removeHandler(handler)
                handler.close()

        file_path = os.path.join(self.logs_folder, self.file_name)
        fileh = logging.FileHandler(file_path, 'a', encoding='utf-8')
        formatter = logging.Formatter('[%(asctime)s] %(name)s %(levelname)s %(message)s')
        fileh.setFormatter(formatter)
        fileh._powerview_handler = True
        logger.addHandler(fileh)

        fmt = '[%(asctime)s] %(message)s'
        stdout_handler = logging.StreamHandler()
        stdout_handler.setLevel(level)
        stdout_handler.setFormatter(CustomFormatter(fmt))
        stdout_handler._powerview_handler = True

        logger.addHandler(stdout_handler)
        return logger

    @staticmethod
    def write_to_file(file_name, text):
        success = False

        abspath = os.path.expanduser(file_name)

        try:
            with open(abspath, "a", encoding="utf-8") as f:
                f.write(text + "\n")
                success = True
        except (IOError, FileNotFoundError, PermissionError) as e:
            raise Exception(
                f"Error writing to {abspath} ({str(e)})"
            )

        return success
