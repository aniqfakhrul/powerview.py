import os
import unittest
from unittest.mock import patch

from powerview import _readline_terminfo


class ReadlineTerminfoTests(unittest.TestCase):
    def test_linux_tries_base_entries_after_the_wheel_defaults(self):
        with (patch('sys.platform', 'linux'), patch('os.path.isdir', return_value=True),
              patch.dict(os.environ)):
            os.environ.pop('TERMINFO_DIRS', None)
            with _readline_terminfo():
                self.assertEqual(os.environ['TERMINFO_DIRS'].split(':'),
                                 ['/etc/terminfo', '/usr/share/terminfo', '/lib/terminfo'])
            self.assertNotIn('TERMINFO_DIRS', os.environ)

    def test_user_paths_keep_priority_and_survive_a_failed_import(self):
        original = '/custom/first::/custom/second'
        with (patch('sys.platform', 'linux'), patch('os.path.isdir', return_value=True),
              patch.dict(os.environ, TERMINFO_DIRS=original)):
            with self.assertRaises(ImportError), _readline_terminfo():
                paths = os.environ['TERMINFO_DIRS'].split(':')
                self.assertEqual(paths[:3], original.split(':'))
                self.assertIn('/lib/terminfo', paths)
                raise ImportError
            self.assertEqual(os.environ['TERMINFO_DIRS'], original)

    def test_no_change_when_fallback_is_unneeded(self):
        for platform, exists, original in (('linux', False, '/custom'),
                                          ('linux', True, '/lib/terminfo:/custom'),
                                          ('darwin', True, '/custom')):
            with (self.subTest(platform=platform, original=original),
                  patch('sys.platform', platform), patch('os.path.isdir', return_value=exists),
                  patch.dict(os.environ, TERMINFO_DIRS=original), _readline_terminfo()):
                self.assertEqual(os.environ['TERMINFO_DIRS'], original)
