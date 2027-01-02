import copy
import unittest
from src.robausam.application_effects import authorize_application
from src.robausam.application_effects_fixtures import fixtures
from src.robausam.disk_monitor import canonical_source
from tests.test_disk_monitor import SOURCE

class ApplicationEffectTests(unittest.TestCase):
	def test_fixture_accept_denial(self):
		for i,row in enumerate(fixtures()):
			with self.subTest(i=i):
				if i<2:self.assertEqual(len(authorize_application(row['request'])['effects']),1)
				else:
					with self.assertRaises(ValueError):authorize_application(row['request'])
	def test_newline_is_not_revocation_bypass(self):
		self.assertEqual(canonical_source(SOURCE),canonical_source(SOURCE.rstrip('\n')))
