import unittest
from src.robausam.cli import validate_row
from src.robausam.ace_bridge import reviewed_source,BOOL_SOURCE
from src.robausam.contracts import Unsupported

class EverydayCompilerTests(unittest.TestCase):
	def test_terminal_newline_preserves_reviewed_meaning(self):
		for s in BOOL_SOURCE:
			self.assertEqual(reviewed_source(s),reviewed_source(s+'\n'))
		s='Given two signed 32-bit integers X and Y, return the sum of Y and X as a signed 64-bit integer. Perform no external action.'
		self.assertEqual(reviewed_source(s),reviewed_source(s+'\n'))
		with self.assertRaises(Unsupported):reviewed_source(s+'\n\n')
	def test_explicit_abi_validation(self):
		validate_row([-2147483648,2147483647],('i32','i32'))
		for row in ([2147483648,0],[True,0],[1.0,0],[0]):
			with self.subTest(row=row),self.assertRaises(ValueError):validate_row(row,('i32','i32'))
		with self.assertRaises(ValueError):validate_row([1],('bool',))
