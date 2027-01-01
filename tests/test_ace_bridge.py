import os
from pathlib import Path
import unittest
from src.robausam.ace_bridge import BOOL_SOURCE, Unsupported, reviewed_source, validate_ace
from src.robausam.source_build import invoke, proof_contract

ROOT=Path(__file__).resolve().parents[1]
ARITH='Given two signed 32-bit integers X and Y, return the difference of X and Y as a signed 64-bit integer. Perform no external action.'
REV=ARITH.replace('of X and Y','of Y and X')

class BridgeTests(unittest.TestCase):
	def test_operand_order(self):
		a,b=reviewed_source(ARITH),reviewed_source(REV)
		self.assertEqual(a.body,('-','x0','x1'))
		self.assertEqual(b.body,('-','x1','x0'))
		self.assertNotEqual(a.drs,b.drs)
		self.assertEqual(proof_contract(b).post,('=',('+','y0','x0'),'x1'))
	def test_reject_unreviewed_width_effects(self):
		for source in [ARITH.replace('32-bit','64-bit'),ARITH.replace('Perform no external action.','Write to disk.'),ARITH.replace('of X and Y','of X and X')]:
			with self.assertRaises(Unsupported):reviewed_source(source)
	def test_boundary_check_before_execution(self):
		c=reviewed_source(ARITH).contract
		with self.assertRaisesRegex(ValueError,'outside ABI domain'):invoke('/nonexistent','test',c,[(2**31,0)])
		with self.assertRaisesRegex(ValueError,'wrong arity'):invoke('/nonexistent','test',c,[(1,)])
		with self.assertRaisesRegex(ValueError,'expected bool'):invoke('/nonexistent','test',reviewed_source(next(iter(BOOL_SOURCE))).contract,[(1,False)])
	@unittest.skipUnless(os.getenv('ROBAUSAM_APE'),'set ROBAUSAM_APE for live parser tests')
	def test_actual_parser_and_mutations(self):
		ape=Path(os.environ['ROBAUSAM_APE']);lex=ROOT/'benchmarks/ace/lexicon.pl';a,b=map(reviewed_source,(ARITH,REV))
		for item in [a,b,*map(reviewed_source,BOOL_SOURCE)]:validate_ace(item,ape,lex)
		for bad in (b.ace,a.ace.replace('X - Y','X-Y'),a.ace.replace('X - Y','X + Y')):
			with self.assertRaises(Unsupported):validate_ace(a,ape,lex,proposed_ace=bad)
