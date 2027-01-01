import importlib.util
import json
import os
from pathlib import Path
import unittest

P=Path(__file__).resolve().parents[1]/'benchmarks/codegen/evaluate.py'
spec=importlib.util.spec_from_file_location('codegen_evaluate',P);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class CodegenGateTests(unittest.TestCase):
	def test_safe_subset(self):
		self.assertEqual(m.lower('b - a'),('-','x1','x0'))
		self.assertEqual(m.lower('a if a >= 0 else -a'),('ite',('>=','x0',0),'x0',('-',0,'x0')))
		for expr in ('__import__("os")','a / b','a.__class__','a + 100','a < b < 2','[a for a in b]'):
			with self.assertRaises((ValueError,SyntaxError)):m.lower(expr)
	@unittest.skipUnless(os.getenv('ROBAUSAM_Z3'),'set ROBAUSAM_Z3 for actual solver')
	def test_references_and_mutations(self):
		s=m.Solver(os.environ['ROBAUSAM_Z3']);cases=json.loads((P.parent/'corpus.json').read_text())
		for c in cases:
			with self.subTest(case=c['id']):self.assertEqual(m.proof(c,m.tuples(c['reference']),s)['status'],'compatible')
		self.assertEqual(m.proof(cases[1],m.lower('a - b'),s)['status'],'incompatible')
		self.assertEqual(m.proof(cases[2],m.lower('a if a < b else b'),s)['status'],'incompatible')
		self.assertEqual(m.proof(cases[6],m.lower('b if a else False'),s)['status'],'incompatible')
		with self.assertRaises(ValueError):m.proof(cases[6],m.lower('---a if a else b'),s)
