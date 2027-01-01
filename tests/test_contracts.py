import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from src.robausam.contracts import Contract, Solver, compatibility, expression, Unsupported

p=Path(__file__).resolve().parents[1]/'benchmarks/contracts/cases.py'
spec=importlib.util.spec_from_file_location('contract_cases',p); m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class UnknownSolver:
	version='test unknown';sha256='test'
	def check(self,env,formula):return {'result':'unknown'}

class ContractTests(unittest.TestCase):
	def test_unknown_fails_closed(self):
		c=Contract(('i64',),('i64',));self.assertEqual(compatibility(c,c,UnknownSolver())['status'],'unknown')
	def test_type_and_expression_limits(self):
		with self.assertRaises(Unsupported):expression(('or',True,1),{})
		with self.assertRaises(Unsupported):expression(2**129,{})
		with self.assertRaises(Unsupported):expression(('and',*([True]*1025)),{})
	@unittest.skipUnless(os.getenv('ROBAUSAM_Z3'),'set ROBAUSAM_Z3 for real solver suite')
	def test_real_solver_cases(self):
		s=Solver(os.environ['ROBAUSAM_Z3'])
		for name,r,c,expected in m.cases():
			with self.subTest(name=name):self.assertEqual(compatibility(r,c,s)['status'],expected)
	def test_solver_failure_fails_closed(self):
		with tempfile.TemporaryDirectory() as t:
			p=Path(t)/'bad-z3';p.write_text('#!/bin/sh\nif [ "$1" = "-version" ]; then echo test; else echo unsat; echo error >&2; exit 1; fi\n');p.chmod(0o700)
			s=Solver(p);c=Contract(('i64',),('i64',));self.assertEqual(compatibility(c,c,s)['status'],'unknown')
