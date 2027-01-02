import os
from pathlib import Path
import unittest
from src.robausam.ace_bridge import reviewed_source,validate_ace
from src.robausam.contracts import Unsupported,Solver,compatibility
from src.robausam.source_build import proof_contract
from src.robausam.conditional_oracle import cases

ROOT=Path(__file__).resolve().parents[1]
EX=ROOT/'examples/conditionals'
class ConditionalTests(unittest.TestCase):
	def test_explicit_branches_and_types(self):
		s=(EX/'reorder.robau').read_text()
		self.assertEqual(reviewed_source(s).contract.outputs,('bool',))
		for bad in (s.replace('otherwise return false','otherwise return 0'),s.replace(' as a Boolean',''),s.replace('; otherwise return false',''),s.replace('Perform no external action.','Write a file.'),s.replace('10','-10')):
			with self.subTest(source=bad),self.assertRaises(Unsupported):reviewed_source(bad)
	def test_independent_boundary_oracle(self):
		xs,ys=cases((EX/'distance.robau').read_text())
		self.assertEqual(ys,[abs(a-b) for a,b in xs])
		xs,ys=cases((EX/'reorder.robau').read_text())
		self.assertEqual(ys,[a<10 for a, in xs])
	@unittest.skipUnless(os.getenv('ROBAUSAM_APE') and os.getenv('ROBAUSAM_Z3'),'requires real parser and solver')
	def test_actual_ace_and_refinement(self):
		s=Solver(os.environ['ROBAUSAM_Z3'])
		for p in EX.glob('*.robau'):
			l=reviewed_source(p.read_text());validate_ace(l,os.environ['ROBAUSAM_APE'],ROOT/'benchmarks/ace/lexicon.pl')
			c=proof_contract(l)
			self.assertEqual(compatibility(l.contract,c,s)['status'],'compatible')
			self.assertEqual(compatibility(c,l.contract,s)['status'],'compatible')
			bad=l.ace.replace('smaller than','greater than') if 'smaller than' in l.ace else l.ace.replace('greater than','smaller than')
			with self.assertRaises(Unsupported):validate_ace(l,os.environ['ROBAUSAM_APE'],ROOT/'benchmarks/ace/lexicon.pl',proposed_ace=bad)
