import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from src.robausam.collections import lower,validate,strict_json,oracle,proofs,fixtures

ROOT=Path(__file__).resolve().parents[1]
EX=ROOT/'examples/collections'
class CollectionTests(unittest.TestCase):
	def test_schemas_and_explicit_bounds(self):
		m=lower((EX/'balance.robau').read_text());f=lower((EX/'positive.robau').read_text());s=lower((EX/'summary.robau').read_text())
		self.assertEqual(m['output'],f['input']);self.assertEqual(f['output'],s['input'])
		self.assertEqual(s['output']['fields'][0]['bits'],128)
		for bad in ((EX/'balance.robau').read_text().replace('256','257'),(EX/'balance.robau').read_text().replace('received and sold','received and received'),(EX/'balance.robau').read_text().replace('received minus sold','received minus ghost'),(EX/'balance.robau').read_text().replace('Perform no external action.','Write a file.')):
			with self.assertRaises(ValueError):lower(bad)
	def test_exact_records_and_json(self):
		t=lower((EX/'balance.robau').read_text())['input']
		validate(t,[]);validate(t,[{'received':-2**31,'sold':2**31-1}])
		for bad in ([{'received':1}],[{'received':1,'sold':2,'extra':0}],[{'received':True,'sold':0}],[{'received':2**31,'sold':0}],[{'received':0,'sold':0}]*257,{'received':0,'sold':0}):
			with self.assertRaises(ValueError):validate(t,bad)
		for bad in ('[{"received":1,"received":2}]','[NaN]'):
			with self.assertRaises(ValueError):strict_json(bad)
	def test_order_empty_and_wide_fold(self):
		s=(EX/'positive.robau').read_text()
		self.assertEqual(oracle(s,[{'balance':7},{'balance':0},{'balance':7}]),[{'balance':7},{'balance':7}])
		s=(EX/'summary.robau').read_text()
		self.assertEqual(oracle(s,[]),{'total':0,'count':0})
		self.assertEqual(oracle(s,[{'balance':2**63-1}]*256),{'total':256*(2**63-1),'count':256})
		self.assertEqual(len(fixtures(lower(s))),57)
	@unittest.skipUnless(os.getenv('ROBAUSAM_Z3'),'requires real Z3')
	def test_arithmetic_proof_obligations(self):
		w=SimpleNamespace(args=SimpleNamespace(quod=Path(os.environ['ROBAUSAM_Z3']).parent))
		for p in EX.glob('*.robau'):
			self.assertEqual(proofs(w,lower(p.read_text()))['result'],'unsat')
