import unittest
from src.robausam.registry import Query, SCHEMA, MIN, MAX, contract_matches


def capability(k, **kwargs):
	return dict(schema=SCHEMA, input_type='i64',output_type='i64',platform='linux-x86_64',abi='C',effects=[],input_min=MIN,input_max=MAX,threshold=k,**kwargs)


class ContractSearchTests(unittest.TestCase):
	def test_minimum(self):
		self.assertFalse(contract_matches(Query(output_min=7),capability(5)))
		self.assertTrue(contract_matches(Query(output_min=7),capability(10)))

	def test_exact_not_similar(self):
		self.assertFalse(contract_matches(Query(exact_floor=0),capability(5)))
		self.assertTrue(contract_matches(Query(exact_floor=0),capability(0)))

	def test_restricted_equivalence(self):
		self.assertTrue(contract_matches(Query(exact_floor=0,input_min=10),capability(10)))
		self.assertFalse(contract_matches(Query(exact_floor=0,input_min=9),capability(10)))

	def test_domain_and_effects(self):
		m=capability(0); m['input_min']=0
		self.assertFalse(contract_matches(Query(exact_floor=0),m))
		m['effects']=['network']; self.assertFalse(contract_matches(Query(input_min=0),m))
		self.assertTrue(contract_matches(Query(input_min=0,allowed_effects=('network',)),m))

	def test_output_bounds_and_abi(self):
		self.assertTrue(contract_matches(Query(input_max=100,output_max=100),capability(10)))
		self.assertFalse(contract_matches(Query(input_max=5,output_max=5),capability(10)))
		self.assertFalse(contract_matches(Query(abi='Wasm'),capability(0)))

	def test_empty_invalid(self):
		with self.assertRaises(ValueError): Query(input_min=5,input_max=4)
		with self.assertRaises(ValueError): Query(exact_floor=True)
		with self.assertRaises(ValueError): Query(output_min=MAX+1)

if __name__=='__main__':unittest.main()
