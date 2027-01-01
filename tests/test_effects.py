import copy
from pathlib import Path
import tempfile
import unittest
from src.robausam.bootstrap import load_harness,COMPONENTS
from src.robausam.effects import authorize,validate_authorization,validate_cache_read_effect,AUTH_SCHEMA

class EffectPlannerTests(unittest.TestCase):
	@classmethod
	def setUpClass(cls):
		cls.h=load_harness(COMPONENTS['effects'][2]);cls.cases=cls.h.fixtures()
	def test_generated_effect_planner_matches_independent_reference(self):
		expected=[self.h.reference(x) for x in self.cases]
		with tempfile.TemporaryDirectory() as t:
			p=Path(t);src=Path('bootstrap/proposals/build_effects.py').resolve();one=p/'effects.pyc';two=p/'repeat.pyc'
			self.h.compile_candidate(src,one);actual=self.h.sandbox(one,self.cases)
			self.h.compile_candidate(src,two);again=self.h.sandbox(two,self.cases)
			self.assertEqual(actual,expected);self.assertEqual(again,expected);self.assertEqual(one.read_bytes(),two.read_bytes())
		self.assertEqual(len(self.cases),424);self.assertEqual(sum(x['ok'] for x in expected),406)
	def test_denied_capability_fails_closed(self):
		item=copy.deepcopy(self.cases[2]['request']);item['host_grants']['components'][0]['capabilities'].pop(1)
		with self.assertRaises(ValueError):authorize(item)
	def test_effects_cannot_supply_commands_or_paths(self):
		for index in (9,10,11,12,13,17):
			self.assertFalse(self.h.reference(self.cases[index])['ok'])
	def test_reuse_requires_exact_verified_receipt(self):
		item=copy.deepcopy(self.cases[1]['request']);item['verified']={}
		with self.assertRaises(ValueError):authorize(item)
	def test_authorization_is_source_and_order_bound(self):
		effects=[{'sequence':0,'kind':'compiler.invoke','component':'planner','bootstrap_receipt_key':'8'*64,'build_key':'a'*64,'source_sha256':'b'*64,'artifact':'planner.pyc','builder':'python-bytecode-v1'},{'sequence':1,'kind':'sandbox.execute','component':'planner','bootstrap_receipt_key':'8'*64,'build_key':'a'*64,'artifact':'planner.pyc','suite':'planner-v1','sandbox':'network-none-v1','sandbox_policy_sha256':'f'*64},{'sequence':2,'kind':'artifact.publish','component':'planner','bootstrap_receipt_key':'8'*64,'build_key':'a'*64,'artifact':'planner.pyc','receipt_schema':'robausam-bootstrap-store-v1'}]
		auth={'schema':AUTH_SCHEMA,'component':'planner','source_sha256':'b'*64,'bootstrap_receipt_key':'8'*64,'component_build_key':'a'*64,'build_plan_sha256':'c'*64,'source_effects_sha256':'d'*64,'source_effects_policy_sha256':'9'*64,'host_grants_sha256':'e'*64,'sandbox_policy_sha256':'f'*64,'effects':effects}
		self.assertTrue(validate_authorization(auth,'planner','b'*64))
		with self.assertRaises(ValueError):validate_authorization(auth,'planner','0'*64)
		bad=copy.deepcopy(auth);bad['effects'][1]['kind']='artifact.publish'
		with self.assertRaises(ValueError):validate_authorization(bad,'planner','b'*64)

	def test_cache_read_effect_is_bound_to_receipt_and_artifact(self):
		e={'sequence':0,'kind':'cache.read','component':'planner','bootstrap_receipt_key':'a'*64,'build_key':'b'*64,'artifact':'planner.pyc','profile':'signed-bootstrap-cache-v1','receipt_sha256':'c'*64,'artifact_sha256':'d'*64}
		self.assertTrue(validate_cache_read_effect(e,'planner','b'*64,'a'*64,'planner.pyc','c'*64,'d'*64))
		for field,value in (('receipt_sha256','0'*64),('artifact_sha256','0'*64),('bootstrap_receipt_key','0'*64),('artifact','../../x')):
			bad=copy.deepcopy(e);bad[field]=value
			with self.subTest(field=field),self.assertRaises(ValueError):validate_cache_read_effect(bad,'planner','b'*64,'a'*64,'planner.pyc','c'*64,'d'*64)
