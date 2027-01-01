from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from src.robausam.bootstrap import BootstrapStore,COMPONENTS,self_build,load_harness
from src.robausam.build_coordinator import plan

class BuildCoordinatorTests(unittest.TestCase):
	def test_rejects_untrusted_effects_and_paths(self):
		h=load_harness(COMPONENTS['coordinator'][2]);component=h.component;request=h.request
		for change in ({'builder':'shell'},{'tests':'arbitrary'},{'artifact':'../../evil'},{'artifact':'..'}):
			c=component('one',**change)
			with self.subTest(change=change),self.assertRaises(ValueError):plan(request([c]))
	def test_shared_dependencies_and_missing_propagation(self):
		h=load_harness(COMPONENTS['coordinator'][2]);component=h.component;request=h.request
		x=request([component('a',status='missing'),component('b',('a',),status='missing'),component('c',('a',),status='missing'),component('d',('b','c'),status='missing')])
		r=plan(x);self.assertEqual(r['order'],['a','b','c','d']);self.assertEqual([a['component'] for a in r['actions'] if a['action']=='compile-python-bytecode'],['a','b','c','d'])
	@unittest.skipUnless(shutil.which('bwrap') and shutil.which('openssl'),'requires local bootstrap tools')
	def test_generated_coordinator_and_full_graph_successor(self):
		with tempfile.TemporaryDirectory() as t:
			p=Path(t);priv=p/'private';pub=p/'public';subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',priv],check=True,capture_output=True);priv.chmod(0o600);subprocess.run(['openssl','pkey','-in',priv,'-pubout','-out',pub],check=True,capture_output=True)
			stores={n:BootstrapStore(p/'stage1-store',pub,n) for n in COMPONENTS}
			for n,s in stores.items():self.assertEqual(s.build(priv)['cache'],'miss')
			for n,s in stores.items():self.assertEqual(s.build()['cache'],'hit')
			for n in ('coordinator','effects'):
				h=load_harness(COMPONENTS[n][2]);self.assertEqual(len(h.fixtures()),424)
			with tempfile.TemporaryDirectory() as d:
				r=self_build(p/'stage1-store',pub,priv,Path(d)/'successor');receipt=r['receipt']
				self.assertEqual(receipt['build_plan']['order'],['planner','proof','effects','coordinator'])
				self.assertEqual([(a['action'],a['component']) for a in receipt['build_plan']['actions']],[(action,name) for name in ('planner','proof','effects','coordinator') for action in ('compile-python-bytecode','test-component','publish-successor')])
				self.assertEqual(len(receipt['build_effect_plan']['effects']),12);self.assertEqual(len(receipt['cache_effect_plan']['effects']),4)
				self.assertEqual(receipt['effect_count'],16);self.assertTrue(receipt['successor_components_byte_identical_to_stage1'])
				self.assertEqual(len(receipt['execution_trace']),16)
				self.assertEqual({x.name for x in Path(r['output']).iterdir()},{'store','receipt.json','signature'})
				stores['coordinator']._signature((Path(r['output'])/'receipt.json').read_bytes(),(Path(r['output'])/'signature').read_bytes())
				for name in COMPONENTS:
					successor=BootstrapStore(Path(r['output'])/'store',pub,name);built=successor.verify();self.assertIsNotNone(built['effect_authorization']);self.assertEqual(built['effect_authorization']['component_build_key'],receipt['build_keys'][name]['build']);self.assertEqual(built['artifact_sha256'],stores[name].verify()['artifact_sha256'])
				artifact=Path(r['output'])/'store'/stores['coordinator'].key/'coordinator.pyc';artifact.write_bytes(artifact.read_bytes()+b'X')
				with self.assertRaises(ValueError):BootstrapStore(Path(r['output'])/'store',pub,'coordinator').verify()
