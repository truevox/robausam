import json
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
	def test_generated_coordinator_and_self_successor(self):
		with tempfile.TemporaryDirectory() as t:
			p=Path(t);priv=p/'private';pub=p/'public';subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',priv],check=True,capture_output=True);priv.chmod(0o600);subprocess.run(['openssl','pkey','-in',priv,'-pubout','-out',pub],check=True,capture_output=True)
			stores={n:BootstrapStore(p/'store',pub,n) for n in ('planner','proof','coordinator')}
			for n,s in stores.items():self.assertEqual(s.build(priv)['cache'],'miss')
			for n,s in stores.items():self.assertEqual(s.build()['cache'],'hit')
			h=load_harness(COMPONENTS['coordinator'][2]);self.assertEqual(len(h.fixtures()),424)
			with tempfile.TemporaryDirectory() as d:
				r=self_build(p/'store',pub,priv,Path(d)/'successor')
				a=[(x['action'],x['component']) for x in r['receipt']['build_plan']['actions']]
				self.assertEqual(a,[('reuse-verified','planner'),('reuse-verified','proof'),('compile-python-bytecode','coordinator'),('test-component','coordinator'),('publish-successor','coordinator')])
				self.assertEqual(r['receipt']['successor_sha256'],r['receipt']['stage1_sha256'])
				self.assertEqual(r['receipt']['fixture_count'],424)
				self.assertEqual({x.name for x in Path(r['output']).iterdir()},{'coordinator.pyc','receipt.json','signature'})
				stores['coordinator']._signature((Path(r['output'])/'receipt.json').read_bytes(),(Path(r['output'])/'signature').read_bytes())
				artifact=Path(r['output'])/'coordinator.pyc';artifact.write_bytes(artifact.read_bytes()+b'X')
				self.assertNotEqual(__import__('hashlib').sha256(artifact.read_bytes()).hexdigest(),r['receipt']['successor_sha256'])
