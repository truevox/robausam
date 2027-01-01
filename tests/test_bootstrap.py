import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from src.robausam.bootstrap import BootstrapStore,shadow_plan
from src.robausam.build_keys import Block

class ShadowTests(unittest.TestCase):
	def test_disagreement_blocks(self):
		class Wrong:
			def execute(self,items):return [{'ok':True,'value':{}}],{}
		with self.assertRaisesRegex(ValueError,'disagrees'):
			shadow_plan(Wrong(),[Block('a',{}, {})],toolchain='t',verification_policy='v')

@unittest.skipUnless(shutil.which('bwrap') and shutil.which('openssl'),'requires local bubblewrap and OpenSSL')
class BootstrapStoreTests(unittest.TestCase):
	def test_public_only_reuse_and_reject_tampering(self):
		with tempfile.TemporaryDirectory() as t:
			p=Path(t);priv=p/'private';pub=p/'public'
			subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',priv],check=True,capture_output=True)
			subprocess.run(['openssl','pkey','-in',priv,'-pubout','-out',pub],check=True,capture_output=True)
			s=BootstrapStore(p/'store',pub);self.assertEqual(s.build(priv)['cache'],'miss');priv.unlink()
			self.assertEqual(s.build()['cache'],'hit');self.assertEqual(s.verify()['cases'],615)
			keys,e=shadow_plan(s,[Block('a',{},{}),Block('b',{}, {},('a',),frozenset({'a'}))],toolchain='t',verification_policy='v');self.assertEqual(set(keys),{'a','b'});self.assertTrue(e['matched_reference'])
			artifact=s.entry/'planner.pyc';raw=artifact.read_bytes();artifact.write_bytes(raw+b'x')
			with self.assertRaisesRegex(ValueError,'receipt mismatch'):s.verify()
			artifact.write_bytes(raw);receipt=s.entry/'receipt.json';raw=receipt.read_bytes();receipt.write_bytes(raw+b' ')
			with self.assertRaises(subprocess.CalledProcessError):s.verify()
			receipt.write_bytes(raw);s.verify()
			wrong=p/'wrong';subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',wrong],check=True,capture_output=True);wrongpub=p/'wrongpub';subprocess.run(['openssl','pkey','-in',wrong,'-pubout','-out',wrongpub],check=True,capture_output=True)
			with self.assertRaises(ValueError):BootstrapStore(p/'store',wrongpub).verify()
