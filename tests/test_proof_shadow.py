import shutil
import subprocess
import tempfile
import unittest
import os
from pathlib import Path
from src.robausam.bootstrap import BootstrapStore
from src.robausam.contracts import Contract, Solver, compatibility
from src.robausam.proof_shadow import ObligationShadow

class ProofShadowTests(unittest.TestCase):
	def test_disagreement_blocks_before_solver(self):
		class Reject:
			def check(self,*args):raise ValueError('generated obligations disagree')
		class NoSolver:
			version='test';sha256='test';obligation_shadow=Reject()
			def check(self,*args):raise AssertionError('solver must not be called')
		c=Contract(('i64',),('i64',));r=compatibility(c,c,NoSolver());self.assertEqual(r['status'],'unknown');self.assertEqual(r['obligations'],[])
	@unittest.skipUnless(shutil.which('bwrap') and shutil.which('openssl') and os.getenv('ROBAUSAM_Z3'),'requires local tools')
	def test_real_shadow_and_tampered_artifact(self):
		with tempfile.TemporaryDirectory() as d:
			p=Path(d);priv=p/'private';pub=p/'public';subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',priv],check=True,capture_output=True);subprocess.run(['openssl','pkey','-in',priv,'-pubout','-out',pub],check=True,capture_output=True)
			store=BootstrapStore(p/'store',pub,'proof');self.assertEqual(store.build(priv)['receipt']['cases'],258);priv.unlink();self.assertEqual(store.build()['cache'],'hit')
			s=Solver(os.environ['ROBAUSAM_Z3']);s.obligation_shadow=ObligationShadow(store);c=Contract(('i64',),('i64',),post=('=','y0','x0'));r=compatibility(c,c,s);self.assertEqual(r['status'],'compatible');self.assertTrue(r['obligation_generator']['matched_reference']);self.assertEqual(s.obligation_shadow.records,4)
			artifact=store.entry/store.artifact_name;artifact.write_bytes(artifact.read_bytes()+b'X');r=compatibility(c,c,s);self.assertEqual(r['status'],'unknown');self.assertEqual(r['obligations'],[])
