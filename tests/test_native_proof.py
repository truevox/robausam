import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
from src.robausam.native_proof import NativeProofStore,DEFAULT_RUST,encode,decode
from src.robausam.proof_shadow import ObligationShadow
from src.robausam.contracts import Contract,Solver,compatibility

class NativeTransportTests(unittest.TestCase):
	def test_rejects_bad_frames(self):
		for raw in (b'',struct.pack('>I',1),struct.pack('>I',0)+b'x'):
			with self.assertRaises(ValueError):decode(raw,0)
		with self.assertRaises(ValueError):encode([{}])

@unittest.skipUnless(DEFAULT_RUST.is_file() and shutil.which('bwrap') and shutil.which('openssl'),'requires pinned local Rust and sandbox')
class NativeProofTests(unittest.TestCase):
	def test_native_signed_artifact_and_fail_closed(self):
		with tempfile.TemporaryDirectory() as d:
			p=Path(d);priv=p/'private';pub=p/'public'
			subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',priv],check=True,capture_output=True);priv.chmod(0o600)
			subprocess.run(['openssl','pkey','-in',priv,'-pubout','-out',pub],check=True,capture_output=True)
			s=NativeProofStore(p/'store',pub);r=s.build(priv);self.assertEqual(r['cache'],'miss');self.assertEqual(s.h.compile_calls,2);self.assertEqual(r['receipt']['cases'],258);priv.unlink();self.assertEqual(s.build()['cache'],'hit');self.assertEqual(s.h.compile_calls,2)
			artifact=s.entry/s.artifact_name;self.assertEqual(artifact.read_bytes()[:4],b'\x7fELF');snapshot=p/'snapshot';snapshot.write_bytes(s.verified_bytes()[1]);cases=s.h.fixtures()
			for invalid in (b'',encode(cases[:1])[:-1],encode(cases[:1])+b'x',struct.pack('>I',1025),struct.pack('>I',1)+struct.pack('>I',9)):
				with self.assertRaises(subprocess.CalledProcessError):s.h.raw(snapshot,invalid)
			actual,_=s.execute(cases);self.assertEqual(actual,[s.h.reference(x) for x in cases])
			if os.getenv('ROBAUSAM_Z3'):
				solver=Solver(os.environ['ROBAUSAM_Z3']);solver.obligation_shadow=ObligationShadow(s);c=Contract(('i64',),('i64',),post=('=','y0','x0'));self.assertEqual(compatibility(c,c,solver)['status'],'compatible')
			artifact.chmod(0o600);artifact.write_bytes(artifact.read_bytes()+b'X')
			with self.assertRaises(ValueError):s.verify()
			if os.getenv('ROBAUSAM_Z3'):
				r=compatibility(c,c,solver);self.assertEqual(r['status'],'unknown');self.assertEqual(r['obligations'],[])
