import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from src.robausam.native_effects import NativeEffectsStore,encode,decode
from src.robausam.native_proof import DEFAULT_RUST

class NativeEffectTests(unittest.TestCase):
	def test_transport_rejects_trailing_and_duplicate_output(self):
		with self.assertRaises(ValueError):decode(struct.pack('>I',0)+b'x',[])
		with self.assertRaises(ValueError):decode(struct.pack('>I',1)+b'\x02',[{}])
	@unittest.skipUnless(DEFAULT_RUST.is_file() and shutil.which('bwrap') and shutil.which('openssl') and os.getenv('ROBAUSAM_Z3'),'requires pinned Rust, sandbox and Z3')
	def test_native_effects_and_successor_chain(self):
		root=Path(__file__).resolve().parents[1]
		with tempfile.TemporaryDirectory() as t:
			p=Path(t);priv=p/'priv';pub=p/'pub'
			subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',priv],check=True,capture_output=True);priv.chmod(0o600);subprocess.run(['openssl','pkey','-in',priv,'-pubout','-out',pub],check=True,capture_output=True)
			s=NativeEffectsStore(p/'store',pub);cases=s.h.fixtures();self.assertEqual(len(cases),456);self.assertEqual(sum(s.h.reference(x)['ok'] for x in cases),410)
			r=s.build(priv);self.assertEqual(r['receipt']['cases'],456);priv.unlink();self.assertEqual(s.build()['cache'],'hit')
			artifact=s.entry/s.artifact_name
			for data in (b'',struct.pack('>I',1025),struct.pack('>I',1)+b'\xff',struct.pack('>I',0)+b'x',struct.pack('>I',1)+b'\x03'+struct.pack('>I',2)+struct.pack('>I',1)+b'a\x00'+struct.pack('>I',1)+b'a\x00'):
				with self.assertRaises(subprocess.CalledProcessError):s.h.raw(artifact,data)
			out=p/'result.json'
			subprocess.run([sys.executable,str(root/'benchmarks/successive-generations/run.py'),'--native-effects','--work',str(p/'run'),'--out',str(out),'--z3',os.environ['ROBAUSAM_Z3']],cwd=root,check=True,capture_output=True,timeout=180)
			result=json.loads(out.read_text());self.assertTrue(all(result['checks'].values()))
			self.assertEqual([sum(c['compile_calls'] for c in x['components'].values()) for x in result['runs'].values()],[8,8,0,6,0])
			self.assertTrue(all(x['components']['effects']['target']=='rust-native-linux-x86_64' for x in result['runs'].values()))
			self.assertFalse((p/'run/private.pem').exists())
