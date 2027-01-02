import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from src.robausam.native_proof import DEFAULT_RUST

class SuccessiveGenerationTests(unittest.TestCase):
	@unittest.skipUnless(DEFAULT_RUST.is_file() and shutil.which('bwrap') and shutil.which('openssl') and os.getenv('ROBAUSAM_Z3'),'requires pinned local Rust, sandbox and Z3')
	def test_native_coordinator_successor_chain(self):
		root=Path(__file__).resolve().parents[1]
		with tempfile.TemporaryDirectory() as t:
			p=Path(t);out=p/'results.json'
			subprocess.run([sys.executable,str(root/'benchmarks/successive-generations/run.py'),'--work',str(p/'run'),'--out',str(out),'--z3',os.environ['ROBAUSAM_Z3']],cwd=root,check=True,capture_output=True,timeout=180)
			r=json.loads(out.read_text())
			self.assertTrue(all(r['checks'].values()))
			self.assertEqual([sum(c['compile_calls'] for c in v['components'].values()) for v in r['runs'].values()],[8,8,0,6,0])
			self.assertFalse((p/'run/private.pem').exists())
