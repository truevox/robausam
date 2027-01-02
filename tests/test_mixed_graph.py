import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from src.robausam.native_proof import DEFAULT_RUST
from src.robausam.build_coordinator import plan

class MixedGraphTests(unittest.TestCase):
	@unittest.skipUnless(DEFAULT_RUST.is_file() and shutil.which('bwrap') and shutil.which('openssl') and os.getenv('ROBAUSAM_Z3'),'requires local pinned toolchain, sandbox and Z3')
	def test_native_change_revert_and_denials(self):
		root=Path(__file__).resolve().parents[1]
		with tempfile.TemporaryDirectory() as t:
			p=Path(t);out=p/'result.json'
			subprocess.run([sys.executable,str(root/'benchmarks/mixed-graph/run.py'),'--work',str(p/'work'),'--out',str(out),'--z3',os.environ['ROBAUSAM_Z3']],cwd=root,check=True,capture_output=True,timeout=120)
			r=json.loads(out.read_text())
			self.assertEqual(r['negative_checks']['missing_native_grant'],'rejected before target write')
			self.assertEqual(r['negative_checks']['tampered_native_cache'],'rejected, not rebuilt')
			self.assertEqual([sum(x['compile_calls'] for x in row['components'].values()) for row in r['runs'].values()],[8,0,6,0])
			self.assertFalse((p/'work/private.pem').exists())
