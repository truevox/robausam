import json
from pathlib import Path
import shutil
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from src.robausam import revocations
from src.robausam.registry import canonical

@unittest.skipUnless(shutil.which('openssl'),'requires openssl')
class RevocationTests(unittest.TestCase):
	def test_signed_cumulative_and_missing_tampered_ledger(self):
		with tempfile.TemporaryDirectory() as t:
			p=Path(t);key=p/'key';pub=p/'pub';root=p/'root';root.mkdir()
			subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',key],check=True,capture_output=True)
			subprocess.run(['openssl','pkey','-in',key,'-pubout','-out',pub],check=True,capture_output=True)
			w=SimpleNamespace(root=root,public=pub,private=key,workspace_id='a'*64)
			revocations.initialize(root,pub,key,w.workspace_id)
			self.assertEqual(revocations.load(root,pub,w.workspace_id)['sequence'],0)
			self.assertEqual(revocations.revoke(w,'f'*64)['ledger_sequence'],1)
			self.assertEqual(revocations.revoke(w,'0'*64)['ledger_sequence'],2)
			self.assertEqual(revocations.revoke(w,'f'*64)['ledger_sequence'],2)
			self.assertEqual(revocations.load(root,pub,w.workspace_id)['revoked_sources'],['0'*64,'f'*64])
			w.private=None
			with self.assertRaises(ValueError):revocations.revoke(w,'1'*64)
			pth=root/'monitor-revocations.json';raw=pth.read_bytes();d=json.loads(raw);d['payload']['revoked_sources']=[];d['payload']['sequence']=0;pth.write_bytes(canonical(d))
			with self.assertRaises(subprocess.CalledProcessError):revocations.load(root,pub,w.workspace_id)
			pth.write_bytes(raw)
			with self.assertRaises(ValueError):revocations.load(root,pub,'b'*64)
			pth.unlink()
			with self.assertRaises(ValueError):revocations.load(root,pub,w.workspace_id)
