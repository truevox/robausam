"""Experimental signed registry for trusted typed builds, independent of floor schemas.

A signature authenticates a trusted build attestation, not arbitrary program truth.
The builder is the only intended manifest issuer; no unsigned external imports.
"""
from dataclasses import asdict
import json
from pathlib import Path
import re
import sqlite3
import tempfile
from .contracts import Contract, prepare, compatibility
from .registry import canonical, sha, safe_file, file_sha, openssl

SCHEMA='robausam-typed-capability-v1'
SOURCE_SCHEMA='robausam-typed-capability-source-v2'

def decode_contract(d):
	if set(d)!=set(Contract.__dataclass_fields__):raise ValueError('invalid contract fields')
	c=Contract(tuple(d['inputs']),tuple(d['outputs']),d['pre'],d['post'],tuple(d['effects']),d['platform'],d['abi']);prepare(c);return c

class TypedRegistry:
	def __init__(self, db, cache, public_key):
		self.cache=Path(cache).resolve();self.public_key=Path(public_key).resolve();self.db=sqlite3.connect(db)
		self.db.execute('CREATE TABLE IF NOT EXISTS typed (id TEXT PRIMARY KEY, signature_key TEXT NOT NULL, manifest BLOB NOT NULL, signature BLOB NOT NULL)');self.db.execute('CREATE INDEX IF NOT EXISTS typed_signature ON typed(signature_key)');self.db.execute('CREATE TABLE IF NOT EXISTS revoked (id TEXT PRIMARY KEY)');self.db.commit()
	@staticmethod
	def key(c):return canonical([c.inputs,c.outputs,c.platform,c.abi]).decode()
	def _verify(self,payload,sig):
		with tempfile.TemporaryDirectory() as tmp:
			p=Path(tmp)/'manifest';s=Path(tmp)/'signature';p.write_bytes(payload);s.write_bytes(sig)
			openssl(['pkeyutl','-verify','-rawin','-pubin','-inkey',self.public_key,'-in',p,'-sigfile',s])
	def _validate(self,m):
		if m['schema'] not in (SCHEMA,SOURCE_SCHEMA) or not re.fullmatch('[0-9a-f]{64}',m['build_key']):raise ValueError('invalid manifest')
		if sha(canonical(m['identity']))!=m['build_key'] or m['identity']['contract']!=m['contract']:raise ValueError('build identity mismatch')
		c=decode_contract(m['contract']);root=self.cache/m['build_key']
		if root.is_symlink() or not root.is_dir():raise ValueError('unsafe build path')
		required={'contract.json','block.quod','block.rs','lib.rs','proof.txt','unit.json','totality.json','capability.so'}
		if m['schema']==SOURCE_SCHEMA:
			required |= {'source.robau','source.ace','ape.xml','bindings.json','fidelity.json'}
			for name in required-{'contract.json','block.quod','block.rs','lib.rs','proof.txt','unit.json','totality.json','capability.so'}:
				if m['identity']['source_evidence'][name]!=m['files'][name]:raise ValueError('source evidence mismatch')
		if set(m['files'])!=required:raise ValueError('missing or unknown build evidence')
		for name,digest in m['files'].items():
			if file_sha(safe_file(root,name))!=digest:raise ValueError('artifact integrity mismatch: '+name)
		if json.loads((root/'contract.json').read_text())!=m['contract']:raise ValueError('contract evidence mismatch')
		if m['artifact_sha256']!=m['files']['capability.so']:raise ValueError('artifact hash mismatch')
		if (root/'proof.txt').read_text().strip()!=m['proof_summary']:raise ValueError('proof summary mismatch')
		total=json.loads((root/'totality.json').read_text())
		if total['status']!='compatible' or total['solver']['sha256']!=m['identity']['z3_binary']:raise ValueError('totality evidence mismatch')
		return c
	def attest_trusted_build(self,m,private_key):
		# Trusted builder only: do not expose this signing operation to untrusted inputs.
		c=self._validate(m);payload=canonical(m);ident=sha(payload)
		with tempfile.TemporaryDirectory() as tmp:
			p=Path(tmp)/'manifest';p.write_bytes(payload);sig=openssl(['pkeyutl','-sign','-rawin','-inkey',private_key,'-in',p])
		self._verify(payload,sig)
		with self.db:self.db.execute('INSERT OR IGNORE INTO typed VALUES (?,?,?,?)',(ident,self.key(c),payload,sig))
		return ident
	def search(self,request,solver):
		import subprocess
		found=[];rejected=[]
		for ident,payload,sig in self.db.execute('SELECT id,manifest,signature FROM typed WHERE signature_key=? AND id NOT IN (SELECT id FROM revoked)',(self.key(request),)):
			try:
				if sha(payload)!=ident:raise ValueError('manifest hash mismatch')
				self._verify(payload,sig);m=json.loads(payload);c=self._validate(m)
				proof=compatibility(request,c,solver)
				if proof['status']=='compatible':found.append({'id':ident,'manifest':m,'proof':proof})
				else:rejected.append({'id':ident,'name':m['name'],'proof':proof})
			except (ValueError,KeyError,TypeError,OSError,subprocess.SubprocessError) as e:rejected.append({'id':ident,'reason':str(e)})
		return sorted(found,key=lambda x:x['manifest']['name']),rejected
