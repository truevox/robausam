"""Exact-source selection receipts, not approximate translation memoization.

Trusted local issuer attests a reviewed source parse and successful solver gate.
Warm lookup checks signature, exact policy identity and current artifact/revocation.
No model or solver is called on a hit. Local trust and TOCTOU limits remain.
"""
from dataclasses import asdict
import json
from pathlib import Path
import re
import tempfile
from .ace_bridge import reviewed_source,validate_ace
from .registry import canonical,sha,file_sha,safe_file,openssl
from .typed_registry import decode_contract

SCHEMA='robausam-source-selection-v1'

class SourceCache:
	def __init__(self,root,registry,public_key,policy):
		self.root=Path(root).resolve();self.root.mkdir(mode=0o700,parents=True,exist_ok=True);self.registry=registry;self.public_key=Path(public_key).resolve();self.policy=json.loads(canonical(policy))
	def identity(self,source):return {'schema':SCHEMA,'source_sha256':sha(source.encode()),'policy':self.policy,'receipt_signer_sha256':file_sha(self.public_key)}
	def key(self,source):return sha(canonical(self.identity(source)))
	def _verify(self,payload,sig):
		with tempfile.TemporaryDirectory() as t:
			p=Path(t)/'p';s=Path(t)/'s';p.write_bytes(payload);s.write_bytes(sig);openssl(['pkeyutl','-verify','-rawin','-pubin','-inkey',self.public_key,'-in',p,'-sigfile',s])
	def lookup(self,source):
		key=self.key(source);entry=self.root/key
		if not entry.exists() and not entry.is_symlink():return None
		if entry.is_symlink() or not entry.is_dir():raise ValueError('unsafe cache entry')
		payload=safe_file(entry,'receipt.json').read_bytes();sig=safe_file(entry,'signature').read_bytes();self._verify(payload,sig);r=json.loads(payload)
		if canonical(r)!=payload or r['identity']!=self.identity(source) or r['source']!=source or r['key']!=key:raise ValueError('receipt identity mismatch')
		if r['compatibility']['status']!='compatible':raise ValueError('not a compatible receipt')
		current=self.registry.validate_selection(r['selection']['store'],r['selection']['id'])
		if any(current[k]!=r['selection'][k] for k in ('id','store','artifact_sha256','symbol')):raise ValueError('selected artifact changed')
		return {'cache':'hit','contract':decode_contract(r['contract']),'selection':current,'key':key}
	def resolve(self,source,ape,lexicon,solver,private_key,*,build_on_miss=None):
		# Only a trusted local compiler may call this signing operation.
		hit=self.lookup(source)
		if hit is not None:return hit
		if solver.sha256!=self.policy['z3_sha256'] or file_sha(Path(ape))!=self.policy['ape_wrapper_sha256'] or file_sha(Path(lexicon))!=self.policy['lexicon_sha256']:raise ValueError('policy/tool mismatch')
		l=reviewed_source(source);xml=validate_ace(l,ape,lexicon);hits,rejected=self.registry.search(l.contract,solver)
		resolution='registry-reuse'
		def check_rejections(rows):
			if any(r.get('reason')!='no registered component of this signature' and (r.get('reason') is not None or r.get('proof',r.get('compatibility',{})).get('status')!='incompatible') for r in rows):raise ValueError('uncertain or invalid registry evidence; refusing to build around it')
		if build_on_miss is not None:check_rejections(rejected)
		if not hits:
			if build_on_miss is None:raise ValueError('no compatible verified artifact; compile separately')
			if private_key is None:raise ValueError('cold build requires explicit signing key')
			build_on_miss(source,solver,private_key)
			hits,rejected=self.registry.search(l.contract,solver);check_rejections(rejected)
			if not hits:raise ValueError('newly built artifact failed compatibility discovery')
			resolution='built'
		if private_key is None:raise ValueError('new source receipt requires explicit signing key')
		h=hits[0];current=self.registry.validate_selection(h['store'],h['id'])
		if current['artifact_sha256']!=h['artifact_sha256']:raise ValueError('selection changed')
		key=self.key(source);r={'key':key,'identity':self.identity(source),'source':source,'ace':l.ace,'ape_xml':xml,'bindings':l.bindings,'contract':asdict(l.contract),'selection':{k:current[k] for k in ('id','store','artifact_sha256','symbol')},'compatibility':h['compatibility']};payload=canonical(r)
		with tempfile.TemporaryDirectory(prefix='.stage-',dir=self.root) as t:
			p=Path(t);(p/'receipt.json').write_bytes(payload);sig=openssl(['pkeyutl','-sign','-rawin','-inkey',private_key,'-in',p/'receipt.json']);self._verify(payload,sig);(p/'signature').write_bytes(sig);p.rename(self.root/key)
		return {**self.lookup(source),'cache':'miss','resolution':resolution}


def local_policy(registry,ape,lexicon,z3,toolchain_manifest,context='reviewed-source-v1'):
	"""Exact local policy fingerprint, not a hermetic dependency closure."""
	here=Path(__file__).resolve().parent;stores=[registry.legacy,*registry.typed]
	return {'context':context,'code':{n:file_sha(here/n) for n in ('source_cache.py','ace_bridge.py','contracts.py','registry.py','typed_registry.py','unified.py','source_build.py','conditional_oracle.py')},'ape_wrapper_sha256':file_sha(Path(ape)),'lexicon_sha256':file_sha(Path(lexicon)),'z3_sha256':file_sha(Path(z3)),'toolchain_manifest_sha256':file_sha(Path(toolchain_manifest)),'store_keys':[file_sha(s.public_key) for s in stores]}
