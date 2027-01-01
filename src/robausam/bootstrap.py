"""Experimental bootstrap compiler: exact proposals, signed test receipts, shadow planning.

The operator supplies the trust root. This is not a production signer or proof of
English fidelity. A mismatch blocks the build instead of silently falling back.
"""
import argparse
from dataclasses import asdict
import importlib.util
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
from .build_keys import Keys, plan
from .registry import canonical, sha, file_sha, safe_file, openssl

ROOT=Path(__file__).resolve().parents[2]
SCHEMA='robausam-bootstrap-store-v1'
COMPONENTS={'planner':('build-planner','build_planner.py','benchmarks/bootstrap/run.py','src/robausam/build_keys.py',615,'planner.pyc'),'proof':('proof-obligations','proof_obligations.py','benchmarks/proof-bootstrap/harness.py','src/robausam/contracts.py',258,'proof.pyc')}


def load_harness(path):
	p=ROOT/path
	spec=importlib.util.spec_from_file_location('robausam_bootstrap_harness',p)
	module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


class BootstrapStore:
	def __init__(self,store,public_key,component='planner'):
		self.store=Path(store).absolute();self.public_key=Path(public_key).absolute()
		if self.store.is_symlink():raise ValueError('unsafe bootstrap store')
		if not self.public_key.is_file():raise ValueError('explicit public trust root required')
		if component not in COMPONENTS:raise ValueError('unsupported bootstrap component')
		stem,proposal,harness,reference,self.case_count,self.artifact_name=COMPONENTS[component]
		self.public_bytes=self.public_key.read_bytes();self.h=load_harness(harness)
		manifest=ROOT/'bootstrap/proposals'/f'{stem}.json';m=json.loads(manifest.read_text())
		self.source=ROOT/'bootstrap/specs'/f'{stem}.robau';self.proposal=ROOT/'bootstrap/proposals'/proposal
		if m['source']!=str(self.source.relative_to(ROOT)) or m['proposal']!=str(self.proposal.relative_to(ROOT)) or m['source_sha256']!=file_sha(self.source) or m['proposal_sha256']!=file_sha(self.proposal):raise ValueError('proposal/source binding mismatch')
		self.proposal_bytes=self.proposal.read_bytes();self.source_bytes=self.source.read_bytes()
		self.identity={'schema':SCHEMA,'component':component,'source_sha256':sha(self.source_bytes),'proposal_sha256':sha(self.proposal_bytes),'manifest_sha256':file_sha(manifest),'harness_sha256':file_sha(ROOT/harness),'reference_sha256':file_sha(ROOT/reference),'shared_harness_sha256':file_sha(ROOT/'benchmarks/bootstrap/run.py'),'contract_fixtures_sha256':file_sha(ROOT/'benchmarks/contracts/cases.py') if component=='proof' else None,'store_code_sha256':file_sha(Path(__file__)),'registry_code_sha256':file_sha(ROOT/'src/robausam/registry.py'),'python':sys.version,'compiler_sha256':file_sha(Path(sys.executable).resolve()),'runtime_sha256':file_sha(Path('/usr/bin/python3').resolve()),'platform':platform.machine(),'bwrap_sha256':file_sha(Path(shutil.which('bwrap'))),'openssl_sha256':file_sha(Path(shutil.which('openssl'))),'signer_sha256':sha(self.public_bytes)}
		self.key=sha(canonical(self.identity));self.entry=self.store/self.key

	def _signature(self,payload,sig):
		with tempfile.TemporaryDirectory(prefix='robau-signature-') as t:
			p=Path(t);(p/'payload').write_bytes(payload);(p/'signature').write_bytes(sig);(p/'public').write_bytes(self.public_bytes)
			openssl(['pkeyutl','-verify','-rawin','-pubin','-inkey',p/'public','-in',p/'payload','-sigfile',p/'signature'])

	def verified_bytes(self):
		if self.entry.is_symlink() or not self.entry.is_dir():raise ValueError('missing or unsafe bootstrap entry')
		if set(p.name for p in self.entry.iterdir())!={'receipt.json','signature',self.artifact_name}:raise ValueError('unexpected bootstrap entry contents')
		payload=safe_file(self.entry,'receipt.json').read_bytes();sig=safe_file(self.entry,'signature').read_bytes();self._signature(payload,sig)
		r=json.loads(payload);artifact=safe_file(self.entry,self.artifact_name).read_bytes()
		if canonical(r)!=payload or r['identity']!=self.identity or r['key']!=self.key or r['verification']!='differential-shadow-v1' or r['cases']!=self.case_count or r['artifact_sha256']!=sha(artifact) or r['stage2_sha256']!=sha(artifact):raise ValueError('bootstrap receipt mismatch')
		return r,artifact

	def verify(self):return self.verified_bytes()[0]

	def build(self,private_key=None):
		self.store.mkdir(mode=0o700,parents=True,exist_ok=True)
		if self.entry.exists() or self.entry.is_symlink():return {'cache':'hit','receipt':self.verify()}
		if private_key is None:raise ValueError('cache miss requires explicitly supplied signing key')
		cases=self.h.fixtures();expected=[self.h.reference(x) for x in cases]
		if len(cases)!=self.case_count:raise ValueError('unexpected verification fixture count')
		with tempfile.TemporaryDirectory(prefix='.stage-',dir=self.store) as t:
			p=Path(t);src=p/'proposal.py';src.write_bytes(self.proposal_bytes);one=p/self.artifact_name;two=p/'repeat.pyc';self.h.compile_candidate(src,one);self.h.compile_candidate(src,two)
			if one.read_bytes()!=two.read_bytes() or self.h.sandbox(one,cases)!=expected or self.h.sandbox(two,cases)!=expected:raise ValueError('bootstrap differential or reproducibility check failed')
			r={'key':self.key,'identity':self.identity,'verification':'differential-shadow-v1','cases':len(cases),'fixture_sha256':sha(canonical(cases)),'expected_sha256':sha(canonical(expected)),'artifact_sha256':file_sha(one),'stage2_sha256':file_sha(two)}
			payload=canonical(r);(p/'receipt.json').write_bytes(payload);sig=openssl(['pkeyutl','-sign','-rawin','-inkey',Path(private_key).absolute(),'-in',p/'receipt.json']);self._signature(payload,sig);(p/'signature').write_bytes(sig)
			src.unlink();two.unlink();p.rename(self.entry)
		return {'cache':'miss','receipt':self.verify()}

	def execute(self,items):
		r,artifact=self.verified_bytes()
		# Verify and execute the same byte snapshot, not a later read of the cache path.
		with tempfile.TemporaryDirectory(prefix='robau-planner-') as t:
			p=Path(t)/self.artifact_name;p.write_bytes(artifact);out=self.h.sandbox(p,items)
		return out,r


def shadow_plan(store,blocks,*,toolchain,verification_policy,integration_tests=None):
	"""Use candidate results only after exact equality with independent reference."""
	reference=plan(blocks,toolchain=toolchain,verification_policy=verification_policy,integration_tests=integration_tests)
	request={'blocks':[dict(asdict(b),dependencies=list(b.dependencies),interface_only=sorted(b.interface_only)) for b in blocks],'toolchain':toolchain,'verification_policy':verification_policy,'integration_tests':integration_tests}
	out,r=store.execute([{'op':'plan','request':request}]);expected=[{'ok':True,'value':{n:asdict(k) for n,k in reference.items()}}]
	if out!=expected:raise ValueError('generated planner disagrees with trusted reference')
	return {n:Keys(**k) for n,k in out[0]['value'].items()},{'mode':'generated-shadow','receipt_key':r['key'],'artifact_sha256':r['artifact_sha256'],'matched_reference':True}


def main():
	p=argparse.ArgumentParser(prog='robau bootstrap',description=__doc__);sub=p.add_subparsers(dest='command',required=True)
	for command in ('build','verify','plan'):
		s=sub.add_parser(command);s.add_argument('--store',type=Path,required=True);s.add_argument('--public-key',type=Path,required=True);s.add_argument('--component',choices=tuple(COMPONENTS),default='planner')
		if command=='build':s.add_argument('--private-key',type=Path)
		if command=='plan':s.add_argument('request',type=Path)
	a=p.parse_args();store=BootstrapStore(a.store,a.public_key,a.component)
	if a.command=='plan' and a.component!='planner':p.error('plan requires planner component')
	try:
		if a.command=='build':result=store.build(a.private_key)
		elif a.command=='verify':result=store.verify()
		else:
			from .build_keys import Block
			r=json.loads(a.request.read_text());blocks=[Block(b['name'],b['ir'],b['contract'],tuple(b.get('dependencies',[])),frozenset(b.get('interface_only',[])),b.get('tests')) for b in r['blocks']];keys,evidence=shadow_plan(store,blocks,toolchain=r['toolchain'],verification_policy=r['verification_policy'],integration_tests=r.get('integration_tests'));result={'keys':{n:asdict(k) for n,k in keys.items()},'planner':evidence}
		print(json.dumps(result,indent=2,ensure_ascii=False))
	except (ValueError,KeyError,OSError,subprocess.SubprocessError) as e:p.exit(1,'bootstrap rejected: '+str(e)+'\n')
if __name__=='__main__':main()
