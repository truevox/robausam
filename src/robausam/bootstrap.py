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
COMPONENTS={'planner':('build-planner','build_planner.py','benchmarks/bootstrap/run.py','src/robausam/build_keys.py',615,'planner.pyc'),'proof':('proof-obligations','proof_obligations.py','benchmarks/proof-bootstrap/harness.py','src/robausam/contracts.py',258,'proof.pyc'),'coordinator':('build-coordinator','build_coordinator.py','benchmarks/coordinator-bootstrap/harness.py','src/robausam/build_coordinator.py',424,'coordinator.pyc')}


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



def self_build(store_root,public_key,private_key,output):
	"""Let the generated coordinator schedule its own verified successor build.

	The generated planner computes the dependency identities. The generated
	coordinator emits a declarative plan. This stage-0 host executes only the
	fixed bytecode builder and named test suite, then signs the result.
	"""
	from .build_keys import Block
	from .build_coordinator import plan as reference_coordinate
	stores={name:BootstrapStore(store_root,public_key,name) for name in ('planner','proof','coordinator')}
	receipts={name:stores[name].verify() for name in stores}
	for name in ('planner','proof'):
		if receipts[name]['verification']!='differential-shadow-v1':raise ValueError('unverified prerequisite: '+name)
	planner=stores['planner'];proof=stores['proof'];coordinator=stores['coordinator']
	toolchain={'python':sys.version,'runtime_sha256':file_sha(Path('/usr/bin/python3')),'bootstrap_host_sha256':file_sha(Path(__file__)),'platform':platform.machine(),'sandbox_sha256':file_sha(Path(shutil.which('bwrap'))),'signer_sha256':sha(coordinator.public_bytes)}
	blocks=[
		Block('planner',{'spec_sha256':file_sha(ROOT/'bootstrap/specs/build-planner.robau'),'proposal_sha256':file_sha(ROOT/'bootstrap/proposals/build_planner.py')},{'role':'dependency build identity and invalidation'},tests={'fixtures':615,'suite':'planner-v1'}),
		Block('proof',{'spec_sha256':file_sha(ROOT/'bootstrap/specs/proof-obligations.robau'),'proposal_sha256':file_sha(ROOT/'bootstrap/proposals/proof_obligations.py')},{'role':'typed proof-obligation generation'},tests={'fixtures':258,'suite':'proof-v1'}),
		Block('coordinator',{'spec_sha256':file_sha(ROOT/'bootstrap/specs/build-coordinator.robau'),'proposal_sha256':file_sha(ROOT/'bootstrap/proposals/build_coordinator.py')},{'role':'effect-limited successor build planning'},('planner','proof'),frozenset(),{'fixtures':coordinator.case_count,'suite':'coordinator-v1'}),
	]
	keys,planner_evidence=shadow_plan(planner,blocks,toolchain=toolchain,verification_policy={'policy':'differential-shadow-v1','harnesses':{n:receipts[n]['identity']['harness_sha256'] for n in receipts}},integration_tests='self-successor-build-v1')
	proposal_hash=file_sha(ROOT/'bootstrap/proposals/build_coordinator.py')
	request={'schema':'robausam-build-actions-v1','components':[
		{'name':'planner','key':keys['planner'].build,'dependencies':[],'status':'verified','builder':'python-bytecode-v1','source_sha256':file_sha(ROOT/'bootstrap/proposals/build_planner.py'),'artifact':planner.artifact_name,'tests':'planner-v1'},
		{'name':'proof','key':keys['proof'].build,'dependencies':[],'status':'verified','builder':'python-bytecode-v1','source_sha256':file_sha(ROOT/'bootstrap/proposals/proof_obligations.py'),'artifact':proof.artifact_name,'tests':'proof-v1'},
		{'name':'coordinator','key':keys['coordinator'].build,'dependencies':['planner','proof'],'status':'missing','builder':'python-bytecode-v1','source_sha256':proposal_hash,'artifact':coordinator.artifact_name,'tests':'coordinator-v1'}]}
	expected=reference_coordinate(request);generated,coord_receipt=coordinator.execute([{'op':'plan','request':request}])
	if generated!=[{'ok':True,'value':expected}]:raise ValueError('generated coordinator disagrees with trusted reference')
	# Host-side allowlist: exact three actions, exact component, exact source,
	# exact output basename and exact named test suite. No shell or dynamic path.
	actions=expected['actions'];required=[('reuse-verified','planner'),('reuse-verified','proof'),('compile-python-bytecode','coordinator'),('test-component','coordinator'),('publish-successor','coordinator')]
	if [(a['action'],a['component']) for a in actions]!=required:raise ValueError('unexpected generated action sequence')
	for name in ('planner','proof'):
		a=actions[0 if name=='planner' else 1]
		if a['key']!=keys[name].build or a['artifact']!=stores[name].artifact_name:raise ValueError('invalid reuse action')
		stores[name].verified_bytes()
	compile_action=actions[2];test_action=actions[3];publish_action=actions[4]
	if compile_action!={'action':'compile-python-bytecode','component':'coordinator','key':keys['coordinator'].build,'source_sha256':proposal_hash,'artifact':coordinator.artifact_name,'builder':'python-bytecode-v1'}:raise ValueError('unapproved compile action')
	if test_action!={'action':'test-component','component':'coordinator','key':keys['coordinator'].build,'tests':'coordinator-v1'}:raise ValueError('unapproved test action')
	if publish_action!={'action':'publish-successor','component':'coordinator','key':keys['coordinator'].build,'artifact':coordinator.artifact_name}:raise ValueError('unapproved publish action')
	cases=coordinator.h.fixtures();expected_cases=[coordinator.h.reference(x) for x in cases]
	if len(cases)!=coordinator.case_count:raise ValueError('unexpected coordinator fixture count')
	out=Path(output).absolute()
	if out.exists() or out.is_symlink():raise ValueError('successor output already exists')
	out.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
	with tempfile.TemporaryDirectory(prefix='.robau-successor-',dir=out.parent) as temp:
		t=Path(temp);src=t/'proposal.py';src.write_bytes(coordinator.proposal_bytes);first=t/coordinator.artifact_name;second=t/'repeat.pyc'
		coordinator.h.compile_candidate(src,first);coordinator.h.compile_candidate(src,second)
		if first.read_bytes()!=second.read_bytes() or coordinator.h.sandbox(first,cases)!=expected_cases or coordinator.h.sandbox(second,cases)!=expected_cases:raise ValueError('successor compile or test failed')
		# The successor must reproduce the currently trusted stage-1 artifact.
		_,stage1_bytes=coordinator.verified_bytes()
		if first.read_bytes()!=stage1_bytes:raise ValueError('successor is not byte-identical to stage-1 coordinator')
		receipt={'schema':'robausam-self-successor-v1','status':'stage1-planned-stage0-executed','generation':2,'components':{n:{'bootstrap_receipt_key':receipts[n]['key'],'artifact_sha256':receipts[n]['artifact_sha256']} for n in receipts},'planner_build_keys':{n:asdict(k) for n,k in keys.items()},'planner_evidence':planner_evidence,'coordinator_receipt_key':coord_receipt['key'],'coordinator_artifact_sha256':coord_receipt['artifact_sha256'],'build_plan':expected,'build_plan_sha256':sha(canonical(expected)),'source_sha256':proposal_hash,'successor_sha256':file_sha(first),'stage1_sha256':sha(stage1_bytes),'fixture_count':len(cases),'fixture_sha256':sha(canonical(cases)),'expected_sha256':sha(canonical(expected_cases)),'host_executor_sha256':file_sha(Path(__file__)),'trust_root_sha256':sha(coordinator.public_bytes)}
		payload=canonical(receipt);(t/'receipt.json').write_bytes(payload);sig=openssl(['pkeyutl','-sign','-rawin','-inkey',Path(private_key).absolute(),'-in',t/'receipt.json']);coordinator._signature(payload,sig);(t/'signature').write_bytes(sig);src.unlink();second.unlink();t.rename(out)
	# Verify published receipt and exact artifact after atomic publication.
	published=json.loads((out/'receipt.json').read_text());artifact=safe_file(out,'coordinator.pyc').read_bytes();coordinator._signature(canonical(published),(out/'signature').read_bytes())
	if canonical(published)!=(out/'receipt.json').read_bytes() or sha(artifact)!=published['successor_sha256'] or sha(artifact)!=published['stage1_sha256']:raise ValueError('published successor verification failed')
	return {'output':str(out),'receipt':published,'signature_hex':(out/'signature').read_bytes().hex(),'public_key':coordinator.public_bytes.decode(),'artifact_bytes':len(artifact)}


def main():
	p=argparse.ArgumentParser(prog='robau bootstrap',description=__doc__);sub=p.add_subparsers(dest='command',required=True)
	for command in ('build','verify','plan'):
		s=sub.add_parser(command);s.add_argument('--store',type=Path,required=True);s.add_argument('--public-key',type=Path,required=True);s.add_argument('--component',choices=tuple(COMPONENTS),default='planner')
		if command=='build':s.add_argument('--private-key',type=Path)
		if command=='plan':s.add_argument('request',type=Path)
	sb=sub.add_parser('self-build');sb.add_argument('--store',type=Path,required=True);sb.add_argument('--public-key',type=Path,required=True);sb.add_argument('--private-key',type=Path,required=True);sb.add_argument('--output',type=Path,required=True)
	a=p.parse_args()
	if a.command=='self-build':
		try:print(json.dumps(self_build(a.store,a.public_key,a.private_key,a.output),indent=2,ensure_ascii=False))
		except (ValueError,KeyError,OSError,subprocess.SubprocessError) as e:p.exit(1,'self-build rejected: '+str(e)+'\n')
		return
	store=BootstrapStore(a.store,a.public_key,a.component)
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
