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
from .effects import authorize as reference_effect_plan, validate_authorization, validate_cache_read_effect, AUTH_SCHEMA

ROOT=Path(__file__).resolve().parents[2]
SCHEMA='robausam-bootstrap-store-v1'
COMPONENTS={'planner':('build-planner','build_planner.py','benchmarks/bootstrap/run.py','src/robausam/build_keys.py',615,'planner.pyc'),'proof':('proof-obligations','proof_obligations.py','benchmarks/proof-bootstrap/harness.py','src/robausam/contracts.py',258,'proof.pyc'),'effects':('build-effects','build_effects.py','benchmarks/effect-bootstrap/harness.py','src/robausam/effects.py',424,'effects.pyc'),'coordinator':('build-coordinator','build_coordinator.py','benchmarks/coordinator-bootstrap/harness.py','src/robausam/build_coordinator.py',424,'coordinator.pyc')}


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
		self.identity={'schema':SCHEMA,'component':component,'source_sha256':sha(self.source_bytes),'proposal_sha256':sha(self.proposal_bytes),'manifest_sha256':file_sha(manifest),'harness_sha256':file_sha(ROOT/harness),'reference_sha256':file_sha(ROOT/reference),'shared_harness_sha256':file_sha(ROOT/'benchmarks/bootstrap/run.py'),'contract_fixtures_sha256':file_sha(ROOT/'benchmarks/contracts/cases.py') if component=='proof' else None,'store_code_sha256':file_sha(Path(__file__)),'registry_code_sha256':file_sha(ROOT/'src/robausam/registry.py'),'python':sys.version,'compiler_sha256':file_sha(Path(sys.executable).resolve()),'runtime_sha256':file_sha(Path('/usr/bin/python3').resolve()),'platform':platform.machine(),'bwrap_sha256':file_sha(Path(shutil.which('bwrap'))),'openssl_sha256':file_sha(Path(shutil.which('openssl'))),'signer_sha256':sha(self.public_bytes),'effect_reference_sha256':file_sha(ROOT/'src/robausam/effects.py'),'source_effects_sha256':sha(canonical(json.loads((ROOT/'bootstrap/policies/source-effects.json').read_text()))),'host_grants_sha256':sha(canonical(json.loads((ROOT/'bootstrap/policies/host-grants.json').read_text()))),'sandbox_policy_sha256':sha(canonical(json.loads((ROOT/'bootstrap/policies/sandbox-policy.json').read_text())))}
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
		if canonical(r)!=payload or set(r)!={'key','identity','verification','cases','fixture_sha256','expected_sha256','artifact_sha256','stage2_sha256','effect_authorization'} or r['identity']!=self.identity or r['key']!=self.key or r['verification']!='differential-shadow-v1' or r['cases']!=self.case_count or r['artifact_sha256']!=sha(artifact) or r['stage2_sha256']!=sha(artifact):raise ValueError('bootstrap receipt mismatch')
		if r['effect_authorization'] is not None:validate_authorization(r['effect_authorization'],self.identity['component'],self.identity['proposal_sha256'],self.identity,self.key,self.artifact_name)
		return r,artifact

	def verify(self):return self.verified_bytes()[0]

	def build(self,private_key=None,*,effect_authorization=None):
		self.store.mkdir(mode=0o700,parents=True,exist_ok=True)
		if self.entry.exists() or self.entry.is_symlink():
			receipt=self.verify()
			if effect_authorization is not None and receipt['effect_authorization']!=effect_authorization:raise ValueError('cached receipt lacks matching effect authorization')
			return {'cache':'hit','receipt':receipt}
		if private_key is None:raise ValueError('cache miss requires explicitly supplied signing key')
		if effect_authorization is not None:validate_authorization(effect_authorization,self.identity['component'],self.identity['proposal_sha256'],self.identity,self.key,self.artifact_name)
		cases=self.h.fixtures();expected=[self.h.reference(x) for x in cases]
		if len(cases)!=self.case_count:raise ValueError('unexpected verification fixture count')
		with tempfile.TemporaryDirectory(prefix='.stage-',dir=self.store) as t:
			p=Path(t);src=p/'proposal.py';src.write_bytes(self.proposal_bytes);one=p/self.artifact_name;two=p/'repeat.pyc';self.h.compile_candidate(src,one);self.h.compile_candidate(src,two)
			if one.read_bytes()!=two.read_bytes() or self.h.sandbox(one,cases)!=expected or self.h.sandbox(two,cases)!=expected:raise ValueError('bootstrap differential or reproducibility check failed')
			r={'key':self.key,'identity':self.identity,'verification':'differential-shadow-v1','cases':len(cases),'fixture_sha256':sha(canonical(cases)),'expected_sha256':sha(canonical(expected)),'artifact_sha256':file_sha(one),'stage2_sha256':file_sha(two),'effect_authorization':effect_authorization}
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
	"""Build and verify a successor for the complete generated compiler graph.

	Generated planner computes identities; generated coordinator orders the
	four-component DAG; generated effect planner authorizes typed effects. The
	stage-0 host remains the only executor and signer.
	"""
	from .build_keys import Block
	from .build_coordinator import plan as reference_coordinate
	from .effects import authorize as reference_effects
	components=tuple(COMPONENTS)
	dependencies={'planner':(),'proof':(),'effects':('planner','proof'),'coordinator':('planner','proof','effects')}
	stores={name:BootstrapStore(store_root,public_key,name) for name in components}
	# Stage 0 verifies the recovery inputs before asking generated code to plan.
	base_receipts={}
	for name in components:
		base_receipts[name]=stores[name].verify() if stores[name].entry.exists() or stores[name].entry.is_symlink() else stores[name].build(private_key)['receipt']
	for name,r in base_receipts.items():
		if r['verification']!='differential-shadow-v1':raise ValueError('unverified stage-0 component: '+name)
	source_policy=json.loads((ROOT/'bootstrap/policies/source-effects.json').read_text())
	host_policy=json.loads((ROOT/'bootstrap/policies/host-grants.json').read_text())
	sandbox_policy=json.loads((ROOT/'bootstrap/policies/sandbox-policy.json').read_text())
	if source_policy.get('schema')!='robausam-source-effects-v1' or host_policy.get('schema')!='robausam-host-grants-v1' or sandbox_policy.get('id')!='network-none-v1' or sandbox_policy.get('network')!='none':raise ValueError('bootstrap effect policy rejected')
	if {x['component'] for x in source_policy['components']}!=set(components) or {x['component'] for x in host_policy['components']}!=set(components):raise ValueError('effect policy does not cover complete compiler graph')
	declarations={'schema':source_policy['schema'],'components':[]}
	for row in source_policy['components']:
		name=row['component']
		declarations['components'].append({'component':name,'source_sha256':stores[name].identity['proposal_sha256'],'bootstrap_receipt_key':stores[name].key,'capabilities':row['capabilities']})
	sandbox_hash=sha(canonical(sandbox_policy));host_policy_hash=sha(canonical(host_policy));source_policy_hash=sha(canonical(source_policy))
	toolchain={'python':sys.version,'runtime_sha256':file_sha(Path('/usr/bin/python3')),'bootstrap_host_sha256':file_sha(Path(__file__)),'effect_reference_sha256':file_sha(ROOT/'src/robausam/effects.py'),'platform':platform.machine(),'sandbox_sha256':file_sha(Path(shutil.which('bwrap'))),'signer_sha256':sha(stores['coordinator'].public_bytes),'source_effects_sha256':source_policy_hash,'host_grants_sha256':host_policy_hash,'sandbox_policy_sha256':sandbox_hash,'bootstrap_receipt_keys':{n:stores[n].key for n in components}}
	blocks=[]
	for name in components:
		store=stores[name];decl=next(x for x in declarations['components'] if x['component']==name)
		ir={'spec_sha256':store.identity['source_sha256'],'proposal_sha256':store.identity['proposal_sha256'],'bootstrap_receipt_key':store.key,'declared_effects':decl['capabilities']}
		contract={'role':{'planner':'dependency build identity and invalidation','proof':'typed proof-obligation generation','effects':'typed host-effect authorization','coordinator':'dependency-ordered successor build planning'}[name],'declared_effects_sha256':sha(canonical(decl['capabilities'])),'host_grants_sha256':host_policy_hash,'sandbox_policy_sha256':sandbox_hash}
		blocks.append(Block(name,ir,contract,dependencies[name],frozenset(),{'fixtures':store.case_count,'suite':{'planner':'planner-v1','proof':'proof-v1','effects':'effects-v1','coordinator':'coordinator-v1'}[name]}))
	planner=stores['planner'];proof=stores['proof'];effect_store=stores['effects'];coordinator=stores['coordinator']
	keys,planner_evidence=shadow_plan(planner,blocks,toolchain=toolchain,verification_policy={'policy':'typed-effects-differential-shadow-v1','source_effects_sha256':source_policy_hash,'host_grants_sha256':host_policy_hash,'sandbox_policy_sha256':sandbox_hash,'harnesses':{n:stores[n].identity['harness_sha256'] for n in components}},integration_tests='full-compiler-graph-successor-v1')
	def coordinator_request(status):
		return {'schema':'robausam-build-actions-v1','components':[{'name':n,'key':keys[n].build,'dependencies':list(dependencies[n]),'status':status,'builder':'python-bytecode-v1','source_sha256':stores[n].identity['proposal_sha256'],'artifact':stores[n].artifact_name,'tests':{'planner':'planner-v1','proof':'proof-v1','effects':'effects-v1','coordinator':'coordinator-v1'}[n]} for n in components]}
	def run_coordinator(request):
		expected=reference_coordinate(request);actual,receipt=coordinator.execute([{'op':'plan','request':request}])
		if actual!=[{'ok':True,'value':expected}]:raise ValueError('generated coordinator disagrees with trusted full-graph reference')
		return expected,receipt
	def effect_request(plan,verified):
		return {'schema':'robausam-effect-request-v1','plan':plan,'source_effects':declarations,'host_grants':host_policy,'verified':verified,'sandbox_policy_sha256':sandbox_hash}
	def run_effects(request):
		expected=reference_effects(request);actual,receipt=effect_store.execute([{'op':'authorize','request':request}])
		if actual!=[{'ok':True,'value':expected}]:raise ValueError('generated effect planner disagrees with trusted host reference')
		return expected,receipt
	# The coordinator plans all four generated components as missing. No cache
	# reuse can hide a stale or omitted component in this full-graph successor.
	build_request=coordinator_request('missing');build_plan,coordinator_receipt=run_coordinator(build_request)
	if build_plan['order']!=['planner','proof','effects','coordinator']:raise ValueError('unexpected full compiler dependency order')
	build_effect_request=effect_request(build_plan,{})
	build_effect_plan,effect_receipt=run_effects(build_effect_request)
	expected_effects=[]
	for name in build_plan['order']:
		expected_effects.extend(['compiler.invoke','sandbox.execute','artifact.publish'])
	if [e['kind'] for e in build_effect_plan['effects']]!=expected_effects or len(expected_effects)!=12:raise ValueError('effect plan does not authorize exact full-graph build')
	# Stage 0 executes only after comparing generated plans to independent
	# references and validating each signed source-bound authorization.
	out=Path(output).absolute()
	if out.exists() or out.is_symlink():raise ValueError('successor output already exists')
	out.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
	tmp=Path(tempfile.mkdtemp(prefix='.robau-full-successor-',dir=out.parent))
	try:
		successor_root=tmp/'store';successor_stores={};successor_receipts={};trace=[]
		for name in build_plan['order']:
			component_effects=[e for e in build_effect_plan['effects'] if e['component']==name]
			auth={'schema':AUTH_SCHEMA,'component':name,'source_sha256':stores[name].identity['proposal_sha256'],'bootstrap_receipt_key':stores[name].key,'component_build_key':keys[name].build,'build_plan_sha256':build_effect_plan['build_plan_sha256'],'source_effects_sha256':build_effect_plan['source_effects_sha256'],'source_effects_policy_sha256':source_policy_hash,'host_grants_sha256':build_effect_plan['host_grants_sha256'],'sandbox_policy_sha256':build_effect_plan['sandbox_policy_sha256'],'effects':component_effects}
			validate_authorization(auth,name,stores[name].identity['proposal_sha256'],stores[name].identity,stores[name].key,stores[name].artifact_name)
			successor=BootstrapStore(successor_root,public_key,name);result=successor.build(private_key,effect_authorization=auth)
			if result['cache']!='miss':raise ValueError('successor unexpectedly reused an existing artifact: '+name)
			r=result['receipt'];successor_stores[name]=successor;successor_receipts[name]=r
			base_artifact=stores[name].verified_bytes()[1]
			if r['artifact_sha256']!=sha(base_artifact):raise ValueError('successor artifact differs from stage-1 artifact: '+name)
			for effect in component_effects:
				trace.append({'sequence':len(trace),'component':name,'capability':effect['kind'],'source_sha256':stores[name].identity['proposal_sha256'],'build_key':effect['build_key'],'artifact':effect['artifact'],'policy_sha256':build_effect_plan['host_grants_sha256'],'plan_sha256':build_effect_plan['build_plan_sha256'],'executor':'trusted-stage0-host'})
		# Now ask the generated coordinator/effect planner to authorize reads of
		# every newly published signed successor, then verify them public-key-only.
		cache_request=coordinator_request('verified');cache_plan,cache_coordinator_receipt=run_coordinator(cache_request)
		verified={n:{'receipt_sha256':sha(canonical(successor_receipts[n])),'artifact_sha256':successor_receipts[n]['artifact_sha256']} for n in components}
		cache_effect_request=effect_request(cache_plan,verified);cache_effect_plan,cache_effect_receipt=run_effects(cache_effect_request)
		if len(cache_effect_plan['effects'])!=len(components) or any(e['kind']!='cache.read' for e in cache_effect_plan['effects']):raise ValueError('cache verification plan is not exact')
		for effect in cache_effect_plan['effects']:
			name=effect['component']
			validate_cache_read_effect(effect,name,keys[name].build,successor_stores[name].key,successor_stores[name].artifact_name,verified[name]['receipt_sha256'],verified[name]['artifact_sha256'])
			r,artifact=successor_stores[name].verified_bytes()
			if sha(canonical(r))!=effect['receipt_sha256'] or sha(artifact)!=effect['artifact_sha256']:raise ValueError('authorized cache read did not match signed evidence')
			trace.append({'sequence':len(trace),'component':name,'capability':effect['kind'],'source_sha256':stores[name].identity['proposal_sha256'],'build_key':effect['build_key'],'artifact':effect['artifact'],'artifact_sha256':effect['artifact_sha256'],'receipt_sha256':effect['receipt_sha256'],'policy_sha256':cache_effect_plan['host_grants_sha256'],'plan_sha256':cache_effect_plan['build_plan_sha256'],'executor':'trusted-stage0-host-public-key-verification'})
		receipt={'schema':'robausam-full-compiler-successor-v1','status':'generated-plans-stage0-executed','generation':2,'components':{n:{'stage1_receipt_key':base_receipts[n]['key'],'stage1_artifact_sha256':base_receipts[n]['artifact_sha256'],'successor_receipt_key':successor_receipts[n]['key'],'successor_receipt_sha256':sha(canonical(successor_receipts[n])),'successor_artifact_sha256':successor_receipts[n]['artifact_sha256'],'effect_authorization_sha256':sha(canonical(successor_receipts[n]['effect_authorization']))} for n in components},'dependencies':{n:list(dependencies[n]) for n in components},'build_keys':{n:asdict(k) for n,k in keys.items()},'planner_evidence':planner_evidence,'build_plan':build_plan,'build_plan_sha256':sha(canonical(build_plan)),'build_effect_plan':build_effect_plan,'build_effect_plan_sha256':sha(canonical(build_effect_plan)),'cache_plan':cache_plan,'cache_effect_plan':cache_effect_plan,'cache_effect_plan_sha256':sha(canonical(cache_effect_plan)),'source_effects_sha256':source_policy_hash,'host_grants_sha256':host_policy_hash,'sandbox_policy_sha256':sandbox_hash,'host_adapter_sha256':file_sha(Path(__file__)),'effect_reference_sha256':file_sha(ROOT/'src/robausam/effects.py'),'coordinator_receipt_key':coordinator_receipt['key'],'effect_planner_receipt_key':effect_receipt['key'],'cache_coordinator_receipt_key':cache_coordinator_receipt['key'],'cache_effect_planner_receipt_key':cache_effect_receipt['key'],'execution_trace':trace,'effect_count':len(trace),'successor_components_byte_identical_to_stage1':True,'trust_root_sha256':sha(coordinator.public_bytes),'limitations':['Stage-0 host still performs filesystem/process effects and signing.','Python checked-hash bytecode remains the bootstrap target; generated source/codegen is not yet self-hosted.','Differential behavior and reproducibility do not prove arbitrary source-language fidelity or absence of common-mode errors.','No production promotion or retirement of stage 0.']}
		payload=canonical(receipt);(tmp/'receipt.json').write_bytes(payload);signature=openssl(['pkeyutl','-sign','-rawin','-inkey',Path(private_key).absolute(),'-in',tmp/'receipt.json']);coordinator._signature(payload,signature);(tmp/'signature').write_bytes(signature)
		tmp.rename(out)
	except Exception:
		if tmp.exists():shutil.rmtree(tmp)
		raise
	published=json.loads((out/'receipt.json').read_text());sig=(out/'signature').read_bytes();coordinator._signature(canonical(published),sig)
	if canonical(published)!=(out/'receipt.json').read_bytes() or published['effect_count']!=16:raise ValueError('published full-graph receipt mismatch')
	for name in components:
		check=BootstrapStore(out/'store',public_key,name);r,artifact=check.verified_bytes()
		auth=r['effect_authorization']
		if auth is None or sha(artifact)!=published['components'][name]['successor_artifact_sha256']:raise ValueError('published successor component failed read-back: '+name)
		if auth['component_build_key']!=published['build_keys'][name]['build'] or auth['build_plan_sha256']!=published['build_effect_plan']['build_plan_sha256'] or auth['source_effects_sha256']!=published['build_effect_plan']['source_effects_sha256'] or auth['host_grants_sha256']!=published['build_effect_plan']['host_grants_sha256']:raise ValueError('component effect receipt is not bound to aggregate generated plan: '+name)
	return {'output':str(out),'receipt':published,'signature_hex':sig.hex(),'public_key':stores['coordinator'].public_bytes.decode(),'components':{n:{'artifact_sha256':published['components'][n]['successor_artifact_sha256'],'receipt_key':published['components'][n]['successor_receipt_key']} for n in components}}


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
