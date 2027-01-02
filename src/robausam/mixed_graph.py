"""Experimental mixed-language compiler graph with exact incremental reuse.

Stage zero owns all execution and trust. Generated planners supply decisions
only after shadow equality. A component's intrinsic identity plus coupled
dependency build identities determines its graph cache entry.
"""
import argparse
from dataclasses import asdict
import json
from pathlib import Path
import time
from .bootstrap import BootstrapStore,ROOT,shadow_plan
from .native_proof import NativeProofStore,DEFAULT_RUST
from .native_coordinator import NativeCoordinatorStore
from .native_effects import NativeEffectsStore
from .native_planner import NativePlannerStore
from .build_keys import Block
from .build_coordinator import plan as reference_plan
from .effects import authorize,validate_authorization,validate_cache_read_effect,AUTH_SCHEMA
from .registry import canonical,sha,file_sha

ORDER=('planner','proof','effects','coordinator')
DEPS={'planner':(),'proof':(),'effects':('planner','proof'),'coordinator':('planner','proof','effects')}
BUILDERS={n:'rust-native-v1' if n=='proof' else 'python-bytecode-v1' for n in ORDER}

def stores_at(root,pub,rust,variant,native_coordinator=False,native_effects=False,native_planner=False):
	return {n:NativeProofStore(root,pub,rust,variant) if n=='proof' else NativeCoordinatorStore(root,pub,rust) if n=='coordinator' and native_coordinator else NativeEffectsStore(root,pub,rust) if n=='effects' and native_effects else NativePlannerStore(root,pub,rust) if n=='planner' and native_planner else BootstrapStore(root,pub,n) for n in ORDER}

def recovery(root,pub,priv,*,native_coordinator=False,native_effects=False,native_planner=False,rust=DEFAULT_RUST):
	"""Establish the independent recovery control plane, separately accounted."""
	out={};counts={}
	for n in ('planner','effects','coordinator'):
		s=NativeCoordinatorStore(root,pub,rust) if n=='coordinator' and native_coordinator else NativeEffectsStore(root,pub,rust) if n=='effects' and native_effects else NativePlannerStore(root,pub,rust) if n=='planner' and native_planner else BootstrapStore(root,pub,n);r=s.build(priv);out[n]=s;counts[n]=r['cache']
	return out,counts

def exact(store,op,request,expected):
	got,receipt=store.execute([{'op':op,'request':request}])
	if got!=[{'ok':True,'value':expected}]:raise ValueError('generated '+op+' disagrees with reference')
	return got[0]['value'],receipt['key']

def prepare(root,pub,rust,variant,engines,native_coordinator=False,native_effects=False,native_planner=False):
	stores=stores_at(root,pub,rust,variant,native_coordinator,native_effects,native_planner)
	builders={n:('rust-native-v1' if s.identity.get('target')=='rust-native-linux-x86_64' else 'python-bytecode-v1') for n,s in stores.items()}
	# Do not put every component's identity into the global toolchain key:
	# doing so would invalidate unrelated roots on every change.
	policies={n:json.loads((ROOT/'bootstrap/policies'/f'{n}.json').read_text()) for n in ('source-effects','host-grants','sandbox-policy')}
	source=policies['source-effects'];host=policies['host-grants'];sandbox=policies['sandbox-policy']
	if sandbox.get('id')!='network-none-v1' or sandbox.get('network')!='none':raise ValueError('unsafe sandbox policy')
	for policy in (source,host):
		if len(policy['components'])!=len(ORDER) or {x['component'] for x in policy['components']}!=set(ORDER):raise ValueError('policy component mismatch')
	ph={n:sha(canonical(v)) for n,v in policies.items()}
	if set(engines)!={'planner','effects','coordinator'}:raise ValueError('missing or excess control engine')
	control={}
	for n,s in engines.items():
		r=s.verify()
		if s.identity['component']!=n or s.public_bytes!=Path(pub).read_bytes():raise ValueError('control role/trust mismatch')
		# Exact control executable and intrinsic verification policy matter;
		# generation-specific receipt identities would cause recursive invalidation.
		intrinsic={k:v for k,v in s.identity.items() if k not in ('graph_build_key','graph_integration_key','graph_dependencies','mixed_host_sha256')}
		control[n]={'artifact_sha256':r['artifact_sha256'],'intrinsic_sha256':sha(canonical(intrinsic))}
	toolchain={'schema':'mixed-graph-v2','host_adapter_sha256':file_sha(Path(__file__)),'policy_hashes':ph,'control_implementations':control}
	blocks=[]
	for n,s in stores.items():
		decl=next(x['capabilities'] for x in source['components'] if x['component']==n)
		blocks.append(Block(n,{'intrinsic_identity':s.key,'proposal_sha256':s.identity['proposal_sha256'],'builder':builders[n]}, {'role':n,'effects':decl,'target':s.identity.get('target','python-bootstrap')},DEPS[n],tests={'cases':s.case_count}))
	keys,evidence=shadow_plan(engines['planner'],blocks,toolchain=toolchain,verification_policy='mixed-graph-differential-v1',integration_tests='coupled-build-closure-v1')
	for n,s in stores.items():
		s.identity.update(graph_build_key=keys[n].build,graph_integration_key=keys[n].integration,graph_dependencies={d:keys[d].build for d in DEPS[n]},mixed_host_sha256=toolchain['host_adapter_sha256'])
		s.key=sha(canonical(s.identity));s.entry=s.store/s.key
	return stores,keys,evidence,policies,ph

def build_graph(root,pub,priv,engines,rust=DEFAULT_RUST,variant='original',*,deny_native=False,native_coordinator=False,native_effects=False,native_planner=False):
	start=time.monotonic()
	stores,keys,planner_evidence,policies,ph=prepare(root,pub,rust,variant,engines,native_coordinator,native_effects,native_planner)
	builders={n:('rust-native-v1' if s.identity.get('target')=='rust-native-linux-x86_64' else 'python-bytecode-v1') for n,s in stores.items()}
	# Corrupt existing entries are never converted into misses.
	cached={}
	for n,s in stores.items():
		if s.entry.exists() or s.entry.is_symlink():
			r=s.verify()
			if r['effect_authorization'] is None:raise ValueError('graph cache entry has no effect authorization')
			cached[n]=r
	request={'schema':'robausam-build-actions-v1','components':[{'name':n,'key':keys[n].build,'dependencies':list(DEPS[n]),'status':'verified' if n in cached else 'missing','builder':builders[n],'source_sha256':s.identity['proposal_sha256'],'artifact':s.artifact_name,'tests':n+'-v1'} for n,s in stores.items()]}
	plan,coord_key=exact(engines['coordinator'],'plan',request,reference_plan(request))
	declarations={'schema':'robausam-source-effects-v1','components':[{**row,'source_sha256':stores[row['component']].identity['proposal_sha256'],'bootstrap_receipt_key':stores[row['component']].key} for row in policies['source-effects']['components']]}
	host=policies['host-grants']
	if deny_native:
		host=json.loads(json.dumps(host))
		for row in host['components']:
			row['capabilities']=[c for c in row['capabilities'] if c.get('builder')!='rust-native-v1']
	verified={n:{'receipt_sha256':sha(canonical(r)),'artifact_sha256':r['artifact_sha256']} for n,r in cached.items()}
	er={'schema':'robausam-effect-request-v1','plan':plan,'source_effects':declarations,'host_grants':host,'verified':verified,'sandbox_policy_sha256':ph['sandbox-policy']}
	try:expected=authorize(er)
	except (ValueError,TypeError,KeyError):
		got,_=engines['effects'].execute([{'op':'authorize','request':er}])
		if got!=[{'ok':False}]:raise ValueError('generated effect denial disagrees with reference')
		raise
	effect_plan,effect_key=exact(engines['effects'],'authorize',er,expected)
	# Preflight the complete graph before starting any target build.
	authorizations={}
	for n in plan['order']:
		s=stores[n];effects=[e for e in effect_plan['effects'] if e['component']==n]
		if n in cached:
			if len(effects)!=1:raise ValueError('unexpected reuse effect count')
			validate_cache_read_effect(effects[0],n,keys[n].build,s.key,s.artifact_name,verified[n]['receipt_sha256'],verified[n]['artifact_sha256'])
		else:
			auth={'schema':AUTH_SCHEMA,'component':n,'source_sha256':s.identity['proposal_sha256'],'bootstrap_receipt_key':s.key,'component_build_key':keys[n].build,'build_plan_sha256':effect_plan['build_plan_sha256'],'source_effects_sha256':effect_plan['source_effects_sha256'],'source_effects_policy_sha256':ph['source-effects'],'host_grants_sha256':effect_plan['host_grants_sha256'],'sandbox_policy_sha256':effect_plan['sandbox_policy_sha256'],'effects':effects}
			validate_authorization(auth,n,s.identity['proposal_sha256'],s.identity,s.key,s.artifact_name)
			authorizations[n]=auth
	if authorizations and priv is None:raise ValueError('graph cache misses require explicit signing key')
	results={}
	for n in plan['order']:
		s=stores[n]
		counts={'compile_calls':0,'test_batches':0}
		compile_original=s.h.compile_candidate;sandbox_original=s.h.sandbox
		def compile_count(*args,_fn=compile_original,_counts=counts):
			_counts['compile_calls']+=1;return _fn(*args)
		def sandbox_count(*args,_fn=sandbox_original,_counts=counts):
			_counts['test_batches']+=1;return _fn(*args)
		s.h.compile_candidate=compile_count;s.h.sandbox=sandbox_count
		if n in cached:
			r=s.verify()
			if r!=cached[n]:raise ValueError('cache receipt changed after preflight')
			mode='hit'
		else:
			rb=s.build(priv,effect_authorization=authorizations[n])
			if rb['cache']!='miss':raise ValueError('unexpected concurrent graph publication')
			r=rb['receipt'];mode='miss'
		results[n]={'cache':mode,'target':s.identity.get('target','python-bootstrap'),'artifact_sha256':r['artifact_sha256'],'receipt_sha256':sha(canonical(r)),'receipt_key':s.key,'build_key':keys[n].build,**counts}
	# Public-key-only read-back, including the exact dependency identity.
	for n,s in stores.items():
		r=s.verify()
		if sha(canonical(r))!=results[n]['receipt_sha256']:raise ValueError('read-back changed')
	return {'variant':variant,'native_coordinator':native_coordinator,'native_effects':native_effects,'native_planner':native_planner,'control_receipts':{n:{'key':s.key,'artifact_sha256':s.verify()['artifact_sha256']} for n,s in engines.items()},'keys':{n:asdict(k) for n,k in keys.items()},'components':results,'planner':planner_evidence,'coordinator_receipt_key':coord_key,'effect_receipt_key':effect_key,'plan':plan,'effects':effect_plan,'llm_calls':0,'elapsed_ms':round((time.monotonic()-start)*1000,2)},stores

def main():
	p=argparse.ArgumentParser();p.add_argument('--store',type=Path,required=True);p.add_argument('--recovery',type=Path,required=True);p.add_argument('--public-key',type=Path,required=True);p.add_argument('--private-key',type=Path);p.add_argument('--rust',type=Path,default=DEFAULT_RUST);p.add_argument('--variant',choices=('original','alternate'),default='original');p.add_argument('--native-coordinator',action='store_true');p.add_argument('--native-effects',action='store_true');p.add_argument('--native-planner',action='store_true');a=p.parse_args()
	engines,counts=recovery(a.recovery,a.public_key,a.private_key,native_coordinator=a.native_coordinator,native_effects=a.native_effects,native_planner=a.native_planner,rust=a.rust);r,_=build_graph(a.store,a.public_key,a.private_key,engines,a.rust,a.variant,native_coordinator=a.native_coordinator,native_effects=a.native_effects,native_planner=a.native_planner);r['recovery_cache']=counts;print(json.dumps(r,indent=2))
if __name__=='__main__':main()
