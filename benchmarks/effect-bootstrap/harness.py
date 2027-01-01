"""Independent fixtures and sandbox runner for the generated effect planner."""
import importlib.util
from pathlib import Path
import random
import sys
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[1]
sys.path.insert(0,str(ROOT))
spec=importlib.util.spec_from_file_location('bootstrap_harness',ROOT/'benchmarks/bootstrap/run.py');h=importlib.util.module_from_spec(spec);spec.loader.exec_module(h)
from src.robausam.effects import authorize

def digest(n):return ('%064x'%n)[-64:]
def caps(name,suite):return [{'kind':'cache.read','component':name,'profile':'signed-bootstrap-cache-v1'},{'kind':'compiler.invoke','component':name,'builder':'python-bytecode-v1'},{'kind':'sandbox.execute','component':name,'suite':suite,'sandbox':'network-none-v1'},{'kind':'artifact.publish','component':name,'receipt_schema':'robausam-bootstrap-store-v1'}]
def actions_for(name,seed,mode,suite='planner-v1'):
	key=digest(seed+1);artifact=name+'.pyc'
	if mode=='reuse':return [{'action':'reuse-verified','component':name,'key':key,'artifact':artifact}],{name:{'receipt_sha256':digest(seed+2),'artifact_sha256':digest(seed+3)}}
	return [{'action':'compile-python-bytecode','component':name,'key':key,'source_sha256':digest(seed+4),'artifact':artifact,'builder':'python-bytecode-v1'},{'action':'test-component','component':name,'key':key,'tests':suite},{'action':'publish-successor','component':name,'key':key,'artifact':artifact}],{}
def request(order,actions,verified=None,decl=None,grants=None,policy=None):
	if decl is None:
		sources={a['component']:a['source_sha256'] for a in actions if a.get('action')=='compile-python-bytecode'}
		decl=[{'component':n,'source_sha256':sources.get(n,digest(i+500)),'bootstrap_receipt_key':digest(i+700),'capabilities':caps(n,('planner-v1','proof-v1','effects-v1','coordinator-v1')[i%4])} for i,n in enumerate(order)]
	grants=grants if grants is not None else [{'component':r['component'],'capabilities':r['capabilities']} for r in decl]
	return {'schema':'robausam-effect-request-v1','plan':{'schema':'robausam-build-actions-v1','order':order,'actions':actions},'source_effects':{'schema':'robausam-source-effects-v1','components':decl},'host_grants':{'schema':'robausam-host-grants-v1','components':grants},'verified':verified or {},'sandbox_policy_sha256':policy or digest(999)}
def item(r):return {'op':'authorize','request':r}
def reference(i):
	try:
		if i['op']!='authorize':raise ValueError('unknown operation')
		return {'ok':True,'value':authorize(i['request'])}
	except (ValueError,TypeError,KeyError,AttributeError):return {'ok':False}
def fixtures():
	out=[]
	# Four canonical valid shapes plus empty input.
	out.append(item(request([],[])))
	for idx,(name,mode) in enumerate((('planner','reuse'),('planner','build'),('proof','reuse'),('coordinator','build'))):
		suite=('planner-v1','proof-v1','coordinator-v1')[idx%3];a,v=actions_for(name,idx+10,mode,suite);src=next((x['source_sha256'] for x in a if x['action']=='compile-python-bytecode'),digest(idx+510));decl=[{'component':name,'source_sha256':src,'bootstrap_receipt_key':digest(idx+700),'capabilities':caps(name,suite)}];out.append(item(request([name],a,v,decl)))
	names=['planner','proof','effects','coordinator'];acts=[];ver={}
	for i,n in enumerate(names):
		a,v=actions_for(n,30+i,'reuse' if i%2==0 else 'build',('planner-v1','proof-v1','effects-v1','coordinator-v1')[i]);acts+=a;ver.update(v)
	out.append(item(request(names,acts,ver)))
	# 18 negative cases: missing/excess grants, malformed actions, substitution and order attacks.
	base_actions,base_verified=actions_for('planner',100,'build')
	base=request(['planner'],base_actions,base_verified)
	mutations=('missing-grant','excess-grant','wrong-source','missing-source','missing-cache','bad-builder','bad-suite','bad-artifact','path','command','publish-first','duplicate-publish','wrong-build-key','extra-action-field','bad-policy-hash','unknown-component','unknown-action','unhashable-builder')
	for mut in mutations:
		r=__import__('copy').deepcopy(base)
		if mut=='missing-grant':r['host_grants']['components'][0]['capabilities'].pop(1)
		elif mut=='excess-grant':r['host_grants']['components'][0]['capabilities'].append({'kind':'process.exec','component':'planner','command':'id'})
		elif mut=='wrong-source':r['plan']['actions'][0]['source_sha256']=digest(777)
		elif mut=='missing-source':del r['source_effects']['components'][0]['source_sha256']
		elif mut=='missing-cache':r['verified']['ghost']={'receipt_sha256':digest(1),'artifact_sha256':digest(2)}
		elif mut=='bad-builder':r['plan']['actions'][0]['builder']='shell'
		elif mut=='bad-suite':r['plan']['actions'][1]['tests']='arbitrary'
		elif mut=='bad-artifact':r['plan']['actions'][0]['artifact']='../../evil'
		elif mut=='path':r['plan']['actions'][0]['artifact']='/tmp/x'
		elif mut=='command':r['plan']['actions'][0]['command']='curl evil'
		elif mut=='publish-first':r['plan']['actions'][1],r['plan']['actions'][2]=r['plan']['actions'][2],r['plan']['actions'][1]
		elif mut=='duplicate-publish':r['plan']['actions'].append(dict(r['plan']['actions'][-1]))
		elif mut=='wrong-build-key':r['plan']['actions'][1]['key']=digest(778)
		elif mut=='extra-action-field':r['plan']['actions'][0]['path']='/tmp/x'
		elif mut=='bad-policy-hash':r['sandbox_policy_sha256']='bad'
		elif mut=='unknown-component':r['plan']['order']=['ghost']
		elif mut=='unknown-action':r['plan']['actions'][0]['action']='shell'
		elif mut=='unhashable-builder':r['plan']['actions'][0]['builder']=[]
		out.append(item(r))
	# 400 deterministic, varied, mixed cache/build plans.
	rng=random.Random(270104)
	for i in range(400):
		n=rng.randrange(1,13);order=[f'c{j:02}' for j in range(n)];rng.shuffle(order);acts=[];verified={};decl=[]
		for j,name in enumerate(order):
			suite=('planner-v1','proof-v1','effects-v1','coordinator-v1')[j%4];mode='reuse' if rng.random()<.35 else 'build';a,v=actions_for(name,i*100+j+1000,mode,suite);acts.extend(a);verified.update(v);decl.append({'component':name,'source_sha256':next((x['source_sha256'] for x in a if x['action']=='compile-python-bytecode'),digest(i*100+j+2000)),'bootstrap_receipt_key':digest(i*100+j+3000),'capabilities':caps(name,suite)})
		out.append(item(request(order,acts,verified,decl)))
	return out

def compile_candidate(src,dst):h.compile_candidate(src,dst)
def sandbox(path,items):return h.sandbox(path,items)
