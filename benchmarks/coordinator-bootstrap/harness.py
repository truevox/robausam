"""Independent fixtures and sandbox runner for the generated build coordinator."""
import importlib.util
from pathlib import Path
import random
import sys
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[1]
sys.path.insert(0,str(ROOT))
spec=importlib.util.spec_from_file_location('bootstrap_harness',ROOT/'benchmarks/bootstrap/run.py');h=importlib.util.module_from_spec(spec);spec.loader.exec_module(h)
from src.robausam.build_coordinator import plan as reference_plan

def digest(n):return ('%064x'%n)[-64:]
def component(name,deps=(),status='verified',seed=0,**kw):return {'name':name,'key':digest(seed+1),'dependencies':list(deps),'status':status,'builder':kw.get('builder','python-bytecode-v1'),'source_sha256':digest(seed+2),'artifact':kw.get('artifact',name+'.pyc'),'tests':kw.get('tests','coordinator-v1')}
def request(items):return {'schema':'robausam-build-actions-v1','components':items}
def reference(item):
	try:return {'ok':True,'value':reference_plan(item['request'])}
	except (ValueError,TypeError,KeyError):return {'ok':False}
def fixtures():
	out=[]
	fixed=[[],[component('solo')],[component('z'),component('a',('z',),status='missing')],[component('a',('b','c')),component('b'),component('c'),component('d',('b','c'))],[component('a',status='missing'),component('b',('a',),status='missing'),component('c',('b',),status='missing')]]
	for xs in fixed:out.append({'op':'plan','request':request(xs)})
	base=[component('a'),component('b',('a',))]
	for mut in ('dup-name','bad-key','bad-source','bad-status','bad-builder','bad-test','bad-artifact','path','dup-dep','unknown-dep','cycle','verified-missing-dep','extra-field','missing-field','bad-schema','unhashable-builder','unhashable-tests','dot-artifact','dotdot-artifact'):
		x=[dict(c,dependencies=list(c['dependencies'])) for c in base];r=request(x)
		if mut=='dup-name':x.append(dict(x[0]))
		elif mut=='bad-key':x[0]['key']='nope'
		elif mut=='bad-source':x[0]['source_sha256']=''
		elif mut=='bad-status':x[0]['status']='untrusted'
		elif mut=='bad-builder':x[0]['builder']='shell'
		elif mut=='bad-test':x[0]['tests']='arbitrary'
		elif mut=='bad-artifact':x[0]['artifact']='../../x'
		elif mut=='path':x[0]['artifact']='/tmp/x'
		elif mut=='dup-dep':x[1]['dependencies']=['a','a']
		elif mut=='unknown-dep':x[1]['dependencies']=['ghost']
		elif mut=='cycle':x[0]['dependencies']=['b']
		elif mut=='verified-missing-dep':x[0]['status']='missing';x[1]['status']='verified'
		elif mut=='extra-field':x[0]['extra']='no'
		elif mut=='missing-field':del x[0]['tests']
		elif mut=='bad-schema':r['schema']='other'
		elif mut=='unhashable-builder':x[0]['builder']=[]
		elif mut=='unhashable-tests':x[0]['tests']={}
		elif mut=='dot-artifact':x[0]['artifact']='.'
		elif mut=='dotdot-artifact':x[0]['artifact']='..'
		out.append({'op':'plan','request':r})
	rng=random.Random(270103)
	for i in range(400):
		n=rng.randrange(1,31);xs=[]
		for j in range(n):
			deps=[f'n{k:02}' for k in range(j) if rng.random()<.11]
			status='missing' if any(x['status']=='missing' for x in xs if x['name'] in deps) or rng.random()<.25 else 'verified'
			xs.append(component(f'n{j:02}',deps,status,seed=i*100+j))
		rng.shuffle(xs);out.append({'op':'plan','request':request(xs)})
	return out

def compile_candidate(src,dst):h.compile_candidate(src,dst)
def sandbox(path,items):return h.sandbox(path,items)
