#!/usr/bin/env python3
"""Stage-0 verification of a source-bound frontier planner proposal.
Stage-1 plans the next build of itself; external CPython still compiles it.
"""
import argparse
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import py_compile
import random
import subprocess
import sys
import tempfile
import time
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[1];sys.path.insert(0,str(ROOT))
from src.robausam.build_keys import Block,plan,changes,digest

FIELDS=('contract','build','unit_verification','integration')
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def canonical(x):return json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode()
def req(blocks,**kw):return {'blocks':blocks,'toolchain':kw.get('toolchain',{'target':'python-bootstrap','version':1}),'verification_policy':kw.get('policy','v1'),'integration_tests':kw.get('tests')}
def block(name,deps=(),iface=(),**kw):return {'name':name,'dependencies':list(deps),'interface_only':list(iface),'ir':kw.get('ir',{'name':name}),'contract':kw.get('contract',{'out':'key'}),'tests':kw.get('tests')}
def item(r):return {'op':'plan','request':r}
def reference(i):
	try:
		if i['op']=='plan':
			r=i['request'];bs=[Block(b['name'],b['ir'],b['contract'],tuple(b.get('dependencies',[])),frozenset(b.get('interface_only',[])),b.get('tests')) for b in r['blocks']];return {'ok':True,'value':{n:asdict(k) for n,k in plan(bs,toolchain=r['toolchain'],verification_policy=r['verification_policy'],integration_tests=r.get('integration_tests')).items()}}
		if i['op']=='digest':return {'ok':True,'value':digest(i['kind'],i['value'])}
		if i['op']=='changes':
			from src.robausam.build_keys import Keys
			return {'ok':True,'value':changes({n:Keys(**v) for n,v in i['old'].items()},{n:Keys(**v) for n,v in i['new'].items()})}
	except (ValueError,TypeError,KeyError,OverflowError):return {'ok':False}

def sandbox(p,items):
	cmd=['bwrap','--unshare-all','--die-with-parent','--new-session','--ro-bind','/usr','/usr','--ro-bind','/lib','/lib','--ro-bind','/lib64','/lib64','--proc','/proc','--dev','/dev','--tmpfs','/tmp','--clearenv','--ro-bind',str(p),'/tmp/planner.pyc','/usr/bin/python3','-I','-B','/tmp/planner.pyc']
	return json.loads(subprocess.run(cmd,input=canonical(items),capture_output=True,check=True,timeout=30).stdout)

def fixtures():
	r=random.Random(270101);items=[item(req([])),item(req([block('α')])),item(req([block('a',('a',))])),item(req([block('a',('missing',))])),item(req([block('a'),block('a')])),item(req([block('a'),block('b',('a','a'))])),item(req([block('a'),block('b',(),('a',))])),item(req([block('a',('b',)),block('b',('a',))]))]
	for value in (None,True,123,-17,'💜\nα',{'z':1,'a':[False,None,{'é':2}]},[0.0,-0.0,1e-7,1e20]):items.append({'op':'digest','kind':'fixture','value':value})
	for n in range(200):
		bs=[]
		for j in range(r.randrange(1,25)):
			name=f'b{j:02}';deps=r.sample([b['name'] for b in bs],r.randrange(min(len(bs),5)+1));iface=[d for d in deps if r.randrange(2)];bs.append(block(name,deps,iface,ir={'n':r.randrange(-100,100),'text':'λ'},tests=[r.randrange(8)]))
		r.shuffle(bs);a=req(bs);items.append(item(a));b=json.loads(json.dumps(a));b['blocks'][r.randrange(len(bs))]['ir']={'changed':n};items.append(item(b));items.append({'op':'changes','old':reference(item(a))['value'],'new':reference(item(b))['value']})
	return items

def compile_candidate(src,dst):py_compile.compile(str(src),cfile=str(dst),dfile='robausam/bootstrap/build_planner.py',doraise=True,invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
def main():
	p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);a=p.parse_args();start=time.monotonic();manifest=json.loads((ROOT/'bootstrap/proposals/build-planner.json').read_text());src=ROOT/manifest['proposal'];spec=ROOT/manifest['source'];assert sha(src)==manifest['proposal_sha256'] and sha(spec)==manifest['source_sha256'];cases=fixtures();expected=[reference(i) for i in cases]
	with tempfile.TemporaryDirectory(prefix='robausam-bootstrap-') as t:
		d=Path(t);one=d/'stage1.pyc';two=d/'stage2.pyc';compile_candidate(src,one);actual=sandbox(one,cases);assert actual==expected, next((i for i,(x,y) in enumerate(zip(actual,expected)) if x!=y),'length')
		# Planner uses its own source/proposal identity and exact bootstrap dependencies.
		selfblocks=[block('spec',ir={'sha256':sha(spec)}),block('proposal',('spec',),ir={'sha256':sha(src)}),block('planner',('proposal',),ir={'compiler':'cpython checked hash pyc'},tests={'fixture_count':len(cases)}),block('cli',('planner',),('planner',),ir={'transport':'json-v1'})];own=req(selfblocks,toolchain={'python':sys.version,'executable_sha256':sha(Path(sys.executable).resolve())},policy={'test_harness_sha256':sha(Path(__file__))})
		stage0=reference(item(own));stage1=sandbox(one,[item(own)])[0];assert stage0==stage1
		compile_candidate(src,two);assert sha(one)==sha(two);assert sandbox(two,cases)==expected;assert sandbox(two,[item(own)])[0]==stage1
		# Real incremental identities: change only planner implementation IR, preserve interface.
		modified=json.loads(json.dumps(own));modified['blocks'][2]['ir']['revision']='example-change';before=stage1['value'];after=sandbox(two,[item(modified)])[0]['value'];delta=sandbox(two,[{'op':'changes','old':before,'new':after}])[0]['value'];assert delta['build']==['planner'] and delta['integration']==['cli','planner'] and delta['contract']==[]
		receipt={'schema':'bootstrap-test-attestation-v1','spec_sha256':sha(spec),'proposal_sha256':sha(src),'artifact_sha256':sha(one),'stage2_sha256':sha(two),'planner_key':before['planner']['build'],'fixture_sha256':hashlib.sha256(canonical(cases)).hexdigest(),'expected_sha256':hashlib.sha256(canonical(expected)).hexdigest(),'harness_sha256':sha(Path(__file__)),'cases':len(cases),'stage1_pass':True,'stage2_pass':True,'self_plan_match':True,'incremental_delta':delta,'toolchain':own['toolchain'],'limits':'differential and reproducibility evidence; no proof of arbitrary English fidelity, no self-hosted code generation'}
		priv=d/'private.pem';pub=d/'public.pem';payload=d/'receipt.json';sig=d/'receipt.sig';payload.write_bytes(canonical(receipt));subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',priv],check=True,capture_output=True);priv.chmod(0o600);subprocess.run(['openssl','pkey','-in',priv,'-pubout','-out',pub],check=True,capture_output=True);subprocess.run(['openssl','pkeyutl','-sign','-rawin','-inkey',priv,'-in',payload,'-out',sig],check=True,capture_output=True);subprocess.run(['openssl','pkeyutl','-verify','-rawin','-pubin','-inkey',pub,'-in',payload,'-sigfile',sig],check=True,capture_output=True);bad=d/'bad.json';bad.write_bytes(payload.read_bytes()+b' ');assert subprocess.run(['openssl','pkeyutl','-verify','-rawin','-pubin','-inkey',pub,'-in',bad,'-sigfile',sig],capture_output=True).returncode!=0
		out={'receipt':receipt,'public_key':pub.read_text(),'signature_hex':sig.read_bytes().hex(),'tampered_receipt':'rejected','elapsed_ms':round((time.monotonic()-start)*1000,2)}
	a.out.write_text(json.dumps(out,indent=2)+'\n');print(json.dumps(receipt,indent=2))
if __name__=='__main__':main()
