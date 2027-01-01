#!/usr/bin/env python3
"""Two separately built Rust shared objects, reused through an explicit C ABI.
Narrow reviewed floor grammar, trusted local cache; not general code synthesis.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT))
from src.robausam.build_keys import Block, plan
spec = importlib.util.spec_from_file_location('walk', HERE.parent/'walking-skeleton/run.py')
w = importlib.util.module_from_spec(spec); spec.loader.exec_module(w)

# Each exact behavior is private to a version; callers rely ONLY on the common
# interface and composition rule. The broad behavioral guarantee is derived
# from the supported threshold range; not an added user requirement.
ABI = {'type':'extern C i64 -> i64', 'caller_guarantee':'result >= input and result >= 0', 'effects':'pure', 'platform':'Linux x86_64'}
UNIT_DRIVER = '''import ctypes,json,sys
f=getattr(ctypes.CDLL('/work/'+sys.argv[1]),sys.argv[2]); f.argtypes=[ctypes.c_int64]; f.restype=ctypes.c_int64
print(json.dumps([f(x) for x in json.loads(sys.argv[3])]))'''

def publish(cache, key, kind, identity, required, build):
	entry = cache/key
	def check():
		if entry.is_symlink() or not entry.is_dir(): raise RuntimeError('invalid cache path')
		receipt = entry/'receipt.json'
		if receipt.is_symlink() or not receipt.is_file(): raise RuntimeError('invalid receipt')
		r=json.loads(receipt.read_text())
		if r['key']!=key or r['kind']!=kind or r['identity']!=identity or r['status']!='verified-local-demo': raise RuntimeError('receipt identity mismatch')
		if not set(required) <= set(r['files']): raise RuntimeError('missing evidence')
		for n,h in r['files'].items():
			if Path(n).name!=n: raise RuntimeError('invalid receipt filename')
			p=entry/n
			if p.is_symlink() or not p.is_file() or w.file_sha(p)!=h: raise RuntimeError('artifact integrity mismatch: '+n)
		return r
	if entry.exists() or entry.is_symlink(): return entry,check(),'hit'
	with tempfile.TemporaryDirectory(prefix='.stage-',dir=cache) as t:
		work=Path(t); evidence=build(work)
		files={p.name:w.file_sha(p) for p in work.iterdir() if p.is_file()}
		if not set(required)<=set(files): raise RuntimeError('missing build output')
		(work/'receipt.json').write_text(json.dumps({'key':key,'kind':kind,'identity':identity,'status':'verified-local-demo','files':files,'evidence':evidence},indent=2)+'\n')
		work.rename(entry)
	return entry,check(),'miss'

def main():
	p=argparse.ArgumentParser(); p.add_argument('a',type=Path); p.add_argument('b',type=Path); p.add_argument('--x',type=int,required=True)
	for name in ('ape','quod','rust','toolchain-manifest','cache'): p.add_argument('--'+name,type=Path,required=True)
	p.add_argument('--bootstrap-store',type=Path); p.add_argument('--bootstrap-public-key',type=Path)
	args=p.parse_args()
	if bool(args.bootstrap_store)!=bool(args.bootstrap_public_key): p.error('bootstrap store and public key must be supplied together')
	if not w.MIN<=args.x<=w.MAX: p.error('outside signed i64')
	for name in ('ape','quod','rust','toolchain_manifest','cache','a','b'): setattr(args,name,getattr(args,name).resolve())
	start=time.monotonic(); args.cache.mkdir(mode=0o700,parents=True,exist_ok=True)
	raws={s:getattr(args,s).read_bytes() for s in ('a','b')}; ns={s:w.threshold(raw) for s,raw in raws.items()}
	tools=w.inputs(args,b''); tools.pop('source_sha256'); tools.update({'component_runner':w.file_sha(__file__),'planner':w.file_sha(ROOT/'src/robausam/build_keys.py'),'cc':w.file_sha(shutil.which('cc')),'cc_version':w.run(['cc','--version']),'bwrap':w.file_sha(shutil.which('bwrap'))})
	policy={'unit_driver':UNIT_DRIVER,'oracle':'max threshold and input, signed boundaries','sandbox':'bubblewrap local trusted v1'}
	blocks=[Block(s,{'source_sha256':w.sha(raws[s]),'threshold':ns[s]},dict(ABI,symbol='floor_'+s),tests=w.test_values(ns[s])) for s in ('a','b')]
	blocks.append(Block('glue',{'source_sha256':w.file_sha(HERE/'glue.c')},{'type':'two sequential calls, exact ABI'},('a','b'),frozenset({'a','b'})))
	planner_evidence={'mode':'handwritten-reference'}
	if args.bootstrap_store:
		from src.robausam.bootstrap import BootstrapStore,shadow_plan
		store=BootstrapStore(args.bootstrap_store,args.bootstrap_public_key)
		tools['bootstrap_planner_artifact']=store.verify()['artifact_sha256'];tools['bootstrap_policy']=store.key
		keys,planner_evidence=shadow_plan(store,blocks,toolchain=tools,verification_policy=policy,integration_tests='composition max(a,b,x) boundary oracle v1')
	else: keys=plan(blocks,toolchain=tools,verification_policy=policy,integration_tests='composition max(a,b,x) boundary oracle v1')
	calls={'llm':0,'ape':0,'quod':0,'rustc':0,'cc_compile':0,'cc_link':0,'unit_cases':0,'integration_cases':0}; records={}; paths={}
	for s in ('a','b'):
		n=ns[s]; k=keys[s]; lib=f'libfloor_{s}.so'; symbol='floor_'+s
		identity={'build':k.build,'unit':k.unit_verification,'contract':k.contract,'tools':tools,'source_sha256':w.sha(raws[s])}
		def make(work):
			(work/'source.robau').write_bytes(raws[s]); ace=w.ace_for(n); (work/'source.ace').write_text(ace+'\n'); calls['ape']+=1
			xml=w.run([args.ape,'-text',ace,'-ulexfile',w.LEXICON,'-cdrs','-cparaphrase','-cfol']); (work/'ape.xml').write_text(xml); r=ET.fromstring(xml)
			if r.findall('./messages/*') or r.findtext('drs')!=w.DRS.replace('int(N)',f'int({n})') or not r.findtext('fol'): raise RuntimeError('unreviewed APE representation')
			(work/'block.quod').write_text(w.quod_for(n)); calls['quod']+=1
			proof=w.sandbox(work,'/tools/quod','build','block.quod','--target','rust',mounts=[(args.quod,'/tools')]); (work/'proof.txt').write_text(proof)
			if not re.search(r'\b2 proof obligation\(s\) proved\b',proof) or '1 of 1 contract(s) determine their result' not in proof or re.search(r'\b(warning|unknown|timeout|rejected|failed)\b',proof,re.I): raise RuntimeError('proof gate failed')
			(work/'lib.rs').write_text(f'#[path="block.rs"] mod block;\n#[no_mangle]\npub extern "C" fn {symbol}(x: i64) -> i64 {{ block::floor_value(x) }}\n')
			calls['rustc']+=1; w.run([args.rust,'--edition=2021','--crate-type=cdylib','--crate-name',symbol,'-O','-C','strip=symbols','lib.rs','-o',lib],cwd=work,timeout=45)
			xs=w.test_values(n); ys=json.loads(w.sandbox(work,'/usr/bin/python3','-c',UNIT_DRIVER,lib,symbol,json.dumps(xs))); calls['unit_cases']+=len(xs)
			if ys!=[max(n,x) for x in xs]: raise RuntimeError('unit oracle failed')
			return {'proof':proof.strip(),'cases':list(zip(xs,ys))}
		entry,r,state=publish(args.cache,k.unit_verification,'block',identity,['source.robau','source.ace','ape.xml','block.quod','block.rs','proof.txt','lib.rs',lib],make)
		paths[s]=entry/lib; records[s]={'cache':state,'key':k.unit_verification,'sha256':r['files'][lib],'contract':k.contract,'unit_cases':len(r['evidence']['cases'])}
	kg=keys['glue']; identity={'build':kg.build,'contract':kg.contract,'tools':tools}
	def make_glue(work):
		shutil.copyfile(HERE/'glue.c',work/'glue.c'); calls['cc_compile']+=1; w.run(['cc','-std=c11','-O2','-Wall','-Wextra','-Werror','-c','glue.c','-o','glue.o'],cwd=work)
		return {'note':'compiled reviewed ABI caller; integration receipt required for execution'}
	entry,r,state=publish(args.cache,kg.build,'glue-object',identity,['glue.c','glue.o'],make_glue); obj=entry/'glue.o'; records['glue']={'cache':state,'key':kg.build,'sha256':r['files']['glue.o']}
	# Actual artifact digests are bound in the integration receipt, not just planned keys.
	identity={'integration':kg.integration,'block_a':records['a'],'block_b':records['b'],'glue':records['glue']}
	for name in ('block_a','block_b','glue'): identity[name]={k:v for k,v in identity[name].items() if k!='cache'}
	linkkey=w.cache_key(identity)
	def make_link(work):
		for s,path in paths.items(): shutil.copyfile(path,work/f'libfloor_{s}.so')
		shutil.copyfile(obj,work/'glue.o'); calls['cc_link']+=1
		w.run(['cc','glue.o','-L.','-lfloor_a','-lfloor_b','-Wl,-rpath,$ORIGIN','-o','program'],cwd=work)
		xs=sorted(set(w.test_values(ns['a'])+w.test_values(ns['b']))); ys=[]
		for x in xs:
			y=w.execute(work,x); calls['integration_cases']+=1
			if y!=max(ns['a'],ns['b'],x): raise RuntimeError('integration oracle failed')
			ys.append(y)
		return {'cases':list(zip(xs,ys))}
	entry,r,state=publish(args.cache,linkkey,'linked-program',identity,['program','glue.o','libfloor_a.so','libfloor_b.so'],make_link)
	for s in ('a','b'):
		if r['files'][f'libfloor_{s}.so']!=records[s]['sha256']: raise RuntimeError('linked library mismatch')
	if r['files']['glue.o']!=records['glue']['sha256']: raise RuntimeError('linked glue mismatch')
	y=w.execute(entry,args.x)
	if y!=max(ns['a'],ns['b'],args.x): raise RuntimeError('runtime oracle failed')
	print(json.dumps({'blocks':records,'linked':{'cache':state,'key':linkkey,'sha256':r['files']['program'],'integration_cases':len(r['evidence']['cases'])},'calls':calls,'planner':planner_evidence,'input':args.x,'output':y,'thresholds':ns,'elapsed_ms':round((time.monotonic()-start)*1000,2)},indent=2))
if __name__=='__main__':main()
