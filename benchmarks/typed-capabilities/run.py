#!/usr/bin/env python3
"""Trusted experimental typed builder; restricted pure scalar function families."""
import argparse
from dataclasses import asdict
import importlib.util
import itertools
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[1];sys.path.insert(0,str(ROOT))
from src.robausam.contracts import Contract as C, BOUNDS, Solver, prepare, expression, compatibility
from src.robausam.registry import canonical,sha,file_sha
from src.robausam.typed_registry import TypedRegistry,SCHEMA
sp=importlib.util.spec_from_file_location('walk',HERE.parent/'walking-skeleton/run.py');w=importlib.util.module_from_spec(sp);sp.loader.exec_module(w)
B=('bool','bool'); I=('i32','i32'); O=('i64',)
FIXTURES={
 'owner_only':(C(B,('bool',),post=('=','y0','x0')), 'x0',lambda a,b:a),
 'owner_or_admin':(C(B,('bool',),post=('and',('=>','x0','y0'),('=>','x1','y0'),('=>','y0',('or','x0','x1')))),('ite','x0',True,'x1'),lambda a,b:a or b),
 'sum_i32':(C(I,O,post=('=',('-','y0','x0'),'x1')),('+','x0','x1'),lambda a,b:a+b),
 'difference_i32':(C(I,O,post=('=',('+','y0','x1'),'x0')),('-','x0','x1'),lambda a,b:a-b),
}

def render(node):
	if type(node) is bool:return str(node).lower()
	if type(node) is int:return str(node)
	if isinstance(node,str):return {'x0':'a','x1':'b','y0':'result'}[node]
	op,*args=node; t=[render(x) for x in args]
	if op=='ite':return f'if {t[0]} {{ {t[1]} }} else {{ {t[2]} }}'
	if op=='not':return f'(!{t[0]})'
	op={'=':'==','and':'&&','or':'||','=>':'==>'}.get(op,op)
	return '('+(' '+op+' ').join(t)+')'

def quod(c,body):
	i,o,*_=prepare(c);typ,_=expression(body,i)
	if typ!=o['y0'][0]:raise ValueError('body type mismatch')
	if c.inputs not in (B,I) or c.outputs not in (('bool',),O) or c.pre is not True or c.effects:raise ValueError('unsupported lowering')
	qt=lambda t:'bool' if t=='bool' else 'int'
	lines=[f'fn capability(a: {qt(c.inputs[0])}, b: {qt(c.inputs[1])}) -> {qt(c.outputs[0])}']
	for n,t in zip(('a','b'),c.inputs):
		if t in BOUNDS:lo,hi=BOUNDS[t];lines.append(f'  requires {lo} <= {n} <= {hi}')
	posts=c.post[1:] if isinstance(c.post,tuple) and c.post[0]=='and' else [c.post]
	lines += ['  ensures '+render(p) for p in posts]
	if c.outputs[0] in BOUNDS:
		lo,hi=BOUNDS[c.outputs[0]];lines.append(f'  ensures {lo} <= result <= {hi}')
	return '\n'.join(lines)+'\n{ '+render(body)+' }\n'

def invoke(lib,c,inputs):
	ct={'bool':'c_bool','i32':'c_int32','i64':'c_int64'}
	script=f'import ctypes,json,sys; f=ctypes.CDLL("/tmp/capability.so").robausam_call; f.argtypes=[ctypes.{ct[c.inputs[0]]},ctypes.{ct[c.inputs[1]]}]; f.restype=ctypes.{ct[c.outputs[0]]}; print(json.dumps([f(*x) for x in json.loads(sys.argv[1])]))'
	cmd=['bwrap','--unshare-all','--die-with-parent','--new-session','--ro-bind','/usr','/usr','--ro-bind','/lib','/lib','--ro-bind','/lib64','/lib64','--proc','/proc','--dev','/dev','--tmpfs','/tmp','--clearenv','--ro-bind',str(lib),'/tmp/capability.so','/usr/bin/python3','-c',script,json.dumps(inputs)]
	return json.loads(subprocess.run(cmd,check=True,capture_output=True,text=True,timeout=15).stdout)

def build(name,fixture,args,solver,cache):
	c,body,oracle=fixture; q=quod(c,body); cd=json.loads(canonical(asdict(c)))
	identity={'schema':SCHEMA,'contract':cd,'body':body,'quod':q,'builder':file_sha(Path(__file__)),'typed_checker':file_sha(ROOT/'src/robausam/contracts.py'),'quod_binary':file_sha(args.quod/'quod'),'z3_binary':solver.sha256,'rust_wrapper':file_sha(args.rust),'toolchain_manifest':file_sha(args.manifest)};key=sha(canonical(identity))
	proof=compatibility(c,c,solver)
	if proof['status']!='compatible':raise RuntimeError('contract totality failed')
	with tempfile.TemporaryDirectory(prefix='.stage-',dir=cache) as t:
		work=Path(t);(work/'contract.json').write_bytes(canonical(cd));(work/'totality.json').write_bytes(canonical(proof));(work/'block.quod').write_text(q)
		# Merge stderr into stdout inside sandbox; reject warnings as well as errors.
		log=w.sandbox(work,'/usr/bin/sh','-c','/tools/quod build block.quod --target rust 2>&1',mounts=[(args.quod,'/tools')]);(work/'proof.txt').write_text(log)
		if not re.search(r'\b[1-9][0-9]* proof obligation\(s\) proved\b',log) or '1 of 1 contract(s) determine their result' not in log or re.search(r'\b(warning|unknown|timeout|rejected|failed|restating)\b',log,re.I):raise RuntimeError('proof gate: '+log)
		a,b=c.inputs;rt=c.outputs[0]; cast=lambda name,t:name+' as i64' if t=='i32' else name
		adapter=f'#[path="block.rs"] mod block;\n#[no_mangle]\npub extern "C" fn robausam_call(a: {a}, b: {b}) -> {rt} {{ block::capability({cast("a",a)}, {cast("b",b)}) }}\n';(work/'lib.rs').write_text(adapter)
		w.run([args.rust,'--edition=2021','--crate-type=cdylib','--crate-name','robausam_capability','-O','-C','strip=symbols','lib.rs','-o','capability.so'],cwd=work,timeout=45)
		values=[False,True] if a=='bool' else [-2147483648,-2147483647,-1,0,1,2147483646,2147483647]
		xs=list(itertools.product(values,repeat=2));ys=invoke(work/'capability.so',c,xs)
		if ys!=[oracle(*x) for x in xs]:raise RuntimeError('native oracle failed')
		(work/'unit.json').write_bytes(canonical({'inputs':xs,'outputs':ys}));files={p.name:file_sha(p) for p in work.iterdir() if p.is_file()};work.rename(cache/key)
	return {'schema':SCHEMA,'name':name,'build_key':key,'contract':cd,'identity':identity,'files':files,'artifact_sha256':files['capability.so'],'verification':'trusted-local-typed-build','unit_cases':len(xs),'proof_summary':log.strip()}

def main():
	p=argparse.ArgumentParser();p.add_argument('--quod',type=Path,required=True);p.add_argument('--rust',type=Path,required=True);p.add_argument('--manifest',type=Path,required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--work',type=Path,required=True);a=p.parse_args();start=time.monotonic();root=a.work.resolve();root.mkdir(mode=0o700);cache=root/'cache';cache.mkdir();priv=root/'signer.pem';pub=root/'public.pem'
	s=Solver(a.quod/'z3');subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',priv],check=True,capture_output=True);priv.chmod(0o600);subprocess.run(['openssl','pkey','-in',priv,'-pubout','-out',pub],check=True,capture_output=True)
	reg=TypedRegistry(root/'registry.sqlite',cache,pub);built=[]
	try:
		for name,fixture in FIXTURES.items():
			m=build(name,fixture,a,s,cache);ident=reg.attest_trusted_build(m,priv);built.append({'id':ident,'manifest':m});print('BUILT',name,m['unit_cases'],flush=True)
	finally:priv.unlink(missing_ok=True)
	queries=[('owner_only',FIXTURES['owner_only'][0],['owner_only']),('owner_or_admin',FIXTURES['owner_or_admin'][0],['owner_or_admin']),('restricted_owner',C(B,('bool',),pre=('not','x1'),post=('=','y0','x0')),['owner_only','owner_or_admin']),('sum',C(I,O,post=('=','y0',('+','x0','x1'))),['sum_i32']),('difference',C(I,O,post=('=','y0',('-','x0','x1'))),['difference_i32']),('restricted_arithmetic',C(I,O,pre=('=','x1',0),post=('=','y0','x0')),['difference_i32','sum_i32']),('no_match',C(I,O,post=('=','y0',42)),[])]
	rows=[]
	for name,q,expected in queries:
		matches,rejected=reg.search(q,s);names=[m['manifest']['name'] for m in matches];assert names==expected,(name,names);rows.append({'name':name,'request':asdict(q),'matches':matches,'rejected':rejected})
	consumers=[]
	for idx in (0,3):
		name,q,_=queries[idx];hits,_=reg.search(q,s);m=hits[0]['manifest'];xs=[(False,True),(True,False),(True,True),(False,False)] if idx==0 else [(-2147483648,-2147483648),(2147483647,2147483647),(-12,5),(0,0)];ys=invoke(cache/m['build_key']/'capability.so',q,xs);expected=[x[0] if idx==0 else sum(x) for x in xs];assert ys==expected;consumers.append({'name':name,'inputs':xs,'outputs':ys,'artifact_sha256':m['artifact_sha256'],'compile_calls':0,'llm_calls':0})
	# Adversarial test on disposable manifest copy in index; restore afterwards.
	ident=built[0]['id'];payload=reg.db.execute('SELECT manifest FROM typed WHERE id=?',(ident,)).fetchone()[0];bad=json.loads(payload);bad['contract']['post']=True
	with reg.db:reg.db.execute('UPDATE typed SET manifest=? WHERE id=?',(canonical(bad),ident))
	assert not reg.search(queries[0][1],s)[0]
	with reg.db:reg.db.execute('UPDATE typed SET manifest=? WHERE id=?',(payload,ident))
	assert len(reg.search(queries[0][1],s)[0])==1
	result={'built':built,'queries':rows,'consumers':consumers,'tampered_manifest':'rejected','elapsed_ms':round((time.monotonic()-start)*1000,2)};a.out.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps({'built':len(built),'unit_cases':sum(m['manifest']['unit_cases'] for m in built),'queries':len(rows),'consumers':consumers,'tampered_manifest':'rejected','elapsed_ms':result['elapsed_ms']},indent=2))
if __name__=='__main__':main()
