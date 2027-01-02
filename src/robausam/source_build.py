"""One reviewed scalar source build path for unary floor and binary typed functions.
Source fidelity is restricted-template review + exact APE parse + Z3 refinement,
not an unrestricted English theorem or independent LLM adjudication.
"""
from dataclasses import asdict, replace
import itertools
import json
from pathlib import Path
import re
import subprocess
import tempfile
from .ace_bridge import reviewed_source, validate_ace
from .contracts import BOUNDS, compatibility, prepare, expression
from .registry import canonical,sha,file_sha
from .typed_registry import SOURCE_SCHEMA

def run(args,**kw):return subprocess.run(list(map(str,args)),capture_output=True,text=True,check=True,timeout=45,**kw).stdout

def box(work,argv,mounts=()):
	cmd=['bwrap','--unshare-all','--die-with-parent','--new-session','--ro-bind','/usr','/usr','--ro-bind','/lib','/lib','--ro-bind','/lib64','/lib64','--proc','/proc','--dev','/dev','--tmpfs','/tmp','--clearenv','--setenv','PATH','/usr/bin:/bin:/tools','--setenv','HOME','/tmp','--chdir','/work','--bind' if mounts else '--ro-bind',str(work),'/work']
	for src,dst in mounts:cmd+=['--ro-bind',str(src),dst]
	return run(cmd+list(argv))

def render(node):
	if type(node) is bool:return str(node).lower()
	if type(node) is int:return str(node)
	if isinstance(node,str):return {'x0':'a','x1':'b','y0':'result'}[node]
	op,*args=node;t=[render(a) for a in args]
	if op=='ite':return f'if {t[0]} {{ {t[1]} }} else {{ {t[2]} }}'
	if op=='not':return f'(!{t[0]})'
	return '('+(' '+{'=':'==','and':'&&','or':'||','=>':'==>'}.get(op,op)+' ').join(t)+')'

def proof_contract(l):
	b=l.body
	if l.name.startswith('floor_'):
		k=int(l.name[6:]);post=('and',('=>',('<','x0',k),('=','y0',k)),('=>',('>=','x0',k),('=','y0','x0')))
	elif l.name.startswith('conditional_'):
		_,condition,yes,no=b;op,left,right=condition
		# Independent result properties for extrema, distance and classifiers.
		if yes==left and no==right or yes==right and no==left:
			minimum=(yes==left and op=='<') or (yes==right and op=='>')
			cmp='<=' if minimum else '>='
			post=('and',(cmp,'y0',left),(cmp,'y0',right),('or',('=','y0',left),('=','y0',right)))
		elif yes==('-',left,right) and no==('-',right,left) and op=='>':
			post=('and',('>=','y0',0),('or',('=','y0',('-',left,right)),('=','y0',('-',right,left))))
		elif yes is True and no is False:
			post=('and',('=>',condition,'y0'),('=>','y0',condition))
		elif yes is False and no is True:
			post=('and',('=>',('not',condition),'y0'),('=>','y0',('not',condition)))
		else:
			def relation(v):
				if isinstance(v,tuple) and v[0]=='+':return ('=',('-','y0',v[1]),v[2])
				if isinstance(v,tuple) and v[0]=='-':return ('=',('+','y0',v[2]),v[1])
				return ('=','y0',v)
			post=('and',('=>',condition,relation(yes)),('=>',('not',condition),relation(no)))
	elif l.name=='owner_or_admin':post=('and',('=>','x0','y0'),('=>','x1','y0'),('=>','y0',('or','x0','x1')))
	elif isinstance(b,tuple) and b[0]=='+':post=('=',('-','y0',b[1]),b[2])
	elif isinstance(b,tuple) and b[0]=='-':post=('=',('+','y0',b[2]),b[1])
	else:post=l.contract.post
	return replace(l.contract,post=post)

def emit(c,body):
	i,o,*_=prepare(c);typ,_=expression(body,i)
	if typ!=o['y0'][0] or c.pre is not True or c.effects:raise ValueError('unsupported body')
	names=('a','b')[:len(c.inputs)]; qt=lambda t:'bool' if t=='bool' else 'int'
	lines=['fn capability('+', '.join(n+': '+qt(t) for n,t in zip(names,c.inputs))+') -> '+qt(c.outputs[0])]
	for n,t in zip(names,c.inputs):
		if t in BOUNDS:lo,hi=BOUNDS[t];lines.append(f'  requires {lo} <= {n} <= {hi}')
	posts=c.post[1:] if isinstance(c.post,tuple) and c.post[0]=='and' else [c.post]
	lines+=['  ensures '+render(x) for x in posts]
	if c.outputs[0] in BOUNDS and len(c.inputs)==2:lo,hi=BOUNDS[c.outputs[0]];lines.append(f'  ensures {lo} <= result <= {hi}')
	return '\n'.join(lines)+'\n{ '+render(body)+' }\n'

def invoke(path,symbol,c,inputs):
	ct={'bool':'c_bool','i32':'c_int32','i64':'c_int64'};types=','.join('ctypes.'+ct[t] for t in c.inputs)
	# Reject out-of-domain and noncanonical Boolean arguments before ctypes conversions.
	for row in inputs:
		if len(row)!=len(c.inputs):raise ValueError('wrong arity')
		for x,t in zip(row,c.inputs):
			if t=='bool':
				if type(x) is not bool:raise ValueError('expected bool')
			elif type(x) is not int or not BOUNDS[t][0]<=x<=BOUNDS[t][1]:raise ValueError('outside ABI domain')
	script=f'import ctypes,json,sys; f=getattr(ctypes.CDLL("/tmp/component.so"),sys.argv[1]); f.argtypes=[{types}]; f.restype=ctypes.{ct[c.outputs[0]]};print(json.dumps([f(*x) for x in json.loads(sys.argv[2])]))'
	cmd=['bwrap','--unshare-all','--die-with-parent','--new-session','--ro-bind','/usr','/usr','--ro-bind','/lib','/lib','--ro-bind','/lib64','/lib64','--proc','/proc','--dev','/dev','--tmpfs','/tmp','--clearenv','--ro-bind',str(path),'/tmp/component.so','/usr/bin/python3','-c',script,symbol,json.dumps(inputs)]
	return json.loads(run(cmd))

def build(source,args,solver,cache):
	l=reviewed_source(source);xml=validate_ace(l,args.ape,args.lexicon);c=proof_contract(l);f1=compatibility(l.contract,c,solver);f2=compatibility(c,l.contract,solver)
	if any(r['status']!='compatible' for r in (f1,f2)):raise ValueError('typed lowering changes source contract')
	# Contract properties differ from the body syntactically, but are proved equivalent to the reviewed mapping.
	body=l.body
	if l.name=='owner_or_admin':body=('ite','x0',True,'x1')
	q=emit(c,body);cd=json.loads(canonical(asdict(c)));evidence={'source.robau':source.encode(),'source.ace':(l.ace+'\n').encode(),'ape.xml':xml.encode(),'bindings.json':canonical(l.bindings),'fidelity.json':canonical({'reviewed_mapping':asdict(l.contract),'forward':f1,'reverse':f2})}
	identity={'schema':SOURCE_SCHEMA,'contract':cd,'body':body,'quod':q,'source_evidence':{n:sha(v) for n,v in evidence.items()},'builder':file_sha(Path(__file__)),'conditional_oracle':file_sha(Path(__file__).with_name('conditional_oracle.py')),'bridge':file_sha(Path(__file__).with_name('ace_bridge.py')),'checker':file_sha(Path(__file__).with_name('contracts.py')),'ape_wrapper':file_sha(args.ape),'lexicon':file_sha(args.lexicon),'quod_binary':file_sha(args.quod/'quod'),'z3_binary':solver.sha256,'rust_wrapper':file_sha(args.rust),'toolchain_manifest':file_sha(args.manifest)};key=sha(canonical(identity));total=compatibility(c,c,solver)
	if total['status']!='compatible':raise ValueError('totality failure')
	with tempfile.TemporaryDirectory(prefix='.stage-',dir=cache) as t:
		work=Path(t)
		for n,v in evidence.items():(work/n).write_bytes(v)
		(work/'contract.json').write_bytes(canonical(cd));(work/'totality.json').write_bytes(canonical(total));(work/'block.quod').write_text(q)
		log=box(work,['/usr/bin/sh','-c','/tools/quod build block.quod --target rust 2>&1'],[(args.quod,'/tools')]);(work/'proof.txt').write_text(log)
		if not re.search(r'\b[1-9][0-9]* proof obligation\(s\) proved\b',log) or '1 of 1 contract(s) determine their result' not in log or re.search(r'\b(warning|unknown|timeout|rejected|failed|restating)\b',log,re.I):raise ValueError('Quod proof gate: '+log)
		names=('a','b')[:len(c.inputs)];params=', '.join(n+': '+ty for n,ty in zip(names,c.inputs));actual=', '.join(n+' as i64' if ty=='i32' else n for n,ty in zip(names,c.inputs));(work/'lib.rs').write_text(f'#[path="block.rs"] mod block;\n#[no_mangle]\npub extern "C" fn robausam_call({params}) -> {c.outputs[0]} {{ block::capability({actual}) }}\n')
		run([args.rust,'--edition=2021','--crate-type=cdylib','--crate-name','robausam_capability','-O','-C','strip=symbols','lib.rs','-o','capability.so'],cwd=work)
		if l.name.startswith('conditional_'):
			from .conditional_oracle import cases
			xs,expected=cases(source)
		elif len(c.inputs)==1:
			k=int(l.name[6:]);xs=[(x,) for x in sorted({BOUNDS['i64'][0],-1,0,k-1,k,k+1,BOUNDS['i64'][1]})];expected=[max(k,x[0]) for x in xs]
		else:
			values=[False,True] if c.inputs[0]=='bool' else [-2147483648,-2147483647,-1,0,1,2147483646,2147483647];xs=list(itertools.product(values,repeat=2))
			if l.name=='owner_only':expected=[a for a,b in xs]
			elif l.name=='owner_or_admin':expected=[a or b for a,b in xs]
			else:
				order=l.name.split('_')[1]; pairs=[(a,b) if order=='XY' else (b,a) for a,b in xs];expected=[a+b if l.name.startswith('sum') else a-b for a,b in pairs]
		ys=invoke(work/'capability.so','robausam_call',c,xs)
		if ys!=expected:raise ValueError('independent runtime oracle mismatch')
		(work/'unit.json').write_bytes(canonical({'inputs':xs,'outputs':ys}));files={p.name:file_sha(p) for p in work.iterdir() if p.is_file()};work.rename(cache/key)
	return {'schema':SOURCE_SCHEMA,'name':l.name,'build_key':key,'contract':cd,'identity':identity,'files':files,'artifact_sha256':files['capability.so'],'verification':'trusted-local-reviewed-source-build','unit_cases':len(xs),'proof_summary':log.strip()}
