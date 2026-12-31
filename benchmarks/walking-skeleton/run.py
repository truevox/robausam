#!/usr/bin/env python3
"""Deliberately narrow, reviewed English/ACE/Quod/Rust pipeline. Not a general compiler."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
LEXICON = HERE.parent / 'ace/lexicon.pl'
MIN, MAX = -(2**63), 2**63-1
# Reviewed DRS pattern from pinned APE for exactly this family. Numeric threshold only.
DRS = 'drs([A],[object(A,program,countable,na,eq,1)-1/4,=>(drs([B,C,D],[object(B,number,countable,na,eq,1)-2/3,property(C,small,comp_than,int(N))-2/6,predicate(D,be,B,C)-2/5]),drs([E],[predicate(E,return,A,int(N))-2/11])),=>(drs([F],[object(F,number,countable,na,eq,1)-3/3,-(drs([G,H],[property(G,small,comp_than,int(N))-3/7,predicate(H,be,F,G)-3/5]))]),drs([I],[predicate(I,return,A,F)-3/12]))])'
SOURCE = re.compile(r'# PURPOSE\nGiven a signed 64-bit integer X, return (0|[1-9][0-9]{0,2}) if X is less than \1; otherwise return X\.\n')
HARNESS = '''#[path = "block.rs"] mod block;
fn main() {
    let mut args = std::env::args().skip(1);
    let x: i64 = args.next().expect("one integer").parse().expect("signed 64-bit integer");
    assert!(args.next().is_none(), "one integer");
    println!("{}", block::floor_value(x));
}
'''

def sha(data):
	return hashlib.sha256(data).hexdigest()

def file_sha(path):
	return sha(Path(path).read_bytes())

def run(args, *, cwd=None, env=None, timeout=30):
	p = subprocess.run([str(x) for x in args], cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
	if p.returncode:
		raise RuntimeError(f'{Path(args[0]).name} exit {p.returncode}: {p.stdout}\n{p.stderr}')
	return p.stdout

def threshold(raw):
	m = SOURCE.fullmatch(raw.decode('utf-8'))
	if not m:
		raise ValueError('unsupported source; exact reviewed grammar only, no silent approximation')
	return int(m[1])

def ace_for(n):
	return f'There is a program P. If a number X is smaller than {n} then P returns {n}. If a number X is not smaller than {n} then P returns X.'

def quod_for(n):
	return f'''fn floor_value(x: int) -> int
  requires {MIN} <= x <= {MAX}
  ensures x < {n} ==> result == {n}
  ensures x >= {n} ==> result == x
{{ if x < {n} {{ {n} }} else {{ x }} }}
'''

def sandbox(work, *args, mounts=()):
	cmd = ['bwrap','--unshare-all','--die-with-parent','--new-session','--ro-bind','/usr','/usr','--ro-bind','/lib','/lib','--ro-bind','/lib64','/lib64','--proc','/proc','--dev','/dev','--tmpfs','/tmp','--clearenv','--setenv','PATH','/usr/bin:/bin:/tools','--setenv','HOME','/tmp','--chdir','/work']
	cmd += ['--bind',str(work),'/work'] if mounts else ['--ro-bind',str(work),'/work']
	for src,dest in mounts:
		cmd += ['--ro-bind',str(src),dest]
	return run(cmd+list(args))

def execute(work, x):
	return int(sandbox(work,'/work/program',str(x)).strip())

def test_values(n):
	return sorted({MIN,MIN+1,-1000,-1,0,1,n-1,n,n+1,1000,MAX-1,MAX})

def inputs(args, raw):
	# Include exact source, runner, lexicon, tool wrappers/binaries and explicit local
	# toolchain manifest. The manifest is operator-attested, not a supply-chain proof.
	return {'schema':1,'source_sha256':sha(raw),'runner_sha256':file_sha(__file__), 'lexicon_sha256':file_sha(LEXICON), 'ape_command_sha256':file_sha(args.ape), 'quod_sha256':file_sha(args.quod/'quod'), 'z3_sha256':file_sha(args.quod/'z3'), 'rust_command_sha256':file_sha(args.rust), 'toolchain_manifest_sha256':file_sha(args.toolchain_manifest), 'platform':list(os.uname()), 'verification':'local-trusted-receipt-v1'}

def cache_key(data):
	return sha(json.dumps(data,sort_keys=True,separators=(',',':')).encode())

def validate(entry, key, data):
	if entry.is_symlink() or not entry.is_dir():
		raise RuntimeError('invalid cache entry')
	r = json.loads((entry/'receipt.json').read_text())
	if r['key'] != key or r['inputs'] != data or r['status'] != 'verified-demo':
		raise RuntimeError('receipt mismatch')
	for name in ('source.robau','source.ace','ape.xml','block.quod','block.rs','main.rs','program','proof.txt'):
		p = entry/name
		if p.is_symlink() or not p.is_file() or file_sha(p) != r['files'][name]:
			raise RuntimeError(f'artifact integrity mismatch: {name}')
	return r

def build(args):
	start=time.monotonic(); raw=args.source.read_bytes(); n=threshold(raw)
	data=inputs(args,raw); key=cache_key(data); args.cache.mkdir(mode=0o700,parents=True,exist_ok=True)
	entry=args.cache/key; calls={'llm':0,'ape':0,'quod':0,'rustc':0,'verification_runs':0}
	if entry.exists() or entry.is_symlink():
		r=validate(entry,key,data); state='hit'
	else:
		with tempfile.TemporaryDirectory(prefix='.stage-',dir=args.cache) as tmp:
			work=Path(tmp); (work/'source.robau').write_bytes(raw); ace=ace_for(n); (work/'source.ace').write_text(ace+'\n')
			calls['ape']+=1; xml=run([args.ape,'-text',ace,'-ulexfile',LEXICON,'-cdrs','-cparaphrase','-cfol']); (work/'ape.xml').write_text(xml)
			root=ET.fromstring(xml)
			if root.findall('./messages/*') or root.findtext('drs') != DRS.replace('int(N)',f'int({n})') or not root.findtext('fol'):
				raise RuntimeError('unreviewed or diagnostic-bearing APE representation')
			(work/'block.quod').write_text(quod_for(n)); calls['quod']+=1
			proof=sandbox(work,'/tools/quod','build','block.quod','--target','rust',mounts=[(args.quod,'/tools')]); (work/'proof.txt').write_text(proof)
			if not re.search(r'\b2 proof obligation\(s\) proved\b',proof) or '1 of 1 contract(s) determine their result' not in proof or re.search(r'\b(warning|unknown|timeout|rejected|failed)\b',proof,re.I):
				raise RuntimeError('unexpected proof receipt; fail closed')
			(work/'main.rs').write_text(HARNESS); calls['rustc']+=1; run([args.rust,'--edition=2021','-O','-C','strip=symbols','main.rs','-o','program'],cwd=work,timeout=45)
			results=[]
			for x in test_values(n):
				y=execute(work,x); calls['verification_runs']+=1
				if y != max(n,x): raise RuntimeError(f'independent boundary oracle disagrees at {x}')
				results.append([x,y])
			files={p.name:file_sha(p) for p in work.iterdir() if p.is_file()}
			r={'key':key,'inputs':data,'status':'verified-demo','files':files,'tests':results,'proof':proof.strip(),'limitations':'reviewed grammar only; local trusted receipt; bounded native tests; no general fidelity proof'}
			(work/'receipt.json').write_text(json.dumps(r,indent=2)+'\n'); work.rename(entry)
		state='miss'
	r=validate(entry,key,data); value=execute(entry,args.x)
	if value != max(n,args.x): raise RuntimeError('runtime oracle disagrees')
	return {'cache':state,'key':key,'calls':calls,'runtime_runs':1,'input':args.x,'output':value,'artifact_sha256':r['files']['program'],'verified_cases':len(r['tests']),'proof':r['proof'],'elapsed_ms':round((time.monotonic()-start)*1000,2)}

def main():
	p=argparse.ArgumentParser(); p.add_argument('source',type=Path); p.add_argument('--x',type=int,required=True); p.add_argument('--ape',type=Path,required=True); p.add_argument('--quod',type=Path,required=True); p.add_argument('--rust',type=Path,required=True); p.add_argument('--toolchain-manifest',type=Path,required=True); p.add_argument('--cache',type=Path,required=True); a=p.parse_args()
	for k in ('source','ape','quod','rust','toolchain_manifest','cache'): setattr(a,k,getattr(a,k).resolve())
	if not MIN <= a.x <= MAX: p.error('x outside signed 64-bit range')
	print(json.dumps(build(a),indent=2))
if __name__=='__main__': main()
