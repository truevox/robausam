"""Independent differential fixtures for prepared obligation generation."""
import importlib.util
from pathlib import Path
import random
import py_compile
import sys
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[1]
sys.path.insert(0,str(ROOT))
from src.robausam.contracts import Contract,prepare,obligation_records

def load(name,path):
	s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m

original=load('bootstrap_harness',ROOT/'benchmarks/bootstrap/run.py')
reviewed=load('contract_cases',ROOT/'benchmarks/contracts/cases.py')
sandbox=original.sandbox

def pack(i,o,di,do,rp,rq,cp,cq):
	def env(e):return [[n,t,v] for n,(t,v) in e.items()]
	return dict(inputs=env(i),outputs=env(o),input_domain=di,output_domain=do,request_pre=rp,request_post=rq,candidate_pre=cp,candidate_post=cq)

def unpack(p):
	def env(xs):return {n:(t,v) for n,t,v in xs}
	return env(p['inputs']),env(p['outputs']),p['input_domain'],p['output_domain'],p['request_pre'],p['request_post'],p['candidate_pre'],p['candidate_post']

def encode(records):return [[n,[[k,t,v] for k,(t,v) in env.items()],f,e,r] for n,env,f,e,r in records]

def decode(records):return [(n,{k:(t,v) for k,t,v in env},f,e,r) for n,env,f,e,r in records]

def reference(p):return encode(obligation_records(*unpack(p)))

def pair(r,c):
	i,o,di,do,rp,rq=prepare(r);_,_,_,_,cp,cq=prepare(c);return pack(i,o,di,do,rp,rq,cp,cq)

def fixtures():
	rows=[]
	for name,r,c,status in reviewed.cases():
		if status!='unsupported' and not r.effects and not c.effects and (r.inputs,r.outputs,r.platform,r.abi)==(c.inputs,c.outputs,c.platform,c.abi):rows.append(pair(r,c))
	rng=random.Random(270102)
	for n in range(240):
		ins=tuple(rng.choice(('i32','i64','u32','bool')) for _ in range(rng.randrange(1,9)));outs=tuple(rng.choice(('i32','i64','u32','bool')) for _ in range(rng.randrange(1,9)))
		def pred(types,prefix):
			terms=[('=',prefix+str(j),rng.choice((True,False))) if ty=='bool' else (rng.choice(('<','<=','=','>=','>')),prefix+str(j),rng.randrange(-100,101)) for j,ty in enumerate(types)]
			return rng.choice((True,False,terms[0],('and',*terms) if len(terms)>1 else terms[0]))
		r=Contract(ins,outs,pre=pred(ins,'x'),post=pred(outs,'y'));c=Contract(ins,outs,pre=pred(ins,'x'),post=pred(outs,'y'));rows.append(pair(r,c))
	return rows

def compile_candidate(src,dst):py_compile.compile(str(src),cfile=str(dst),dfile='robausam/bootstrap/proof_obligations.py',doraise=True,invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
