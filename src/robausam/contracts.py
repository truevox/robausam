"""Typed, finite-domain contract implication. No raw SMT or vector inputs.

Integers in expressions are mathematical integers; interface values are bounded.
Compatibility of specifications is NOT proof of implementation or artifact trust.
"""
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import subprocess

BOUNDS={'i64':(-(2**63),2**63-1),'i32':(-(2**31),2**31-1),'u32':(0,2**32-1)}
TYPES=set(BOUNDS)|{'bool'}

class Unsupported(ValueError): pass

@dataclass(frozen=True)
class Contract:
	inputs: tuple[str,...]
	outputs: tuple[str,...]
	pre: object=True
	post: object=True
	effects: tuple[str,...]=()
	platform: str='linux-x86_64'
	abi: str='C'


def integer(n): return str(n) if n>=0 else f'(- {-n})'

def expression(node, env, depth=0, budget=None):
	if budget is None: budget=[1024]
	budget[0]-=1
	if depth>40 or budget[0]<0: raise Unsupported('expression limit')
	if type(node) is bool: return ('Bool',str(node).lower())
	if type(node) is int:
		if node.bit_length()>128: raise Unsupported('integer literal limit')
		return ('Int',integer(node))
	if isinstance(node,str):
		if node not in env: raise Unsupported('unknown variable: '+node)
		return env[node]
	if not isinstance(node,(tuple,list)) or not node or not isinstance(node[0],str): raise Unsupported('invalid expression')
	op,*args=node
	if op not in {'and','or','not','=>','=','!=','<','<=','>','>=','+','-','*','ite'}: raise Unsupported('unsupported operation: '+op)
	a=[expression(x,env,depth+1,budget) for x in args]; types=[x[0] for x in a]; terms=[x[1] for x in a]
	if op in ('and','or') and len(a)>=2 and all(t=='Bool' for t in types): typ='Bool'
	elif op=='not' and types==['Bool']: typ='Bool'
	elif op=='=>' and types==['Bool','Bool']: typ='Bool'
	elif op in ('=','!=') and len(a)==2 and types[0]==types[1]: typ='Bool'; op='distinct' if op=='!=' else op
	elif op in ('<','<=','>','>=') and types==['Int','Int']: typ='Bool'
	elif op in ('+','-','*') and types==['Int','Int']:
		if op=='*' and not any(type(x) is int for x in args): raise Unsupported('nonlinear multiplication')
		typ='Int'
	elif op=='ite' and len(a)==3 and types[0]=='Bool' and types[1]==types[2]: typ=types[1]
	else: raise Unsupported('wrong arity or operand type: '+op)
	return typ,'('+op+' '+' '.join(terms)+')'


def conjunction(*xs): return '(and '+ ' '.join(xs)+')' if len(xs)>1 else xs[0] if xs else 'true'

def domain(names,types):
	return conjunction(*(f'(and (<= {integer(BOUNDS[t][0])} {n}) (<= {n} {integer(BOUNDS[t][1])}))' for n,t in zip(names,types) if t in BOUNDS))

def prepare(c):
	if not isinstance(c,Contract) or not 1<=len(c.inputs)<=8 or not 1<=len(c.outputs)<=8 or any(t not in TYPES for t in c.inputs+c.outputs): raise Unsupported('unsupported signature')
	ins=['x'+str(i) for i in range(len(c.inputs))]; outs=['y'+str(i) for i in range(len(c.outputs))]
	def env(names,types):return {n:('Bool' if t=='bool' else 'Int',n) for n,t in zip(names,types)}
	i=env(ins,c.inputs); o=env(outs,c.outputs); pt,p=expression(c.pre,i); qt,q=expression(c.post,{**i,**o})
	if pt!='Bool' or qt!='Bool': raise Unsupported('predicate must be Boolean')
	if any(not isinstance(x,str) or not x for x in c.effects): raise Unsupported('invalid effects')
	return i,o,domain(ins,c.inputs),domain(outs,c.outputs),p,q


class Solver:
	def __init__(self,binary,timeout_ms=2000):
		self.binary=Path(binary).resolve(); self.timeout_ms=timeout_ms
		if not 1<=timeout_ms<=10000:raise ValueError('timeout outside limit')
		self.sha256=hashlib.sha256(self.binary.read_bytes()).hexdigest()
		self.version=subprocess.run([str(self.binary),'-version'],capture_output=True,text=True,check=True,timeout=5).stdout.strip()

	def check(self,env,formula):
		decl='\n'.join(f'(declare-const {name} {typ})' for name,(typ,_) in env.items())
		script=f'(set-option :timeout {self.timeout_ms})\n{decl}\n(assert {formula})\n(check-sat)\n'
		record={'smt2':script,'sha256':hashlib.sha256(script.encode()).hexdigest()}
		try:
			p=subprocess.run([str(self.binary),'-in','-smt2'],input=script,capture_output=True,text=True,timeout=self.timeout_ms/1000+2)
			status=p.stdout.strip()
			record['result']=status if p.returncode==0 and not p.stderr.strip() and status in ('sat','unsat','unknown') else 'unknown'
			if record['result']=='sat' and env:
				# A witness is diagnostic only; it never authorizes reuse.
				p2=subprocess.run([str(self.binary),'-in','-smt2'],input=script+'(get-value ('+' '.join(env)+'))\n',capture_output=True,text=True,timeout=self.timeout_ms/1000+2)
				if p2.returncode==0 and p2.stdout.startswith('sat\n'):record['witness']=p2.stdout.split('\n',1)[1].strip()
		except (OSError,subprocess.SubprocessError):record['result']='unknown'
		return record


def obligation_records(i,o,di,do,rp,rq,cp,cq):
	"""Trusted reference for prepared, typed pure contract obligations."""
	base=conjunction(di,rp)
	# Totality: search for an admitted input with no bounded output meeting the candidate postcondition.
	binders=' '.join(f'({n} {t})' for n,(t,_) in o.items())
	checks=[('request_nonempty',i,base,'sat','empty request domain'),('precondition_coverage',i,conjunction(base,f'(not {cp})'),'unsat','candidate rejects an allowed input'),('candidate_totality',i,conjunction(base,f'(not (exists ({binders}) {conjunction(do,cq)}))'),'unsat','candidate has no permitted output for some input'),('postcondition_implication',{**i,**o},conjunction(base,cp,do,cq,f'(not {rq})'),'unsat','candidate permits a forbidden output')]
	return checks


def compatibility(request,candidate,solver):
	"""Candidate accepts every requested input and all its possible results satisfy request.
	Require nonempty request and total candidate relation on requested domain.
	Pure only for now: effectful behavior needs explicit state-transition semantics.
	"""
	result={'status':'unsupported','reason':'','obligations':[],'solver':{'version':solver.version,'sha256':solver.sha256}}
	def finish(status,reason):result.update(status=status,reason=reason);return result
	try:
		if (request.inputs,request.outputs,request.platform,request.abi)!=(candidate.inputs,candidate.outputs,candidate.platform,candidate.abi):return finish('incompatible','signature/platform/ABI mismatch')
		if not set(candidate.effects)<=set(request.effects):return finish('incompatible','effects exceed permission')
		if candidate.effects or request.effects:return finish('unsupported','state/effect contracts not modeled')
		i,o,di,do,rp,rq=prepare(request); _,_,_,_,cp,cq=prepare(candidate)
	except (Unsupported,TypeError,AttributeError) as e:return finish('unsupported',str(e))
	checks=obligation_records(i,o,di,do,rp,rq,cp,cq)
	# Only an explicit, trusted shadow adapter may replace this prepared plan.
	shadow=getattr(solver,'obligation_shadow',None)
	if shadow is not None:
		try:checks,evidence=shadow.check(i,o,di,do,rp,rq,cp,cq,checks);result['obligation_generator']=evidence
		except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError) as e:return finish('unknown','obligation generator rejected: '+str(e))
	for name,env,formula,expected,reason in checks:
		r=solver.check(env,formula); r['name']=name;r['expected']=expected;result['obligations'].append(r)
		if r['result']=='unknown':return finish('unknown','solver could not establish '+name)
		if r['result']!=expected:return finish('incompatible',reason)
	return finish('compatible','contract implication established; implementation evidence required separately')


def floor_contract(k):
	if type(k) is not int or not 0<=k<=999: raise Unsupported('unreviewed floor threshold')
	return Contract(('i64',),('i64',),post=('=','y0',('ite',('<','x0',k),k,'x0')))
