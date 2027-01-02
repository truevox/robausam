"""Reviewed bounded record/list transformations, compiled to native Rust.

Explicit schema and bounds; no implicit conversions, raw source execution,
or application effects. Trusted local compiler and differential oracle.
"""
import json
from pathlib import Path
import random
import re
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from .bootstrap import shadow_plan
from .build_keys import Block
from .native_proof import NativeHarness
from .registry import canonical,sha,file_sha,safe_file,openssl

SCHEMA='robausam-collection-v1'
NAME=r'[a-z][a-z0-9_]{0,31}'
HEADER=re.compile(r'Given a list of at most ([1-9][0-9]{0,2}) records with signed (32|64)-bit fields ('+NAME+r'(?: and '+NAME+r')*)[,] (.+)\. Perform no external action\.')
MAP=re.compile(r'return a list of records with signed 64-bit field ('+NAME+r') equal to ('+NAME+r') (plus|minus) ('+NAME+r'), preserving order')
FILTER=re.compile(r'return only records whose ('+NAME+r') is (greater|less) than (0|-?[1-9][0-9]{0,2}), preserving order')
FOLD=re.compile(r'return a record with signed 128-bit field ('+NAME+r') equal to the sum of ('+NAME+r') and signed 64-bit field ('+NAME+r') equal to the number of records')
PREFIX='There is a program P. There is a list L. '
LIST_DRS='drs([A,B,C,D],[object(A,program,countable,na,eq,1)-1/4,object(B,list,countable,na,eq,1)-2/4,object(C,list,countable,na,eq,1)-3/4,predicate(D,return,A,C)-3/2])'
RECORD_DRS=LIST_DRS.replace('object(C,list,countable,na,eq,1)-3/4','object(C,record,countable,na,eq,1)-3/6')
TEMPLATE=Path(__file__).with_name('native')/'collection.rs'

def schema(fields,bits,limit=None):
	r={'kind':'record','fields':[{'name':n,'bits':b} for n,b in zip(fields,bits)]}
	return r if limit is None else {'kind':'list','max_length':limit,'element':r}

def lower(source):
	m=HEADER.fullmatch(source.removesuffix('\n'))
	if not m:raise ValueError('source outside reviewed collection dialect')
	limit,bits=int(m[1]),int(m[2]);fields=m[3].split(' and ');body=m[4]
	if limit>256 or not 1<=len(fields)<=8 or len(set(fields))!=len(fields):raise ValueError('invalid collection bounds or fields')
	i=schema(fields,[bits]*len(fields),limit)
	if (x:=MAP.fullmatch(body)):
		out,left,op,right=x.groups()
		if bits!=32 or left not in fields or right not in fields:raise ValueError('map requires declared signed 32-bit operands')
		return {'op':'map','input':i,'output':schema([out],[64],limit),'left':left,'right':right,'operator':op,'effects':[]}
	if (x:=FILTER.fullmatch(body)):
		field,op,threshold=x.groups()
		if field not in fields:raise ValueError('unknown filter field')
		return {'op':'filter','input':i,'output':i,'field':field,'comparison':op,'threshold':int(threshold),'effects':[]}
	if (x:=FOLD.fullmatch(body)):
		total,field,count=x.groups()
		if field not in fields or total==count:raise ValueError('invalid summary field')
		return {'op':'fold','input':i,'output':schema([total,count],[128,64]),'field':field,'effects':[]}
	raise ValueError('unsupported collection transformation')

def bounds(bits):return -(1<<(bits-1)),(1<<(bits-1))-1

def validate(t,value):
	if t['kind']=='list':
		if not isinstance(value,list) or len(value)>t['max_length']:raise ValueError('collection length or type')
		for row in value:validate(t['element'],row)
	else:
		fields=t['fields']
		if not isinstance(value,dict) or set(value)!={f['name'] for f in fields}:raise ValueError('record fields differ from declared schema')
		for f in fields:
			n=value[f['name']];lo,hi=bounds(f['bits'])
			if type(n) is not int or not lo<=n<=hi:raise ValueError('record value outside declared signed integer domain')

def strict_json(text):
	def obj(pairs):
		out={}
		for k,v in pairs:
			if k in out:raise ValueError('duplicate JSON field')
			out[k]=v
		return out
	return json.loads(text,object_pairs_hook=obj,parse_constant=lambda x:(_ for _ in ()).throw(ValueError('nonfinite JSON value')))

def oracle(source,rows):
	# Independent fixed-separator interpretation of source, not typed IR or emitted code.
	head,body=source.strip().split(', ',1);body=body.removesuffix('. Perform no external action.')
	if body.startswith('return a list of records'):
		out,expr=body.split(' field ',1)[1].split(' equal to ',1)
		left,operator,right=expr.removesuffix(', preserving order').split()
		return [{out:(r[left]+r[right] if operator=='plus' else r[left]-r[right])} for r in rows]
	if body.startswith('return only records'):
		field,comparison,num=body.split(' whose ',1)[1].removesuffix(', preserving order').replace(' is ',' ').replace(' than ',' ').split()
		return [dict(r) for r in rows if (r[field]>int(num) if comparison=='greater' else r[field]<int(num))]
	total,rest=body.split(' field ',1)[1].split(' equal to the sum of ',1)
	field,count=rest.split(' and signed 64-bit field ',1)
	return {total:sum(r[field] for r in rows),count.removesuffix(' equal to the number of records'):len(rows)}

def ace_check(w,b):
	# ACE verifies the reviewed collection shape. Field/loop semantics are explicit typed bindings.
	fold=b['op']=='fold';ace=PREFIX+('P returns a n:record.' if fold else 'P returns a list.')
	p=subprocess.run([str(w.args.ape),'-text',ace,'-ulexfile',str(w.args.lexicon),'-cdrs','-cfol'],capture_output=True,text=True,timeout=15,check=True)
	r=ET.fromstring(p.stdout)
	if p.stderr.strip() or r.findall('./messages/*') or r.findtext('drs')!=(RECORD_DRS if fold else LIST_DRS) or not r.findtext('fol'):raise ValueError('collection ACE shape rejected')
	return ace,p.stdout

def proofs(w,b):
	bits=b['input']['element']['fields'][0]['bits'];lo,hi=bounds(bits);limit=b['input']['max_length'];out=[]
	# Prove local arithmetic range, or inductive accumulator/count range.
	if b['op']=='map':
		op='+' if b['operator']=='plus' else '-';a,z=bounds(64)
		q=f'(declare-const x Int)\n(declare-const y Int)\n(assert (and (<= {lo} x {hi}) (<= {lo} y {hi})))\n(assert (not (<= {a} ({op} x y) {z})))'
	elif b['op']=='fold':
		a,z=bounds(128)
		q=f'(declare-const n Int)\n(declare-const s Int)\n(declare-const x Int)\n(assert (and (<= 0 n {limit-1}) (<= (* n {lo}) s (* n {hi})) (<= {lo} x {hi})))\n(assert (not (and (<= (* (+ n 1) {lo}) (+ s x) (* (+ n 1) {hi})) (<= {a} (+ s x) {z}) (<= 0 (+ n 1) {limit}))))'
	else:
		# A retained row is unchanged and selected iff its explicit predicate holds.
		op='>' if b['comparison']=='greater' else '<';k=b['threshold']
		q=f'(declare-const x Int)\n(assert (<= {lo} x {hi}))\n(assert (not (= ({op} x {k}) (not ({"<=" if op==">" else ">="} x {k})))))'
	smt='(set-logic QF_LIA)\n'+q+'\n(check-sat)\n'
	p=subprocess.run([str(w.args.quod/'z3'),'-in','-T:8'],input=smt,text=True,capture_output=True,timeout=10,check=True)
	if p.stdout.strip()!='unsat' or p.stderr.strip():raise ValueError('collection mathematical property not established')
	return {'query':smt,'result':'unsat','scope':'local arithmetic bound or comparison equivalence; not whole-binary proof','solver_sha256':file_sha(w.args.quod/'z3')}

def emit(b):
	fields=[f['name'] for f in b['input']['element']['fields']];op=b['op']
	left=fields.index(b['left'] if op=='map' else b['field']);right=fields.index(b['right']) if op=='map' else 0
	operation={'map':0,'filter':1,'fold':2}[op]
	values={'LIMIT':b['input']['max_length'],'WIDTH':len(fields),'BITS':b['input']['element']['fields'][0]['bits'],'OP':operation,'LEFT':left,'RIGHT':right,'PLUS':str(b.get('operator')=='plus').lower(),'GREATER':str(b.get('comparison')=='greater').lower(),'THRESHOLD':b.get('threshold',0)}
	s=TEMPLATE.read_text()
	for k,v in values.items():s=s.replace('__'+k+'__',str(v))
	return s

def execute(h,path,b,rows):
	validate(b['input'],rows)
	fields=b['input']['element']['fields'];data=str(len(rows))+'\n'+''.join(' '.join(str(r[f['name']]) for f in fields)+'\n' for r in rows)
	raw=h.raw(path,data.encode()).decode();lines=raw.splitlines()
	t=b['output'];record=t['element'] if t['kind']=='list' else t
	if not lines or not re.fullmatch(r'[0-9]{1,3}',lines[0]) or int(lines[0])!=len(lines)-1:raise ValueError('native collection framing')
	result=[]
	for line in lines[1:]:
		parts=line.split();fs=record['fields']
		if len(parts)!=len(fs) or any(not re.fullmatch(r'-?[0-9]{1,40}',x) for x in parts):raise ValueError('native record framing')
		result.append({f['name']:int(x) for f,x in zip(fs,parts)})
	if t['kind']=='record':
		if len(result)!=1:raise ValueError('native summary arity')
		result=result[0]
	validate(t,result);return result

def fixtures(b):
	t=b['input'];fs=t['element']['fields'];lo,hi=bounds(fs[0]['bits']);limit=t['max_length'];rng=random.Random(20270102)
	def row(vals):return {f['name']:v for f,v in zip(fs,vals)}
	n=len(fs);out=[[],[row([lo]*n)],[row([hi]*n)],[row([0]*n)],[row([hi if j%2 else lo for j in range(n)])],[row([hi]*n) for _ in range(limit)],[row([lo]*n) for _ in range(limit)]]
	for _ in range(50):out.append([row([rng.choice([lo,hi,-1,0,1,rng.randint(lo,hi)]) for _ in fs]) for _ in range(rng.randrange(min(limit,20)+1))])
	return out

def identity(w,source,b):
	return {'schema':SCHEMA,'source_sha256':sha(source.encode()),'binding':b,'host_sha256':file_sha(Path(__file__)),'template_sha256':file_sha(TEMPLATE),'workspace_policy':w.policy}

def verify(w,entry,ident):
	if entry.is_symlink() or not entry.is_dir():raise ValueError('unsafe collection entry')
	payload=safe_file(entry,'receipt.json').read_bytes();w.cache._verify(payload,safe_file(entry,'signature').read_bytes());r=json.loads(payload)
	if canonical(r)!=payload or r['identity']!=ident or r['key']!=sha(canonical(ident)) or r['verification']!='collection-differential-v1':raise ValueError('collection receipt mismatch')
	if set(r['files'])!={'source.robau','shape.ace','ape.xml','kernel.rs','proof.json','fixtures.json','collection-native'}:raise ValueError('collection evidence set mismatch')
	for n,d in r['files'].items():
		if file_sha(safe_file(entry,n))!=d:raise ValueError('collection artifact integrity mismatch')
	return r

def ensure(w,source,b):
	ident=identity(w,source,b);key=sha(canonical(ident));root=w.root/'collection-programs';entry=root/key
	if entry.exists() or entry.is_symlink():return verify(w,entry,ident),entry,0
	if w.private is None:raise ValueError('new collection source requires explicit signing key')
	ace,xml=ace_check(w,b);proof=proofs(w,b);root.mkdir(mode=0o700,exist_ok=True);h=NativeHarness(w.args.rust)
	with tempfile.TemporaryDirectory(prefix='.stage-',dir=root) as t:
		p=Path(t);src=p/'kernel.rs';src.write_text(emit(b));(p/'source.robau').write_bytes(source.encode());(p/'shape.ace').write_text(ace);(p/'ape.xml').write_text(xml);(p/'proof.json').write_bytes(canonical(proof))
		one=p/'collection-native';two=p/'repeat';h.compile_candidate(src,one);h.compile_candidate(src,two)
		if one.read_bytes()!=two.read_bytes():raise ValueError('collection reproducibility failure')
		rows=fixtures(b);expected=[oracle(source,r) for r in rows]
		for binary in (one,two):
			for row,y in zip(rows,expected):
				if execute(h,binary,b,row)!=y:raise ValueError('collection differential mismatch')
		two.unlink();(p/'fixtures.json').write_bytes(canonical({'inputs':rows,'outputs':expected}))
		r={'identity':ident,'key':key,'verification':'collection-differential-v1','unit_cases':len(rows),'files':{x.name:file_sha(x) for x in p.iterdir()}}
		payload=canonical(r);(p/'receipt.json').write_bytes(payload);sig=openssl(['pkeyutl','-sign','-rawin','-inkey',w.private,'-in',p/'receipt.json']);w.cache._verify(payload,sig);(p/'signature').write_bytes(sig);p.rename(entry)
	return verify(w,entry,ident),entry,2

def run(w,sources,inputs):
	if not 1<=len(sources)<=16:raise ValueError('collection pipeline length')
	bindings=[lower(s) for s in sources]
	for prev,nxt in zip(bindings,bindings[1:]):
		if prev['output']!=nxt['input']:raise ValueError('collection schema mismatch; no implicit conversion')
	validate(bindings[0]['input'],inputs)
	blocks=[Block('step'+str(i),{'source_sha256':sha(s.encode()),'operation':b},{'input':b['input'],'output':b['output'],'effects':[]},('step'+str(i-1),) if i else ()) for i,(s,b) in enumerate(zip(sources,bindings))]
	keys,planner=shadow_plan(w.planner,blocks,toolchain=w.policy,verification_policy='collection-v1',integration_tests='exact-record-schema-v1')
	# Verify all artifacts before running any transformation.
	resolved=[ensure(w,s,b) for s,b in zip(sources,bindings)]
	current=inputs;steps=[]
	for i,(source,b,(r,entry,compiles)) in enumerate(zip(sources,bindings,resolved)):
		raw=safe_file(entry,'collection-native').read_bytes()
		if sha(raw)!=r['files']['collection-native']:raise ValueError('collection snapshot mismatch')
		with tempfile.TemporaryDirectory(prefix='robau-collection-') as t:
			p=Path(t)/'collection-native';p.write_bytes(raw);out=execute(NativeHarness(w.args.rust),p,b,current)
		if out!=oracle(source,current):raise ValueError('live collection result disagrees with reference')
		current=out;steps.append({'operation':b['op'],'receipt_key':r['key'],'artifact_sha256':r['files']['collection-native'],'native_compile_calls':compiles,'solver_checks':int(compiles>0),'unit_cases':r['unit_cases'],'build_key':keys['step'+str(i)].build})
	return {'outputs':current,'output_schema':bindings[-1]['output'],'steps':steps,'planner':planner,'graph_integration_key':keys['step'+str(len(sources)-1)].integration,'llm_calls':0}
