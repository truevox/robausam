"""Reviewed read-only filesystem application, separate from the pure scalar dialect.

The host is the capability authority. Native arithmetic sees counters only,
never paths, grants or descriptors. A trusted local signer attests source,
reviewed binding, proof and differential evidence, not arbitrary English.
"""
import argparse
from fractions import Fraction
import json
import os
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
from . import application_effects,revocations

SCHEMA='robausam-disk-monitor-v1'
CAP='filesystem.statvfs.read-v1'
MAX=2**64-1
SOURCE=re.compile(r'Read filesystem statistics for resource ([a-z][a-z0-9_-]{0,31})\. Report total, used and available bytes and inodes\. For each, report usage as floor of 10000 times used divided by used plus available, in basis points, and pressure when usage is at least (100|[1-9][0-9]?) percent\. If used plus available is zero, report usage and pressure as unavailable\. Perform no other external action\.')
ACE='There is a program P. There is a resource R. P reads R.'
DRS='drs([A,B,C],[object(A,program,countable,na,eq,1)-1/4,object(B,resource,countable,na,eq,1)-2/4,predicate(C,read,A,B)-3/2])'
TEMPLATE=Path(__file__).with_name('native')/'disk_pressure.rs'

def lower(source):
	m=SOURCE.fullmatch(source.removesuffix('\n'))
	if not m:raise ValueError('source outside reviewed disk monitor dialect')
	return {'capability':CAP,'resource':m[1],'threshold_percent':int(m[2]),'bytes':'f_blocks/f_bfree/f_bavail times f_frsize','inodes':'f_files/f_ffree/f_favail','denominator':'used+available','zero_denominator':'unavailable','usage':'floor basis points'}

def canonical_source(source):
	lower(source)
	return source.removesuffix("\n")+"\n"

def grant_for(binding,grant):
	# The operator provides exactly one grant, independently of the source.
	if not isinstance(grant,str) or '=' not in grant:raise ValueError('explicit --grant RESOURCE=/absolute/directory required')
	resource,path=grant.split('=',1)
	if resource!=binding['resource']:raise ValueError('grant resource does not match source')
	if not path.startswith('/') or '\x00' in path or any(p in ('.','..') for p in path.split('/')):raise ValueError('grant requires absolute non-traversing path')
	return {'capability':CAP,'resource':resource,'path':path}

def read_counters(grant):
	# Walk directory descriptors without following symlinks, including ancestors.
	flags=os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC|os.O_NOFOLLOW
	fd=os.open('/',flags)
	try:
		for component in grant['path'].split('/'):
			if not component:continue
			next_fd=os.open(component,flags,dir_fd=fd)
			os.close(fd);fd=next_fd
		s=os.fstatvfs(fd)
		return [s.f_blocks,s.f_bfree,s.f_bavail,s.f_frsize,s.f_files,s.f_ffree,s.f_favail]
	finally:os.close(fd)

def oracle(row,threshold):
	if len(row)!=7 or any(type(n) is not int or not 0<=n<=MAX for n in row):return None
	def metric(total,free,avail,unit):
		if not 0<=avail<=free<=total or unit<1 or total*unit>MAX:return None
		t,u,a=total*unit,(total-free)*unit,avail*unit
		ratio=Fraction(u,u+a) if u+a else None
		return {'total':t,'used':u,'available':a,'usage_basis_points':None if ratio is None else int(ratio*10000),'pressure':None if ratio is None else ratio>=Fraction(threshold,100)}
	bytes_=metric(*row[:4]);inodes=metric(*row[4:],1)
	return None if bytes_ is None or inodes is None else {'bytes':bytes_,'inodes':inodes}

def fixtures(threshold):
	rows=[[100,100,100,4096,100,100,100],[100,0,0,4096,100,0,0],[100,100,0,4096,0,0,0],[0,0,0,4096,0,0,0],[MAX,0,0,1,MAX,0,0],[MAX,1,1,2,1,0,0],[10,11,1,1,10,5,6],[10,5,6,1,10,5,5],[10,5,5,0,10,5,5]]
	for used in {0,1,threshold-1,threshold,min(100,threshold+1),100}:
		rows.append([100,100-used,100-used,1,100,100-used,100-used])
	rng=random.Random(20270102)
	for _ in range(250):
		t=rng.randrange(0,10**12);f=rng.randrange(t+1);a=rng.randrange(f+1)
		i=rng.randrange(0,10**9);j=rng.randrange(i+1);k=rng.randrange(j+1)
		rows.append([t,f,a,rng.choice([1,512,4096]),i,j,k])
	return rows

def native(h,path,rows):
	if not 1<=len(rows)<=1024 or any(len(r)!=7 or any(type(n) is not int or not 0<=n<=MAX for n in r) for r in rows):raise ValueError('invalid filesystem counter ABI')
	data=(str(len(rows))+'\n'+'\n'.join(' '.join(map(str,r)) for r in rows)+'\n').encode()
	lines=h.raw(path,data).decode().splitlines()
	if len(lines)!=len(rows):raise ValueError('native result count mismatch')
	def metric(v):
		t,u,a=map(int,v[:3]);bp=None if v[3]=='-' else int(v[3]);pressure=None if v[4]=='-' else {'0':False,'1':True}[v[4]]
		if not 0<=u<=t<=MAX or not 0<=a<=t-u or (bp is not None and not 0<=bp<=10000) or (bp is None)!=(pressure is None):raise ValueError('invalid native result')
		return {'total':t,'used':u,'available':a,'usage_basis_points':bp,'pressure':pressure}
	out=[]
	for line in lines:
		if line=='invalid':out.append(None);continue
		v=line.split()
		if len(v)!=11 or v[0]!='ok':raise ValueError('native result schema mismatch')
		out.append({'bytes':metric(v[1:6]),'inodes':metric(v[6:11])})
	return out

def prove_rounding(z3,t):
	# Mathematical integer result property: exact threshold is equivalent
	# to threshold comparison on floored basis points. No binary proof claim.
	smt=f'''(set-logic QF_LIA)
(declare-const u Int)
(declare-const a Int)
(declare-const bp Int)
(assert (>= u 0))
(assert (>= a 0))
(assert (> (+ u a) 0))
(assert (not (= (>= (* 100 u) (* {t} (+ u a))) (>= (div (* 10000 u) (+ u a)) {100*t}))))
(check-sat)
'''
	# Variable divisor is outside linear SMT-LIB arithmetic; use a general
	# solver query with the floor relation, and require unsat. Z3 may
	# time out rather than certify; then no artifact is issued.
	smt=smt.replace('QF_LIA','ALL').replace('(declare-const bp Int)\n','')
	p=subprocess.run([str(z3),'-in','-T:8'],input=smt,text=True,capture_output=True,timeout=10,check=True)
	if p.stdout.strip()!='unsat' or p.stderr.strip():raise ValueError('usage rounding proof not established: '+p.stdout.strip())
	return {'query':smt,'result':'unsat','solver_sha256':file_sha(z3)}

def ace_check(w):
	p=subprocess.run([str(w.args.ape),'-text',ACE,'-ulexfile',str(w.args.lexicon),'-cdrs','-cfol'],capture_output=True,text=True,timeout=15,check=True)
	r=ET.fromstring(p.stdout)
	if p.stderr.strip() or r.findall('./messages/*') or r.findtext('drs')!=DRS or not r.findtext('fol'):raise ValueError('ACE read representation rejected')
	return p.stdout

def identity(w,source,binding):
	return {'schema':SCHEMA,'source_sha256':sha(source.encode()),'binding':binding,'host_sha256':file_sha(Path(__file__)),'kernel_template_sha256':file_sha(TEMPLATE),'revocation_code_sha256':file_sha(Path(revocations.__file__)),'application_effects_sha256':file_sha(Path(application_effects.__file__)),'workspace_policy':w.policy}

def verify(w,entry,ident):
	if entry.is_symlink() or not entry.is_dir():raise ValueError('unsafe monitor cache entry')
	payload=safe_file(entry,'receipt.json').read_bytes();sig=safe_file(entry,'signature').read_bytes();w.cache._verify(payload,sig)
	r=json.loads(payload)
	if canonical(r)!=payload or r['identity']!=ident or r['key']!=sha(canonical(ident)) or r['verification']!='reviewed-disk-differential-v1':raise ValueError('monitor receipt mismatch')
	if set(r['files'])!={'source.robau','read.ace','ape.xml','kernel.rs','proof.json','oracle.json','monitor-native'}:raise ValueError('monitor receipt evidence set mismatch')
	for n,h in r['files'].items():
		if file_sha(safe_file(entry,n))!=h:raise ValueError('monitor artifact integrity mismatch: '+n)
	return r

def ensure(w,source,binding):
	ident=identity(w,source,binding);key=sha(canonical(ident));root=w.root/'disk-programs';entry=root/key
	if entry.exists() or entry.is_symlink():return verify(w,entry,ident),entry,0
	if w.private is None:raise ValueError('new monitor source requires explicit signing key')
	xml=ace_check(w);proof=prove_rounding(w.args.quod/'z3',binding['threshold_percent'])
	root.mkdir(mode=0o700,exist_ok=True);h=NativeHarness(w.args.rust)
	with tempfile.TemporaryDirectory(prefix='.stage-',dir=root) as t:
		p=Path(t);src=p/'kernel.rs';src.write_text(TEMPLATE.read_text().replace('__THRESHOLD__',str(binding['threshold_percent'])))
		(p/'source.robau').write_bytes(source.encode());(p/'read.ace').write_text(ACE+'\n');(p/'ape.xml').write_text(xml);(p/'proof.json').write_bytes(canonical(proof))
		one=p/'monitor-native';two=p/'repeat';h.compile_candidate(src,one);h.compile_candidate(src,two)
		rows=fixtures(binding['threshold_percent']);expected=[oracle(row,binding['threshold_percent']) for row in rows]
		if one.read_bytes()!=two.read_bytes() or native(h,one,rows)!=expected or native(h,two,rows)!=expected:raise ValueError('native monitor differential/reproducibility failure')
		two.unlink();(p/'oracle.json').write_bytes(canonical({'rows':rows,'outputs':expected}))
		r={'identity':ident,'key':key,'verification':'reviewed-disk-differential-v1','unit_cases':len(rows),'rejected_cases':sum(x is None for x in expected),'files':{x.name:file_sha(x) for x in p.iterdir()}}
		payload=canonical(r);(p/'receipt.json').write_bytes(payload);sig=openssl(['pkeyutl','-sign','-rawin','-inkey',w.private,'-in',p/'receipt.json']);w.cache._verify(payload,sig);(p/'signature').write_bytes(sig);p.rename(entry)
	return verify(w,entry,ident),entry,2

def monitor(w,source,grant,*,reader=read_counters):
	source=canonical_source(source);binding=lower(source);permission=grant_for(binding,grant)
	with revocations.locked(w.root):
		ledger=revocations.load(w.root,w.public,w.workspace_id)
		if sha(source.encode()) in ledger['revoked_sources']:raise ValueError('monitor source revoked')
		return _monitor(w,source,binding,permission,ledger,reader)

def _monitor(w,source,binding,permission,ledger,reader):
	# Native graph planner represents declared capability separately from math.
	blocks=[Block('sample',{'capability':CAP,'resource':binding['resource']},{'output':'seven u64 filesystem counters','effects':[CAP]}),Block('report',binding,{'output':'two metric records','effects':[]},('sample',))]
	keys,plan=shadow_plan(w.planner,blocks,toolchain=w.policy,verification_policy='reviewed-disk-v1',integration_tests='read-only-sample-and-report-v1')
	r,entry,compiles=ensure(w,source,binding)
	raw=safe_file(entry,'monitor-native').read_bytes()
	if sha(raw)!=r['files']['monitor-native']:raise ValueError('monitor snapshot integrity mismatch')
	verified={'source_sha256':sha(source.encode()),'receipt_key':r['key'],'artifact_sha256':sha(raw)}
	declaration={'capability':CAP,'resource':binding['resource'],'source_sha256':verified['source_sha256']}
	host_grant={'capability':permission['capability'],'resource':permission['resource'],'path_sha256':sha(permission['path'].encode()),**verified}
	effect_plan,authorizer=application_effects.shadow_authorize(w.effects,application_effects.request(declaration,host_grant,verified,ledger))
	# Explicit, single-use authorization in this invocation. The shared
	# revocation lock is held from verified snapshot through execution.
	counters=reader(permission)
	with tempfile.TemporaryDirectory(prefix='robau-disk-run-') as t:
		p=Path(t)/'monitor-native';p.write_bytes(raw)
		result=native(NativeHarness(w.args.rust),p,[counters])[0]
	if result is None or result!=oracle(counters,binding['threshold_percent']):raise ValueError('filesystem counters invalid or native report disagrees with independent reference')
	return {'resource':binding['resource'],'threshold_percent':binding['threshold_percent'],'metrics':result,'counters':counters,'application_effect_plan':effect_plan,'native_authorizer':authorizer,'effect_trace':[{'capability':CAP,'resource':permission['resource'],'executor':'trusted-host-fstatvfs','count':1}],'receipt_key':r['key'],'artifact_sha256':r['files']['monitor-native'],'native_compile_calls':compiles,'unit_cases':r['unit_cases'],'solver_checks':int(compiles>0),'llm_calls':0,'planner':plan,'graph_integration_key':keys['report'].integration}
