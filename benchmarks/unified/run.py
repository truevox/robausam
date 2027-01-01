#!/usr/bin/env python3
"""Federate verified stores, parse reviewed English, reuse or compile on miss."""
import argparse
from dataclasses import asdict
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from src.robausam.ace_bridge import reviewed_source,validate_ace,BOOL_SOURCE,Unsupported
from src.robausam.contracts import Solver
from src.robausam.registry import Registry,file_sha
from src.robausam.typed_registry import TypedRegistry
from src.robausam.unified import UnifiedRegistry
from src.robausam.source_build import build,invoke

def keypair(root,name):
	priv=root/(name+'.private.pem');pub=root/(name+'.public.pem');subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',priv],capture_output=True,check=True);priv.chmod(0o600);subprocess.run(['openssl','pkey','-in',priv,'-pubout','-out',pub],capture_output=True,check=True);return priv,pub

def main():
	p=argparse.ArgumentParser()
	for name in ('ape','lexicon','quod','rust','manifest','legacy-cache','typed-root','work','out'):p.add_argument('--'+name,type=Path,required=True)
	a=p.parse_args();start=time.monotonic();root=a.work.resolve();root.mkdir(mode=0o700);cache=root/'cache';cache.mkdir();s=Solver(a.quod/'z3');lpriv,lpub=keypair(root,'legacy');priv,pub=keypair(root,'source');legacy=Registry(root/'legacy.sqlite',a.legacy_cache,lpub);old=TypedRegistry(a.typed_root/'registry.sqlite',a.typed_root/'cache',a.typed_root/'public.pem');new=TypedRegistry(root/'source.sqlite',cache,pub);r=UnifiedRegistry(legacy,old,new)
	try:
		for d in sorted(a.legacy_cache.iterdir()):
			if json.loads((d/'receipt.json').read_text())['kind']=='block':legacy.register(d,lpriv)
		lpriv.unlink()
		bools=list(BOOL_SOURCE);arith=lambda op,x,y:f'Given two signed 32-bit integers X and Y, return the {op} of {x} and {y} as a signed 64-bit integer. Perform no external action.';floor=lambda k:f'# PURPOSE\nGiven a signed 64-bit integer X, return {k} if X is less than {k}; otherwise return X.\n'
		fixtures=[(floor(0),[(-5,),(42,)],[0,42],'reuse'),(floor(5),[(-5,),(42,)],[5,42],'reuse'),(floor(10),[(-5,),(42,)],[10,42],'reuse'),(bools[0],[(False,True),(True,False)],[False,True],'reuse'),(bools[1],[(False,True),(False,False)],[True,False],'reuse'),(arith('sum','X','Y'),[(-12,5),(2147483647,2147483647)],[-7,4294967294],'reuse'),(arith('difference','X','Y'),[(-12,5),(7,2)],[-17,5],'reuse'),(floor(15),[(-7,),(42,)],[15,42],'build'),(arith('difference','Y','X'),[(-12,5),(7,2)],[17,-5],'build'),(floor(15),[(-7,),(42,)],[15,42],'reuse'),(arith('difference','Y','X'),[(-12,5),(7,2)],[17,-5],'reuse')]
		rows=[];builds=[]
		for source,xs,expected,mode in fixtures:
			l=reviewed_source(source);validate_ace(l,a.ape,a.lexicon);hits,rejected=r.search(l.contract,s);state='reuse'
			if not hits:
				# An unknown solver or failed evidence is not silently treated as a miss.
				if any(x.get('compatibility',x.get('proof',{})).get('status')=='unknown' or ('reason' in x and not x.get('reason')=='no registered component of this signature') for x in rejected):raise RuntimeError('uncertain candidate search')
				m=build(source,a,s,cache);new.attest_trusted_build(m,priv);builds.append(m);hits,rejected=r.search(l.contract,s);state='build'
			assert state==mode and hits,(l.name,state,hits)
			h=hits[0];path=Path(h['artifact_path']);assert file_sha(path)==h['artifact_sha256'];ys=invoke(path,h['symbol'],l.contract,xs);assert ys==expected,(l.name,ys)
			rows.append({'source':source,'ace':l.ace,'bindings':l.bindings,'state':state,'candidate':h,'inputs':xs,'outputs':ys,'llm_calls':0,'compile_calls':int(state=='build')});print('PASS',l.name,state,ys,flush=True)
		# Independently chosen mutations challenge the bridge rather than accepting a parse alone.
		mutants=[(bools[0],reviewed_source(bools[1]).ace),(bools[1],reviewed_source(bools[0]).ace),(arith('difference','X','Y'),reviewed_source(arith('difference','Y','X')).ace),(arith('difference','X','Y'),reviewed_source(arith('sum','X','Y')).ace),(arith('difference','X','Y'),reviewed_source(arith('difference','X','Y')).ace.replace('X - Y','X-Y')),(floor(15),reviewed_source(floor(10)).ace)]
		bad=[]
		for source,ace in mutants:
			try:validate_ace(reviewed_source(source),a.ape,a.lexicon,proposed_ace=ace)
			except Unsupported:bad.append('rejected')
			else:raise AssertionError('mutant accepted')
		for source in (bools[0].replace('Perform no external action.','Delete the file.'),arith('sum','X','Y').replace('signed 32-bit','signed 64-bit')):
			try:reviewed_source(source)
			except Unsupported:bad.append('rejected')
			else:raise AssertionError('unsupported source accepted')
		result={'rows':rows,'new_builds':builds,'mutations':bad,'elapsed_ms':round((time.monotonic()-start)*1000,2),'limitations':'reviewed exact grammar; federated stores; no general LLM translation or independent fidelity model'};a.out.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps({'requests':len(rows),'builds':len(builds),'reuses':sum(x['state']=='reuse' for x in rows),'runtime_checks':sum(len(x['outputs']) for x in rows),'new_unit_cases':sum(m['unit_cases'] for m in builds),'mutations_rejected':len(bad),'elapsed_ms':result['elapsed_ms']},indent=2))
	finally:
		priv.unlink(missing_ok=True);lpriv.unlink(missing_ok=True)
if __name__=='__main__':main()
