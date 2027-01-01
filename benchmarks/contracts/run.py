#!/usr/bin/env python3
import argparse
from dataclasses import asdict
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from src.robausam.contracts import Contract, Solver, compatibility, floor_contract
from src.robausam.registry import Registry
from cases import cases

def main():
	p=argparse.ArgumentParser();p.add_argument('--z3',required=True);p.add_argument('--cache',type=Path,required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--bootstrap-store',type=Path);p.add_argument('--bootstrap-public-key',type=Path);p.add_argument('--native-proof-rust',type=Path);a=p.parse_args();s=Solver(a.z3);start=time.monotonic();rows=[]
	if bool(a.bootstrap_store)!=bool(a.bootstrap_public_key):p.error('bootstrap store and public key required together')
	if a.bootstrap_store:
		from src.robausam.bootstrap import BootstrapStore
		from src.robausam.proof_shadow import ObligationShadow
		if a.native_proof_rust:
			from src.robausam.native_proof import NativeProofStore
			store=NativeProofStore(a.bootstrap_store,a.bootstrap_public_key,a.native_proof_rust)
		else:store=BootstrapStore(a.bootstrap_store,a.bootstrap_public_key,'proof')
		s.obligation_shadow=ObligationShadow(store)
	elif a.native_proof_rust:p.error('native proof requires bootstrap store and public key')
	for name,r,c,expected in cases():
		proof=compatibility(r,c,s);rows.append({'id':name,'request':asdict(r),'candidate':asdict(c),'expected':expected,'proof':proof});assert proof['status']==expected,(name,proof)
	with tempfile.TemporaryDirectory(prefix='robausam-contract-') as t:
		root=Path(t);cache=root/'cache';shutil.copytree(a.cache,cache);priv=root/'private.pem';pub=root/'public.pem'
		subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',priv],check=True,capture_output=True);priv.chmod(0o600)
		subprocess.run(['openssl','pkey','-in',priv,'-pubout','-out',pub],check=True,capture_output=True)
		reg=Registry(root/'registry.sqlite',cache,pub)
		for d in sorted(cache.iterdir()):
			if json.loads((d/'receipt.json').read_text())['kind']=='block':reg.register(d,priv)
		queries=[('minimum7',Contract(('i64',),('i64',),post=('>=','y0',7)),[10]),('exact5',floor_contract(5),[5]),('restricted_identity',Contract(('i64',),('i64',),pre=('>=','x0',10),post=('=','y0','x0')),[0,5,10]),('minimum11',Contract(('i64',),('i64',),post=('>=','y0',11)),[])]
		registry=[]
		for name,q,expected in queries:
			matches,rejects=reg.search_typed(q,s);thresholds=sorted(x['manifest']['threshold'] for x in matches);assert thresholds==expected,(name,thresholds);registry.append({'id':name,'expected':expected,'matches':[{'threshold':m['manifest']['threshold'],'artifact_sha256':m['manifest']['artifact_sha256'],'proof':m['compatibility']} for m in matches],'rejected':rejects})
		# The selected artifact is pre-existing, signed and exact-hash validated. Use it in a distinct consumer.
		matches,_=reg.search_typed(queries[0][1],s);m=matches[0]['manifest'];lib=cache/m['receipt_key']/m['artifact'];script='import ctypes,json; f=ctypes.CDLL("/tmp/block.so").'+m['symbol']+'; f.argtypes=[ctypes.c_int64];f.restype=ctypes.c_int64; print(json.dumps([f(x) for x in [-7,0,7,10,11,42]]))'
		cmd=['bwrap','--unshare-all','--die-with-parent','--new-session','--ro-bind','/usr','/usr','--ro-bind','/lib','/lib','--ro-bind','/lib64','/lib64','--proc','/proc','--dev','/dev','--tmpfs','/tmp','--clearenv','--ro-bind',str(lib),'/tmp/block.so','/usr/bin/python3','-c',script]
		outputs=json.loads(subprocess.run(cmd,capture_output=True,text=True,check=True,timeout=10).stdout);assert outputs==[10,10,10,10,11,42]
	r={'solver':{'version':s.version,'sha256':s.sha256},'cases':rows,'registry':registry,'consumer':{'inputs':[-7,0,7,10,11,42],'outputs':outputs,'artifact_sha256':m['artifact_sha256'],'compile_calls':0,'llm_calls':0},'elapsed_ms':round((time.monotonic()-start)*1000,2)}
	if a.bootstrap_store:r['generated_obligations']={'plans':s.obligation_shadow.calls,'records':s.obligation_shadow.records,'receipt_key':s.obligation_shadow.store.key,'target':s.obligation_shadow.store.identity.get('target','python-bootstrap')}
	a.out.write_text(json.dumps(r,indent=2)+'\n');print(json.dumps({'cases':len(rows),'statuses':{v:sum(x['proof']['status']==v for x in rows) for v in ('compatible','incompatible','unsupported','unknown')},'registry_queries':len(registry),'consumer':r['consumer'],'elapsed_ms':r['elapsed_ms']},indent=2))
if __name__=='__main__':main()
