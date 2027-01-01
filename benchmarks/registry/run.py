#!/usr/bin/env python3
"""Sign reviewed demo receipts and discover/reuse blocks in a different consumer."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from src.robausam.registry import Registry, Query, file_sha, canonical


def main():
	p=argparse.ArgumentParser();p.add_argument('--cache',type=Path,required=True);a=p.parse_args();start=time.monotonic()
	with tempfile.TemporaryDirectory(prefix='robausam-registry-') as t:
		root=Path(t); private=root/'private.pem'; public=root/'public.pem'; cache=root/'cache'; shutil.copytree(a.cache,cache)
		subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',private],check=True,capture_output=True);private.chmod(0o600)
		subprocess.run(['openssl','pkey','-in',private,'-pubout','-out',public],check=True,capture_output=True)
		r=Registry(root/'registry.sqlite',cache,public)
		ids=[r.register(d,private) for d in sorted(cache.iterdir()) if json.loads((d/'receipt.json').read_text())['kind']=='block']
		assert len(ids)==3
		queries={'signature':Query(),'nonnegative':Query(output_min=0,nondecreasing_input=True),'at_least_7':Query(output_min=7),'exact_zero':Query(exact_floor=0),'exact_five':Query(exact_floor=5),'exact_ten':Query(exact_floor=10),'restricted_exact_zero':Query(exact_floor=0,input_min=10),'impossible':Query(output_min=11),'wrong_abi':Query(abi='Wasm')}
		results={name:sorted(m['threshold'] for m in r.search(q)[0]) for name,q in queries.items()}
		assert results=={'signature':[0,5,10],'nonnegative':[0,5,10],'at_least_7':[10],'exact_zero':[0],'exact_five':[5],'exact_ten':[10],'restricted_exact_zero':[0,5,10],'impossible':[],'wrong_abi':[]}
		matches,rejected=r.search(Query(exact_floor=5));assert len(matches)==1 and not rejected; m=matches[0]; lib=cache/m['receipt_key']/m['artifact']; original=file_sha(lib)
		# Different consumer uses the exported ABI, without recompiling or calling an LLM.
		consumer='import ctypes,json,sys; f=getattr(ctypes.CDLL(sys.argv[1]),sys.argv[2]); f.argtypes=[ctypes.c_int64]; f.restype=ctypes.c_int64; print(json.dumps([f(x) for x in [-10,0,5,6,42]]))'
		cmd=['bwrap','--unshare-all','--die-with-parent','--new-session','--ro-bind','/usr','/usr','--ro-bind','/lib','/lib','--ro-bind','/lib64','/lib64','--proc','/proc','--dev','/dev','--tmpfs','/tmp','--clearenv','--ro-bind',str(lib),'/tmp/component.so','/usr/bin/python3','-c',consumer,'/tmp/component.so',m['symbol']]
		values=json.loads(subprocess.run(cmd,check=True,capture_output=True,text=True,timeout=10).stdout); assert values==[5,5,5,6,42] and original==file_sha(lib)
		# Untrusted mutable index cannot rewrite signed behavior or code.
		payload,sig=r.db.execute('SELECT manifest,signature FROM capabilities WHERE id=?',(m['id'],)).fetchone(); altered=json.loads(payload); altered['threshold']=0
		with r.db:r.db.execute('UPDATE capabilities SET manifest=? WHERE id=?',(canonical(altered),m['id']))
		assert r.search(Query(exact_floor=5))[1]; assert not r.search(Query(exact_floor=5))[0]
		with r.db:r.db.execute('UPDATE capabilities SET manifest=? WHERE id=?',(payload,m['id']))
		with r.db:r.db.execute('UPDATE capabilities SET signature=? WHERE id=?',(bytes(64),m['id']))
		assert not r.search(Query(exact_floor=5))[0]; assert r.search(Query(exact_floor=5))[1]
		with r.db:r.db.execute('UPDATE capabilities SET signature=? WHERE id=?',(sig,m['id']))
		with lib.open('ab') as f:f.write(b'corrupt')
		assert not r.search(Query(exact_floor=5))[0]; assert r.search(Query(exact_floor=5))[1]
		shutil.copyfile(a.cache/m['receipt_key']/m['artifact'],lib)
		r.revoke(m['id']); assert not r.search(Query(exact_floor=5))[0]
		print(json.dumps({'registered':len(ids),'queries':results,'new_consumer':{'inputs':[-10,0,5,6,42],'outputs':values,'artifact_sha256':original,'compile_calls':0,'llm_calls':0},'adversarial':{'modified_manifest':'rejected','invalid_signature':'rejected','modified_artifact':'rejected','revoked':'excluded'},'elapsed_ms':round((time.monotonic()-start)*1000,2)},indent=2))
if __name__=='__main__':main()
