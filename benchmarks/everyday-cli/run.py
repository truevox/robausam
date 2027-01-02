"""Exercise the public CLI with real local tools, signed caches and two-block programs."""
import argparse
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[2]
CLI=ROOT/'bin/robausam'
NAMES=('ape','lexicon','quod','rust','manifest','ape-image','ape-runtime')

def main():
	p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);p.add_argument('--out',type=Path,required=True)
	for n in NAMES:p.add_argument('--'+n,type=Path,required=True)
	a=p.parse_args();w=a.work.resolve();w.mkdir(mode=0o700);private=w/'private.pem';public=w/'public.pem';ws=w/'workspace'
	try:
		subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',private],check=True,capture_output=True);private.chmod(0o600)
		subprocess.run(['openssl','pkey','-in',private,'-pubout','-out',public],check=True,capture_output=True)
		base=[str(CLI),'--workspace',str(ws)]
		def call(*args,sign=False,fail=None):
			r=subprocess.run(base+(['--signing-key',str(private)] if sign else [])+list(map(str,args)),cwd=ROOT,capture_output=True,text=True,timeout=120)
			if fail is not None:
				assert r.returncode==2 and fail in r.stderr,(r.returncode,r.stderr)
				return r.stderr.strip()
			if r.returncode:raise RuntimeError(r.stderr)
			return json.loads(r.stdout)
		toolargs=[v for n in NAMES for v in ('--'+n,str(getattr(a,n.replace('-','_')).resolve()))]
		init=call('init','--public-key',public,*toolargs,sign=True)
		ex=ROOT/'examples/inventory';bal=ex/'balance.robau';floor=ex/'nonnegative.robau';total=ex/'total.robau';reverse=ex/'total-reversed.robau'
		minimum=w/'minimum10.robau';minimum.write_text('# PURPOSE\nGiven a signed 64-bit integer X, return 10 if X is less than 10; otherwise return X.\n')
		unsupported=w/'unsupported.robau';unsupported.write_text('Return a useful total. Delete the file.\n')
		def run(src,rows,sign=False):return call('run',*src,'--inputs',json.dumps(rows),sign=sign)
		results={}
		results['cold']=run([bal,floor],[[12,5],[3,9],[2147483647,-2147483648]],True)
		results['warm']=run([bal,floor],[[12,5],[3,9],[-2147483648,2147483647]])
		results['sum']=run([total],[[12,5],[2147483647,2147483647]],True)
		results['equivalent']=run([reverse],[[12,5],[2147483647,2147483647]],True)
		results['changed']=run([bal,minimum],[[12,5],[3,9],[42,1]],True)
		results['reverted']=run([bal,floor],[[12,5],[3,9],[42,1]])
		assert [r['outputs'] for r in results.values()]==[[7,0,4294967295],[7,0,0],[17,4294967294],[17,4294967294],[10,10,41],[7,0,41]]
		assert [sum(x['native_compile_calls'] for x in r['steps']) for r in results.values()]==[2,0,1,0,1,0]
		for name in ('warm','reverted'):assert results[name]['solver_checks']==0 and results[name]['native_proof_records']==0
		assert results['equivalent']['steps'][0]['resolution']=='registry-reuse'
		assert results['sum']['steps'][0]['artifact_sha256']==results['equivalent']['steps'][0]['artifact_sha256']
		assert results['cold']['graph_integration_key']==results['reverted']['graph_integration_key']
		assert [x['manifest_id'] for x in results['cold']['steps']]==[x['manifest_id'] for x in results['reverted']['steps']]
		assert results['cold']['steps'][0]['manifest_id']==results['changed']['steps'][0]['manifest_id']
		compiled=call('compile',bal,floor);assert compiled['outputs'] is None and compiled['solver_checks']==0
		before=set(x.name for x in (ws/'artifacts').iterdir())
		negative={}
		negative['underspecified']=call('compile',unsupported,sign=True,fail='outside reviewed dialect')
		negative['abi']=call('compile',floor,bal,sign=True,fail='incompatible pipeline ABI')
		negative['range']=call('run',bal,'--inputs','[[2147483648,0]]',sign=True,fail='outside declared ABI domain')
		negative['null_batch']=call('run',bal,'--inputs','null',sign=True,fail='nonempty JSON input batch')
		# No new source signing authority on public-key-only path.
		new=w/'new.robau';new.write_text('# PURPOSE\nGiven a signed 64-bit integer X, return 19 if X is less than 19; otherwise return X.\n')
		negative['missing_signer']=call('compile',new,fail='explicit signing key')
		assert set(x.name for x in (ws/'artifacts').iterdir())==before
		# Test tampered receipt, binary and revoked selection; no silent fallback.
		step=results['cold']['steps'][0];receipt=ws/'selections'/step['source_key']/'receipt.json'
		raw=receipt.read_bytes();receipt.write_bytes(raw+b' ')
		try:negative['receipt_tamper']=call('compile',bal,sign=True,fail='returned non-zero')
		finally:receipt.write_bytes(raw)
		db=sqlite3.connect(ws/'registry.sqlite')
		try:
			manifest=json.loads(db.execute('SELECT manifest FROM typed WHERE id=?',(step['manifest_id'],)).fetchone()[0]);artifact=ws/'artifacts'/manifest['build_key']/'capability.so'
			raw=artifact.read_bytes();artifact.write_bytes(raw+b'X')
			try:negative['binary_tamper']=call('compile',bal,sign=True,fail='artifact integrity mismatch')
			finally:artifact.write_bytes(raw)
			with db:db.execute('INSERT INTO revoked VALUES (?)',(step['manifest_id'],))
			try:negative['revocation']=call('compile',bal,sign=True,fail='missing or revoked selection')
			finally:
				with db:db.execute('DELETE FROM revoked WHERE id=?',(step['manifest_id'],))
		finally:db.close()
		assert set(x.name for x in (ws/'artifacts').iterdir())==before
		private.unlink()
		assert run([bal,floor],[[9,4]])['outputs']==[5]
		for name,r in results.items():print(name,[x['resolution'] for x in r['steps']],r['outputs'],r['solver_checks'],r['elapsed_ms'],flush=True)
		a.out.write_text(json.dumps({'init':init,'runs':results,'compile_only':compiled,'negative_checks':negative,'public_key_only_after_key_deletion':True,'work':str(w),'private_key_deleted':True},indent=2)+'\n')
	finally:private.unlink(missing_ok=True)
if __name__=='__main__':main()
