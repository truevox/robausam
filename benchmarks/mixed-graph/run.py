"""Real incremental mixed-graph experiment, with recovery work separate."""
import argparse,json,subprocess,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from src.robausam.mixed_graph import build_graph,recovery,ORDER
from src.robausam.native_proof import DEFAULT_RUST
from src.robausam.contracts import Contract,Solver,compatibility
from src.robausam.proof_shadow import ObligationShadow

def main():
	p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);p.add_argument('--work',type=Path,required=True);p.add_argument('--z3',required=True);a=p.parse_args()
	w=a.work;w.mkdir(mode=0o700);priv=w/'private.pem';pub=w/'public.pem'
	try:
		subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',priv],check=True,capture_output=True);priv.chmod(0o600)
		subprocess.run(['openssl','pkey','-in',priv,'-pubout','-out',pub],check=True,capture_output=True)
		engines,recovery_counts=recovery(w/'recovery',pub,priv)
		runs={};all_stores={}
		for label,variant,key in [('cold','original',priv),('warm','original',None),('changed','alternate',priv),('reverted','original',None)]:
			r,stores=build_graph(w/'graph',pub,key,engines,variant=variant);runs[label]=r;all_stores[label]=stores
			solver=Solver(a.z3);solver.obligation_shadow=ObligationShadow(stores['proof']);c=Contract(('i64',),('i64',),post=('=','y0','x0'));assert compatibility(c,c,solver)['status']=='compatible'
			r['live_z3']={'status':'compatible','generated_records':solver.obligation_shadow.records}
			print(label,{n:(x['cache'],x['compile_calls']) for n,x in r['components'].items()},r['elapsed_ms'],flush=True)
		for label,expected in [('cold',set(ORDER)),('warm',set()),('changed',{'proof','effects','coordinator'}),('reverted',set())]:
			assert {n for n,x in runs[label]['components'].items() if x['cache']=='miss'}==expected
			assert all(x['compile_calls']==(2 if n in expected else 0) and x['test_batches']==(2 if n in expected else 0) for n,x in runs[label]['components'].items())
		assert runs['cold']['components']['proof']['artifact_sha256']!=runs['changed']['components']['proof']['artifact_sha256']
		for n in ORDER:
			assert runs['cold']['components'][n]['receipt_sha256']==runs['reverted']['components'][n]['receipt_sha256']
		assert runs['cold']['keys']['planner']==runs['changed']['keys']['planner']
		# Denial occurs before any target entry is written.
		try:build_graph(w/'denied',pub,priv,engines,deny_native=True)
		except ValueError:assert not (w/'denied').exists()
		else:raise AssertionError('native denial accepted')
		s=all_stores['changed']['proof'];artifact=s.entry/s.artifact_name;raw=artifact.read_bytes();artifact.chmod(0o600);artifact.write_bytes(raw+b'X')
		try:
			try:build_graph(w/'graph',pub,None,engines,variant='alternate')
			except ValueError:pass
			else:raise AssertionError('tamper accepted')
		finally:artifact.write_bytes(raw);artifact.chmod(0o500)
		result={'recovery_cache':recovery_counts,'runs':runs,'negative_checks':{'missing_native_grant':'rejected before target write','tampered_native_cache':'rejected, not rebuilt'},'public_key':pub.read_text(),'private_key':'deleted in finally','limitations':'Explicit experimental alternate Rust proposal; no automatic unrestricted English-to-Rust translation. Coupled dependency policy rebuilds downstream even if their output bytes are unchanged. Trusted stage zero executes effects; recovery plane stays separate.'}
		a.out.write_text(json.dumps(result,indent=2)+'\n')
	finally:priv.unlink(missing_ok=True)
if __name__=='__main__':main()
