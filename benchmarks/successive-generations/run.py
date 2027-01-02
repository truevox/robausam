"""Actual successor-driven native compiler graph generations."""
import argparse,json,subprocess,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from src.robausam.mixed_graph import recovery,build_graph,ORDER
from src.robausam.generations import publish,load,controls
from src.robausam.native_proof import DEFAULT_RUST
from src.robausam.contracts import Contract,Solver,compatibility
from src.robausam.proof_shadow import ObligationShadow
from src.robausam.registry import canonical,sha

def main():
	p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--z3',required=True);p.add_argument('--native-effects',action='store_true');p.add_argument('--native-planner',action='store_true');a=p.parse_args()
	w=a.work;w.mkdir(mode=0o700);priv=w/'private.pem';pub=w/'public.pem'
	try:
		subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',priv],check=True,capture_output=True);priv.chmod(0o600)
		subprocess.run(['openssl','pkey','-in',priv,'-pubout','-out',pub],check=True,capture_output=True)
		engines,recovery_counts=recovery(w/'recovery',pub,priv,native_coordinator=True,native_effects=a.native_effects,native_planner=a.native_planner)
		rows={};manifests={};last=None
		for label,root,variant,key,misses in [('g1',w/'graph1','original',priv,set(ORDER)),('g2',w/'graph2','original',priv,set(ORDER)),('g3-warm',w/'graph2','original',None,set()),('g4-change',w/'graph2','alternate',priv,{'proof','effects','coordinator'}),('g5-revert',w/'graph2','original',None,set())]:
			r,stores=build_graph(root,pub,key,engines,variant=variant,native_coordinator=True,native_effects=a.native_effects,native_planner=a.native_planner)
			assert {n for n,c in r['components'].items() if c['cache']=='miss'}==misses
			for n,c in r['components'].items():assert c['compile_calls']==c['test_batches']==(2 if n in misses else 0)
			assert all(r['components'][n]['target']=='rust-native-linux-x86_64' for n in (('proof','coordinator')+('effects',)*a.native_effects+('planner',)*a.native_planner))
			solver=Solver(a.z3);solver.obligation_shadow=ObligationShadow(stores['proof']);c=Contract(('i64',),('i64',),post=('=','y0','x0'))
			assert compatibility(c,c,solver)['status']=='compatible'
			r['live_z3']={'status':'compatible','generated_records':solver.obligation_shadow.records}
			m=publish(w/label,r,stores,pub,priv,parent=last)
			# Reopen from signed manifests and immutable exact receipt keys; not
			# the in-memory stores returned by the build itself.
			verified,reopened=load(w/label,root,pub,parent=last);assert verified==m
			engines=controls(reopened);last=m;rows[label]=r;manifests[label]=m
			print(label,{n:(c['cache'],c['compile_calls']) for n,c in r['components'].items()},r['elapsed_ms'],flush=True)
		for n in ORDER:
			assert rows['g1']['keys'][n]==rows['g2']['keys'][n]==rows['g3-warm']['keys'][n]==rows['g5-revert']['keys'][n]
			assert rows['g1']['components'][n]['artifact_sha256']==rows['g2']['components'][n]['artifact_sha256']
			assert rows['g2']['components'][n]['receipt_sha256']==rows['g3-warm']['components'][n]['receipt_sha256']==rows['g5-revert']['components'][n]['receipt_sha256']
		assert rows['g4-change']['keys']['planner']==rows['g2']['keys']['planner']
		assert rows['g4-change']['components']['proof']['artifact_sha256']!=rows['g2']['components']['proof']['artifact_sha256']
		try:load(w/'g2',w/'graph2',pub,parent=manifests['g3-warm'])
		except ValueError:pass
		else:raise AssertionError('wrong parent accepted')
		# Corrupt the actual selected control artifact; no target creation.
		control=engines['coordinator'];path=control.entry/control.artifact_name;data=path.read_bytes();path.chmod(0o600);path.write_bytes(data+b'X')
		try:
			try:build_graph(w/'denied',pub,priv,engines,native_coordinator=True,native_effects=a.native_effects,native_planner=a.native_planner)
			except ValueError:assert not (w/'denied').exists()
			else:raise AssertionError('tampered control accepted')
		finally:path.write_bytes(data);path.chmod(0o500)
		try:build_graph(w/'denied-grant',pub,priv,engines,native_coordinator=True,native_effects=a.native_effects,native_planner=a.native_planner,deny_native=True)
		except ValueError:assert not (w/'denied-grant').exists()
		else:raise AssertionError('missing native grant accepted')
		priv.unlink()
		# The complete chain is reopenable using only the public key.
		last=None
		for label,root in [('g1',w/'graph1'),('g2',w/'graph2'),('g3-warm',w/'graph2'),('g4-change',w/'graph2'),('g5-revert',w/'graph2')]:
			last,_=load(w/label,root,pub,parent=last)
		result={'recovery_cache':recovery_counts,'runs':rows,'generation_manifest_hashes':{n:sha(canonical(m)) for n,m in manifests.items()},'generation_signatures':{n:(w/n/'signature').read_bytes().hex() for n in manifests},'public_key':pub.read_text(),'private_key_deleted':True,'checks':{'parent_control_receipts_exact':True,'wrong_parent_rejected':True,'native_grant_denied_before_target_write':True,'tampered_control_rejected_before_target_write':True,'public_key_only_chain_reopen':True,'g1_g2_byte_identical':True,'warm_and_revert_no_compile':True},'work':str(w)}
		a.out.write_text(json.dumps(result,indent=2)+'\n')
	finally:priv.unlink(missing_ok=True)
if __name__=='__main__':main()
