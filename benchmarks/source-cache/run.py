#!/usr/bin/env python3
"""Cache signed source-to-artifact selections; measure actual parser/solver calls."""
import argparse,json,shutil,subprocess,sys,tempfile,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from src.robausam.registry import Registry,file_sha
from src.robausam.typed_registry import TypedRegistry
from src.robausam.unified import UnifiedRegistry
from src.robausam.contracts import Solver
from src.robausam.source_cache import SourceCache,local_policy
from src.robausam.source_build import invoke
import src.robausam.source_cache as module

def main():
	p=argparse.ArgumentParser()
	for n in ('ape','lexicon','z3','manifest','legacy-cache','typed-root','unified-root','out'):p.add_argument('--'+n,type=Path,required=True)
	a=p.parse_args();u=a.unified_root
	with tempfile.TemporaryDirectory(prefix='robausam-selection-') as t:
		root=Path(t);priv=root/'private.pem';pub=root/'public.pem';subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',priv],check=True,capture_output=True);priv.chmod(0o600);subprocess.run(['openssl','pkey','-in',priv,'-pubout','-out',pub],check=True,capture_output=True)
		# Copy registry indexes, not their large binaries; no production mutations.
		for src,name in ((u/'legacy.sqlite','legacy'),(a.typed_root/'registry.sqlite','typed'),(u/'source.sqlite','source')):shutil.copyfile(src,root/(name+'.sqlite'))
		legacy=Registry(root/'legacy.sqlite',a.legacy_cache,u/'legacy.public.pem');typed=TypedRegistry(root/'typed.sqlite',a.typed_root/'cache',a.typed_root/'public.pem');new=TypedRegistry(root/'source.sqlite',u/'cache',u/'source.public.pem');reg=UnifiedRegistry(legacy,typed,new);solver=Solver(a.z3);policy=local_policy(reg,a.ape,a.lexicon,a.z3,a.manifest);c=SourceCache(root/'cache',reg,pub,policy)
		counts={'ape':0,'solver':0};original=module.validate_ace;check=solver.check
		def ape_count(*args,**kw):counts['ape']+=1;return original(*args,**kw)
		def solve_count(*args,**kw):counts['solver']+=1;return check(*args,**kw)
		module.validate_ace=ape_count;solver.check=solve_count
		source='Given two signed 32-bit integers X and Y, return the difference of Y and X as a signed 64-bit integer. Perform no external action.'
		other='# PURPOSE\nGiven a signed 64-bit integer X, return 15 if X is less than 15; otherwise return X.\n'
		rows=[]
		for text,xs,expected,state in [(source,[(7,2)],[-5],'miss'),(source,[(-12,5)],[17],'hit'),(other,[(-7,)],[15],'miss'),(other,[(42,)],[42],'hit'),(source,[(1,1)],[0],'hit')]:
			counts.update(ape=0,solver=0);start=time.monotonic();h=c.resolve(text,a.ape,a.lexicon,solver,priv);assert h['cache']==state;sel=h['selection'];assert file_sha(Path(sel['artifact_path']))==sel['artifact_sha256'];ys=invoke(Path(sel['artifact_path']),sel['symbol'],h['contract'],xs);assert ys==expected
			if state=='hit':assert counts=={'ape':0,'solver':0}
			rows.append({'state':state,'key':h['key'],'calls':{**counts,'llm':0,'compiler':0},'output':ys,'elapsed_ms':round((time.monotonic()-start)*1000,2),'artifact_sha256':sel['artifact_sha256']})
		# Re-open with public key only. No solver/APE calls needed for lookup.
		priv.unlink();read=SourceCache(root/'cache',reg,pub,policy);assert read.lookup(source)['cache']=='hit';assert SourceCache(root/'cache',reg,pub,{**policy,'context':'changed'}).lookup(source) is None
		entry=root/'cache'/c.key(source);receipt=entry/'receipt.json';payload=receipt.read_bytes();r=json.loads(payload);r['source']='tampered';receipt.write_text(json.dumps(r))
		try:read.lookup(source)
		except (ValueError,subprocess.SubprocessError):pass
		else:raise AssertionError('tampered receipt accepted')
		receipt.write_bytes(payload);sel=read.lookup(source)['selection'];store=reg.typed[int(sel['store'][6:])] if sel['store'].startswith('typed-') else reg.legacy
		with store.db:store.db.execute('INSERT INTO revoked VALUES (?)',(sel['id'],))
		try:read.lookup(source)
		except ValueError:pass
		else:raise AssertionError('revoked selection accepted')
		result={'runs':rows,'tampered_receipt':'rejected','revocation':'rejected','changed_policy':'miss','public_key_only':'hit','limitations':'trusted local cache; no rollback resistance or immutable handoff'};a.out.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result,indent=2))
if __name__=='__main__':main()
