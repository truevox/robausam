"""Experimental everyday compiler for the reviewed pure scalar dialect.

The workspace is locally trusted and operator-owned. No arbitrary source code,
network/model calls, or undeclared effects are accepted. The separate disk
monitor command supports a single explicitly granted read-only capability.
"""
import argparse
from dataclasses import asdict
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import secrets
from types import SimpleNamespace
from .ace_bridge import reviewed_source
from .bootstrap import shadow_plan
from .build_keys import Block
from .contracts import BOUNDS,Solver
from .native_planner import NativePlannerStore
from .native_proof import NativeProofStore
from .native_effects import NativeEffectsStore
from . import revocations
from .proof_shadow import ObligationShadow
from .registry import Registry,canonical,sha,file_sha,openssl
from .typed_registry import TypedRegistry
from .unified import UnifiedRegistry
from .source_cache import SourceCache,local_policy
from .source_build import build,invoke

TOOL_NAMES=('ape','lexicon','quod','rust','manifest','ape_image','ape_runtime')
SCHEMA='robausam-local-workspace-v2'

def validate_row(row,types):
	if not isinstance(row,(list,tuple)) or len(row)!=len(types):raise ValueError('wrong input arity')
	for x,t in zip(row,types):
		if t=='bool':
			if type(x) is not bool:raise ValueError('expected Boolean')
		elif t not in BOUNDS or type(x) is not int or not BOUNDS[t][0]<=x<=BOUNDS[t][1]:raise ValueError('input outside declared ABI domain')

def signer_matches(private,public):
	if private is None:raise ValueError('explicit signing key required')
	private=Path(private).resolve()
	if not private.is_file() or private.stat().st_mode&0o077:raise ValueError('signing key must be a private file (0600)')
	if openssl(['pkey','-in',private,'-pubout'])!=Path(public).read_bytes():raise ValueError('signing key does not match workspace trust root')
	return private

def tool_hashes(args):
	return {**{n:file_sha(getattr(args,n)) for n in TOOL_NAMES if n!='quod'},'quod':file_sha(args.quod/'quod'),'z3':file_sha(args.quod/'z3'),'bwrap':file_sha(Path(shutil.which('bwrap'))),'openssl':file_sha(Path(shutil.which('openssl')))}

def init(root,public,private,args):
	root=Path(root).absolute()
	if root.exists() or root.is_symlink():raise ValueError('workspace already exists')
	public=Path(public).resolve();private=signer_matches(private,public)
	if private.is_relative_to(root):raise ValueError('signer must be outside workspace')
	tools=SimpleNamespace(**{n:Path(getattr(args,n)).resolve() for n in TOOL_NAMES})
	root.parent.mkdir(parents=True,exist_ok=True)
	with tempfile.TemporaryDirectory(prefix='.robausam-init-',dir=root.parent) as t:
		p=Path(t);pub=p/'public.pem';pub.write_bytes(public.read_bytes())
		fingerprints=tool_hashes(tools)
		controls={}
		for name,cls in (('planner',NativePlannerStore),('proof',NativeProofStore),('effects',NativeEffectsStore)):
			s=cls(p/'controls',pub,tools.rust);r=s.build(private)['receipt'];controls[name]={'key':s.key,'artifact_sha256':r['artifact_sha256']}
		for n in ('artifacts','legacy','selections'):(p/n).mkdir(mode=0o700)
		legacy=Registry(p/'legacy.sqlite',p/'legacy',pub);typed=TypedRegistry(p/'registry.sqlite',p/'artifacts',pub);legacy.db.close();typed.db.close()
		workspace_id=secrets.token_hex(32);revocations.initialize(p,pub,private,workspace_id)
		config={'schema':SCHEMA,'workspace_id':workspace_id,'tools':{n:str(getattr(tools,n)) for n in TOOL_NAMES},'tool_hashes':fingerprints,'controls':controls,'public_sha256':file_sha(pub)}
		(p/'workspace.json').write_bytes(canonical(config));p.rename(root)
	return {'workspace':str(root),'native_controls':controls,'status':'initialized'}

class CountingSolver(Solver):
	def __init__(self,binary,proof):
		super().__init__(binary);self.calls=0;self.obligation_shadow=ObligationShadow(proof)
	def check(self,*args):
		self.calls+=1;return super().check(*args)

class Workspace:
	def __init__(self,root,private=None):
		self.root=Path(root).absolute();self.public=self.root/'public.pem'
		if self.root.is_symlink() or not self.root.is_dir() or self.root.stat().st_mode&0o077:raise ValueError('private initialized workspace required')
		config=json.loads((self.root/'workspace.json').read_bytes())
		if config['schema']!=SCHEMA or config['public_sha256']!=file_sha(self.public) or set(config['tools'])!=set(TOOL_NAMES):raise ValueError('workspace identity mismatch')
		self.workspace_id=config['workspace_id']
		self.args=SimpleNamespace(**{n:Path(v) for n,v in config['tools'].items()})
		if tool_hashes(self.args)!=config['tool_hashes']:raise ValueError('workspace toolchain changed; explicit new workspace required')
		self.private=None if private is None else signer_matches(private,self.public)
		self.planner=NativePlannerStore(self.root/'controls',self.public,self.args.rust)
		self.proof=NativeProofStore(self.root/'controls',self.public,self.args.rust)
		self.effects=NativeEffectsStore(self.root/'controls',self.public,self.args.rust)
		for n,s in (('planner',self.planner),('proof',self.proof),('effects',self.effects)):
			r=s.verify()
			if config['controls'][n]!={'key':s.key,'artifact_sha256':r['artifact_sha256']}:raise ValueError('workspace control identity changed')
		self.legacy=Registry(self.root/'legacy.sqlite',self.root/'legacy',self.public)
		self.typed=TypedRegistry(self.root/'registry.sqlite',self.root/'artifacts',self.public)
		self.registry=UnifiedRegistry(self.legacy,self.typed)
		self.policy=local_policy(self.registry,self.args.ape,self.args.lexicon,self.args.quod/'z3',self.args.manifest,context='everyday-cli-v1')
		self.policy.update(workspace_tool_hashes=config['tool_hashes'],native_controls=config['controls'],cli_sha256=file_sha(Path(__file__)),workspace_id=self.workspace_id)
		self.cache=SourceCache(self.root/'selections',self.registry,self.public,self.policy)
		self.solver=None
	def close(self):self.legacy.db.close();self.typed.db.close()
	def resolve(self,source):
		h=self.cache.lookup(source)
		if h is not None:return h,'exact-hit',0
		if self.private is None:raise ValueError('new source requires explicit signing key; no existing exact receipt')
		if self.solver is None:self.solver=CountingSolver(self.args.quod/'z3',self.proof)
		compile_calls=0
		def on_miss(source,solver,key):
			nonlocal compile_calls
			m=build(source,self.args,solver,self.root/'artifacts');compile_calls+=1
			self.typed.attest_trusted_build(m,key)
		h=self.cache.resolve(source,self.args.ape,self.args.lexicon,self.solver,self.private,build_on_miss=on_miss)
		return h,h['resolution'],compile_calls
	def program(self,sources,inputs=None):
		start=time.monotonic()
		if not 1<=len(sources)<=32:raise ValueError('program requires 1..32 source blocks')
		lowered=[reviewed_source(s) for s in sources]
		for prev,nxt in zip(lowered,lowered[1:]):
			if prev.contract.outputs!=nxt.contract.inputs:raise ValueError('incompatible pipeline ABI; no implicit conversions')
		if inputs is not None:
			if not isinstance(inputs,list) or not 1<=len(inputs)<=256:raise ValueError('input batch must contain 1..256 rows')
			for row in inputs:validate_row(row,lowered[0].contract.inputs)
		# Native planner calculates exact graph identities, including explicit ordered wiring.
		blocks=[Block('step'+str(i),{'source_sha256':sha(s.encode())},asdict(l.contract),('step'+str(i-1),) if i else (),tests={'reviewed_scalar_oracle':'v1'}) for i,(s,l) in enumerate(zip(sources,lowered))]
		keys,plan=shadow_plan(self.planner,blocks,toolchain=self.policy,verification_policy='reviewed-source-v1',integration_tests='explicit-sequential-abi-v1')
		rows=[];resolved=[];before=self.solver.calls if self.solver else 0;records=self.solver.obligation_shadow.records if self.solver else 0
		for i,s in enumerate(sources):
			h,mode,calls=self.resolve(s);resolved.append(h);sel=h['selection'];rows.append({'step':i,'name':lowered[i].name,'resolution':mode,'source_key':h['key'],'manifest_id':sel['id'],'artifact_sha256':sel['artifact_sha256'],'graph_build_key':keys['step'+str(i)].build,'native_compile_calls':calls})
		outputs=None
		if inputs is not None:
			current=inputs
			for h in resolved:
				# Revalidate revocation and integrity immediately before snapshot.
				sel=h['selection'];checked=self.registry.validate_selection(sel['store'],sel['id'])
				if checked!=sel:raise ValueError('selection changed before execution')
				raw=Path(sel['artifact_path']).read_bytes()
				if sha(raw)!=sel['artifact_sha256']:raise ValueError('artifact snapshot hash mismatch')
				with tempfile.TemporaryDirectory(prefix='robausam-call-') as t:
					p=Path(t)/'capability.so';p.write_bytes(raw)
					outputs=invoke(p,sel['symbol'],h['contract'],current)
				if len(outputs)!=len(current):raise ValueError('unexpected output count')
				for v in outputs:validate_row([v],h['contract'].outputs)
				current=[[v] for v in outputs]
		return {'steps':rows,'outputs':outputs,'planner':plan,'graph_integration_key':keys['step'+str(len(sources)-1)].integration,'solver_checks':(self.solver.calls if self.solver else 0)-before,'native_proof_records':(self.solver.obligation_shadow.records if self.solver else 0)-records,'llm_calls':0,'elapsed_ms':round((time.monotonic()-start)*1000,2)}

def read_source(path):
	b=Path(path).read_bytes()
	if len(b)>16384:raise ValueError('source size limit')
	return b.decode('utf-8')

def main(argv=None):
	p=argparse.ArgumentParser(prog='robausam');p.add_argument('--workspace',type=Path,required=True);p.add_argument('--signing-key',type=Path)
	s=p.add_subparsers(dest='command',required=True)
	i=s.add_parser('init');i.add_argument('--public-key',type=Path,required=True)
	for n in TOOL_NAMES:i.add_argument('--'+n.replace('_','-'),type=Path,required=True)
	for command in ('compile','run'):
		c=s.add_parser(command);c.add_argument('source',type=Path,nargs='+',help='ordered source blocks; no implicit conversions')
		if command=='run':c.add_argument('--inputs',required=True,help='JSON array of input rows')
	m=s.add_parser('monitor');m.add_argument('source',type=Path);m.add_argument('--grant',required=True,help='RESOURCE=/absolute/directory (read-only filesystem statistics)')
	r=s.add_parser('revoke-monitor');r.add_argument('source',type=Path)
	c=s.add_parser('batch');c.add_argument('source',type=Path,nargs='+');c.add_argument('--inputs',required=True,help='JSON array of typed records')
	a=p.parse_args(argv)
	try:
		if a.command=='init':result=init(a.workspace,a.public_key,a.signing_key,a)
		elif a.command=='batch':
			from .collections import lower,strict_json,run
			sources=[read_source(p) for p in a.source];inputs=strict_json(a.inputs)
			for source in sources:lower(source)
			w=Workspace(a.workspace,a.signing_key)
			try:result=run(w,sources,inputs)
			finally:w.close()
		elif a.command=='revoke-monitor':
			from .disk_monitor import canonical_source
			source=canonical_source(read_source(a.source))
			w=Workspace(a.workspace,a.signing_key)
			try:result=revocations.revoke(w,sha(source.encode()))
			finally:w.close()
		elif a.command=='monitor':
			from .disk_monitor import lower,grant_for,monitor
			source=read_source(a.source);grant_for(lower(source),a.grant)
			w=Workspace(a.workspace,a.signing_key)
			try:result=monitor(w,source,a.grant)
			finally:w.close()
		else:
			sources=[read_source(p) for p in a.source];inputs=json.loads(a.inputs) if a.command=='run' else None
			if a.command=='run' and inputs is None:raise ValueError('run requires a nonempty JSON input batch')
			# Validate source before opening/compiling workspace artifacts.
			for src in sources:reviewed_source(src)
			w=Workspace(a.workspace,a.signing_key)
			try:result=w.program(sources,inputs)
			finally:w.close()
		print(json.dumps(result,indent=2));return 0
	except (ValueError,KeyError,TypeError,OSError,subprocess.SubprocessError) as e:
		print('robausam: '+str(e),file=sys.stderr);return 2
if __name__=='__main__':raise SystemExit(main())
