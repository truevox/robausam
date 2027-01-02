"""Signed, locally trusted generation handoff; no automatic promotion.

The operator chooses store and receipt paths. A signed manifest binds the
actual control artifacts used to plan a successor and the verified outputs.
The manifest is not a rollback-proof trust root or a remote attestation.
"""
import json
from pathlib import Path
import os
import tempfile
from .bootstrap import BootstrapStore
from .mixed_graph import ORDER,DEPS,stores_at
from .native_proof import DEFAULT_RUST
from .registry import canonical,sha,file_sha,openssl,safe_file

SCHEMA='robausam-generation-v1'
CONTROL=('planner','effects','coordinator')

def _parent_link(run,parent):
	if parent is not None:
		for n in CONTROL:
			c=run['control_receipts'][n];p=parent['run']['components'][n]
			if c!={'key':p['receipt_key'],'artifact_sha256':p['artifact_sha256']}:raise ValueError('successor did not use parent control artifact: '+n)

def publish(path,run,stores,public_key,private_key,*,parent=None):
	"""Sign only after actual component receipts and parent link agree."""
	_parent_link(run,parent)
	for n in ORDER:
		r=stores[n].verify();c=run['components'][n]
		if r['effect_authorization'] is None or r['key']!=c['receipt_key'] or sha(canonical(r))!=c['receipt_sha256'] or r['artifact_sha256']!=c['artifact_sha256']:raise ValueError('generation component evidence mismatch')
	manifest={'schema':SCHEMA,'generation':1 if parent is None else parent['generation']+1,'parent_sha256':None if parent is None else sha(canonical(parent)),'trust_root_sha256':sha(Path(public_key).read_bytes()),'handoff_adapter_sha256':file_sha(Path(__file__)),'run':run}
	path=Path(path).absolute()
	if path.exists() or path.is_symlink():raise ValueError('generation already exists')
	path.parent.mkdir(parents=True,exist_ok=True)
	with tempfile.TemporaryDirectory(prefix='.generation-',dir=path.parent) as t:
		d=Path(t);payload=canonical(manifest);(d/'manifest.json').write_bytes(payload)
		sig=openssl(['pkeyutl','-sign','-rawin','-inkey',Path(private_key).absolute(),'-in',d/'manifest.json'])
		stores['planner']._signature(payload,sig);(d/'signature').write_bytes(sig);d.rename(path)
	return manifest

def load(path,store_root,public_key,*,rust=DEFAULT_RUST,parent=None):
	"""Verify signed handoff and reopen exact component artifacts public-key-only."""
	path=Path(path).absolute()
	if path.is_symlink() or not path.is_dir() or set(x.name for x in path.iterdir())!={'manifest.json','signature'}:raise ValueError('invalid generation directory')
	payload=safe_file(path,'manifest.json').read_bytes();sig=safe_file(path,'signature').read_bytes()
	verifier=BootstrapStore(store_root,public_key,'planner');verifier._signature(payload,sig)
	m=json.loads(payload)
	if canonical(m)!=payload or set(m)!={'schema','generation','parent_sha256','trust_root_sha256','handoff_adapter_sha256','run'} or m['schema']!=SCHEMA or m['trust_root_sha256']!=sha(Path(public_key).read_bytes()) or m['handoff_adapter_sha256']!=file_sha(Path(__file__)):raise ValueError('generation identity mismatch')
	if parent is None:
		if m['generation']!=1 or m['parent_sha256'] is not None:raise ValueError('explicit parent required')
	elif m['generation']!=parent['generation']+1 or m['parent_sha256']!=sha(canonical(parent)):raise ValueError('wrong generation parent')
	run=m['run'];_parent_link(run,parent)
	if set(run['components'])!=set(ORDER) or set(run['keys'])!=set(ORDER):raise ValueError('generation component set mismatch')
	if type(run['native_coordinator']) is not bool or type(run.get('native_effects',False)) is not bool or type(run.get('native_planner',False)) is not bool:raise ValueError('bad target mode')
	stores=stores_at(store_root,public_key,rust,run['variant'],run['native_coordinator'],run.get('native_effects',False),run.get('native_planner',False))
	from . import mixed_graph
	for n,s in stores.items():
		k=run['keys'][n];c=run['components'][n]
		s.identity.update(graph_build_key=k['build'],graph_integration_key=k['integration'],graph_dependencies={d:run['keys'][d]['build'] for d in DEPS[n]},mixed_host_sha256=file_sha(Path(mixed_graph.__file__)))
		s.key=sha(canonical(s.identity));s.entry=s.store/s.key
		if s.key!=c['receipt_key']:raise ValueError('generation component identity differs from current local source/toolchain')
		r=s.verify()
		if r['effect_authorization'] is None or r['effect_authorization']['component_build_key']!=k['build'] or sha(canonical(r))!=c['receipt_sha256'] or r['artifact_sha256']!=c['artifact_sha256']:raise ValueError('generation artifact evidence mismatch')
	return m,stores

def controls(stores):
	return {n:stores[n] for n in CONTROL}
