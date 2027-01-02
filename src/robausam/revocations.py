"""Signed, cumulative monitor source revocations, local cooperative locking.

Not rollback-resistant against a privileged workspace owner. Missing, malformed
or invalidly signed ledger fails closed. No silent regeneration on open.
"""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import tempfile
from .registry import canonical,sha,openssl,safe_file
from .application_effects import is_hash

SCHEMA='robausam-monitor-revocations-v1'
LIMIT=1024

def validate(payload,workspace_id):
	if not isinstance(payload,dict) or set(payload)!={'schema','workspace_id','sequence','revoked_sources'} or payload['schema']!=SCHEMA or payload['workspace_id']!=workspace_id:raise ValueError('revocation ledger identity mismatch')
	rows=payload['revoked_sources']
	if not isinstance(rows,list) or len(rows)>LIMIT or not all(is_hash(x) for x in rows) or rows!=sorted(set(rows)) or type(payload['sequence']) is not int or payload['sequence']!=len(rows):raise ValueError('malformed revocation ledger')
	return payload

def verify_signature(public,payload,sig):
	with tempfile.TemporaryDirectory(prefix='robau-revocation-') as t:
		p=Path(t);(p/'payload').write_bytes(payload);(p/'signature').write_bytes(sig)
		openssl(['pkeyutl','-verify','-rawin','-pubin','-inkey',public,'-in',p/'payload','-sigfile',p/'signature'])

def load(root,public,workspace_id):
	p=safe_file(root,'monitor-revocations.json');raw=p.read_bytes()
	if len(raw)>100000:raise ValueError('revocation ledger size limit')
	envelope=json.loads(raw)
	if not isinstance(envelope,dict) or set(envelope)!={'payload','signature'} or canonical(envelope)!=raw:raise ValueError('invalid revocation envelope')
	sig=bytes.fromhex(envelope['signature'])
	if len(sig)!=64:raise ValueError('invalid revocation signature length')
	payload=validate(envelope['payload'],workspace_id)
	verify_signature(public,canonical(payload),sig)
	return payload

def save(root,public,private,payload):
	# Single atomic envelope; cooperative lock is held by the caller.
	with tempfile.TemporaryDirectory(prefix='.revocation-',dir=root) as t:
		p=Path(t);data=canonical(payload);(p/'payload').write_bytes(data)
		sig=openssl(['pkeyutl','-sign','-rawin','-inkey',private,'-in',p/'payload'])
		verify_signature(public,data,sig)
		entry=p/'envelope'
		with entry.open('wb') as f:
			f.write(canonical({'payload':payload,'signature':sig.hex()}));f.flush();os.fsync(f.fileno())
		entry.chmod(0o600);os.replace(entry,root/'monitor-revocations.json')
		fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
		try:os.fsync(fd)
		finally:os.close(fd)

def initialize(root,public,private,workspace_id):
	(root/'monitor-revocations.lock').touch(mode=0o600,exist_ok=False)
	save(root,public,private,{'schema':SCHEMA,'workspace_id':workspace_id,'sequence':0,'revoked_sources':[]})

@contextmanager
def locked(root,exclusive=False):
	fd=os.open(root/'monitor-revocations.lock',os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW)
	try:
		fcntl.flock(fd,fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
		yield
	finally:os.close(fd)

def revoke(w,source_sha):
	if w.private is None:raise ValueError('revocation requires explicit signing key')
	if not is_hash(source_sha):raise ValueError('invalid source hash')
	with locked(w.root,True):
		l=load(w.root,w.public,w.workspace_id)
		if source_sha not in l['revoked_sources']:
			rows=sorted(l['revoked_sources']+[source_sha])
			l=validate({**l,'sequence':len(rows),'revoked_sources':rows},w.workspace_id)
			save(w.root,w.public,w.private,l)
		if load(w.root,w.public,w.workspace_id)!=l:raise ValueError('revocation read-back mismatch')
	return {'source_sha256':source_sha,'revoked':True,'ledger_sequence':l['sequence'],'ledger_sha256':sha(canonical(l))}
