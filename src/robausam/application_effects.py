"""Typed application effect authorization, independently checked in Rust.

The host attests verified receipt and revocation evidence; this pure planner
does not authenticate a filesystem, signature, or path by itself.
"""
import re
from .registry import canonical,sha

CAP='filesystem.statvfs.read-v1'
SCHEMA='robausam-application-effect-request-v1'
RESULT='robausam-application-effect-plan-v1'
RESOURCE=re.compile(r'[a-z][a-z0-9_-]{0,31}\Z')
HASH=re.compile(r'[0-9a-f]{64}\Z')
IDENTITY=('source_sha256','receipt_key','artifact_sha256')

def is_hash(x):return isinstance(x,str) and HASH.fullmatch(x) is not None
def exact(x,fields):return isinstance(x,dict) and set(x)==set(fields)

def authorize_application(r):
	if not exact(r,('schema','declaration','grant','verified','revocations')) or r['schema']!=SCHEMA:raise ValueError('application request schema')
	d,g,v,l=(r[k] for k in ('declaration','grant','verified','revocations'))
	if not exact(d,('capability','resource','source_sha256')) or d['capability']!=CAP or not isinstance(d['resource'],str) or not RESOURCE.fullmatch(d['resource']) or not is_hash(d['source_sha256']):raise ValueError('application declaration')
	if not exact(g,('capability','resource','path_sha256',*IDENTITY)) or g['capability']!=d['capability'] or g['resource']!=d['resource'] or not all(is_hash(g[k]) for k in ('path_sha256',*IDENTITY)):raise ValueError('application grant')
	if not exact(v,IDENTITY) or any(v[k]!=g[k] for k in IDENTITY) or v['source_sha256']!=d['source_sha256']:raise ValueError('application evidence mismatch')
	if not exact(l,('ledger_sha256','revoked_sources')) or not is_hash(l['ledger_sha256']):raise ValueError('application revocation evidence')
	sources=l['revoked_sources']
	if not isinstance(sources,list) or len(sources)>1024 or not all(is_hash(x) for x in sources) or sources!=sorted(set(sources)) or d['source_sha256'] in sources:raise ValueError('revoked or malformed source list')
	return {'schema':RESULT,'effects':[{'sequence':0,'kind':CAP,'resource':d['resource'],'path_sha256':g['path_sha256'],**v,'ledger_sha256':l['ledger_sha256']}]}

def request(declaration,grant,verified,ledger):
	return {'schema':SCHEMA,'declaration':declaration,'grant':grant,'verified':verified,'revocations':{'ledger_sha256':sha(canonical(ledger)),'revoked_sources':ledger['revoked_sources']}}

def shadow_authorize(store,r):
	try:expected={'ok':True,'value':authorize_application(r)}
	except (ValueError,KeyError,TypeError):expected={'ok':False}
	got,receipt=store.execute([{'op':'authorize-application','request':r}])
	if got!=[expected]:raise ValueError('native application authorization disagrees with reference')
	if not expected['ok']:raise ValueError('application effect denied')
	return got[0]['value'],{'receipt_key':receipt['key'],'artifact_sha256':receipt['artifact_sha256'],'matched_reference':True}
