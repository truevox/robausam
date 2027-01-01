"""One typed discovery interface over verified historical stores.

Separate trust roots are retained; no resigning or copying signatures between
schemas. Old importers remain authoritative for their own artifact formats.
"""
from .registry import Registry
from .typed_registry import TypedRegistry

class UnifiedRegistry:
	def __init__(self,legacy:Registry,*typed:TypedRegistry):self.legacy=legacy;self.typed=typed
	def search(self,contract,solver):
		found=[];rejected=[]
		for label,store,search in [('legacy',self.legacy,self.legacy.search_typed)]+[(f'typed-{i}',store,store.search) for i,store in enumerate(self.typed)]:
			hits,misses=search(contract,solver)
			for h in hits:
				m=h['manifest'];legacy=label=='legacy';found.append({'store':label,'id':m['id'] if legacy else h['id'],'name':m['description'] if legacy else m['name'],'artifact_sha256':m['artifact_sha256'],'artifact_path':str(store.cache/m['receipt_key']/m['artifact'] if legacy else store.cache/m['build_key']/'capability.so'),'symbol':m['symbol'] if legacy else 'robausam_call','compatibility':h['compatibility'] if legacy else h['proof']})
			for r in misses:rejected.append({'store':label,**r})
		return sorted(found,key=lambda x:(x['name'],x['id'])),rejected

	def validate_selection(self,label,ident):
		"""Revalidate current signature, revocation and artifact bytes without SMT.
		Callers must separately possess trusted compatibility evidence.
		"""
		import json,re
		from .registry import sha,canonical,derive
		if label=='legacy':
			s=self.legacy;table='capabilities'
		elif re.fullmatch(r'typed-[0-9]+',label) and int(label[6:])<len(self.typed):
			s=self.typed[int(label[6:])];table='typed'
		else:raise ValueError('unknown registry store')
		row=s.db.execute(f'SELECT manifest,signature FROM {table} WHERE id=? AND id NOT IN (SELECT id FROM revoked)',(ident,)).fetchone()
		if row is None:raise ValueError('missing or revoked selection')
		payload,sig=row
		if sha(payload)!=ident:raise ValueError('manifest identity mismatch')
		s._verify(payload,sig);m=json.loads(payload)
		if canonical(m)!=payload:raise ValueError('noncanonical manifest')
		if label=='legacy':
			if not re.fullmatch('[0-9a-f]{64}',m['receipt_key']) or derive(s.cache/m['receipt_key'])!=m:raise ValueError('legacy evidence mismatch')
			path=s.cache/m['receipt_key']/m['artifact'];symbol=m['symbol']
		else:
			s._validate(m);path=s.cache/m['build_key']/'capability.so';symbol='robausam_call'
		return {'store':label,'id':ident,'artifact_sha256':m['artifact_sha256'],'artifact_path':str(path),'symbol':symbol}
