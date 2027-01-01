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
