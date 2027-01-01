"""Opt-in generated obligation plans, checked against the reference before Z3."""
from .bootstrap import BootstrapStore

class ObligationShadow:
	def __init__(self,store):
		if store.identity['component']!='proof':raise ValueError('proof component required')
		self.store=store;self.calls=0;self.records=0

	def check(self,i,o,di,do,rp,rq,cp,cq,reference):
		h=self.store.h;request=h.pack(i,o,di,do,rp,rq,cp,cq)
		out,receipt=self.store.execute([request]);expected=[h.encode(reference)]
		if out!=expected:raise ValueError('generated proof obligations disagree with trusted reference')
		self.calls+=1;self.records+=len(out[0])
		return h.decode(out[0]),{'mode':'generated-shadow','receipt_key':receipt['key'],'artifact_sha256':receipt['artifact_sha256'],'matched_reference':True}
