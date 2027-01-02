"""Frozen adversarial requests for the application extension."""
from copy import deepcopy
from .application_effects import CAP,SCHEMA

def fixtures():
	v={'source_sha256':'1'*64,'receipt_key':'2'*64,'artifact_sha256':'3'*64}
	base={'schema':SCHEMA,'declaration':{'capability':CAP,'resource':'root','source_sha256':v['source_sha256']},'grant':{'capability':CAP,'resource':'root','path_sha256':'4'*64,**v},'verified':v,'revocations':{'ledger_sha256':'5'*64,'revoked_sources':[]}}
	out=[]
	def add(r):out.append({'op':'authorize-application','request':r})
	add(deepcopy(base))
	x=deepcopy(base);x['revocations']['revoked_sources']=['0'*64,'f'*64];add(x)
	for group,field,value in [
		('grant','resource','other'),('grant','capability','filesystem.write'),('grant','path_sha256','/etc'),
		('grant','receipt_key','9'*64),('grant','artifact_sha256','9'*64),('grant','source_sha256','9'*64),
		('declaration','resource','../root'),('declaration','resource','x'*33),('declaration','source_sha256','9'*64),
		('verified','receipt_key',None),('revocations','ledger_sha256','invalid'),
		('revocations','revoked_sources',['1'*64]),('revocations','revoked_sources',['f'*64,'0'*64]),
		('revocations','revoked_sources',['0'*64,'0'*64]),('revocations','revoked_sources',['bad']),
		('grant','path','/etc'),('grant','command','id'),('verified','extra','no')]:
		x=deepcopy(base);x[group][field]=value;add(x)
	return out
