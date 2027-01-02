"""Frontier-authored proposal: pure, typed bootstrap effect-plan authorization."""
import hashlib
import json
import re
import sys

H=re.compile(r'[0-9a-f]{64}\Z')
N=re.compile(r'[a-z][a-z0-9_-]{0,63}\Z')
A=re.compile(r'[A-Za-z0-9_.-]{1,80}\Z')
SCHEMA='robausam-effect-request-v1'
PLAN='robausam-build-actions-v1'
RESULT='robausam-effect-plan-v1'
KINDS={'cache.read':{'kind','component','profile'},'compiler.invoke':{'kind','component','builder'},'sandbox.execute':{'kind','component','suite','sandbox'},'artifact.publish':{'kind','component','receipt_schema'}}

def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def digest(x):return hashlib.sha256(x).hexdigest()
def valid_hash(x):return isinstance(x,str) and H.fullmatch(x) is not None
def valid_name(x):return isinstance(x,str) and N.fullmatch(x) is not None

def parse_policy(value,schema):
	if not isinstance(value,dict) or value.get('schema')!=schema or set(value)!={'schema','components'} or not isinstance(value['components'],list) or len(value['components'])>256:raise ValueError('bad policy')
	result={}
	for row in value['components']:
		if not isinstance(row,dict) or set(row)-{'component','capabilities','source_sha256','bootstrap_receipt_key'} or not {'component','capabilities'}<=set(row):raise ValueError('bad policy row')
		name=row['component'];caps=row['capabilities']
		if not valid_name(name) or name in result or not isinstance(caps,list) or len(caps)>16:raise ValueError('duplicate or malformed policy row')
		if 'source_sha256' in row and not valid_hash(row['source_sha256']):raise ValueError('bad source hash')
		if 'bootstrap_receipt_key' in row and not valid_hash(row['bootstrap_receipt_key']):raise ValueError('bad receipt key')
		encoded=[]
		for c in caps:
			if not isinstance(c,dict) or not isinstance(c.get('kind'),str) or c['kind'] not in KINDS or set(c)!=KINDS[c['kind']] or c['component']!=name:raise ValueError('bad capability')
			if c['kind']=='cache.read' and (not isinstance(c['profile'],str) or c['profile']!='signed-bootstrap-cache-v1'):raise ValueError('cache profile denied')
			if c['kind']=='compiler.invoke' and (not isinstance(c['builder'],str) or c['builder'] not in ('python-bytecode-v1','rust-native-v1')):raise ValueError('builder denied')
			if c['kind']=='sandbox.execute' and (not isinstance(c['suite'],str) or c['suite'] not in ('planner-v1','proof-v1','effects-v1','coordinator-v1') or not isinstance(c['sandbox'],str) or c['sandbox']!='network-none-v1'):raise ValueError('test policy denied')
			if c['kind']=='artifact.publish' and (not isinstance(c['receipt_schema'],str) or c['receipt_schema']!='robausam-bootstrap-store-v1'):raise ValueError('receipt schema denied')
			encoded.append(canon(c))
		if len(encoded)!=len(set(encoded)):raise ValueError('duplicate capability')
		result[name]=(row,set(encoded))
	return result

def plan(r):
	if not isinstance(r,dict) or set(r)!={'schema','plan','source_effects','host_grants','verified','sandbox_policy_sha256'} or r['schema']!=SCHEMA:raise ValueError('bad request')
	p=r['plan']
	if not isinstance(p,dict) or set(p)!={'schema','order','actions'} or p['schema']!=PLAN:raise ValueError('bad plan')
	order=p['order'];actions=p['actions'];verified=r['verified']
	if not isinstance(order,list) or len(order)>256 or any(not valid_name(x) for x in order) or len(order)!=len(set(order)):raise ValueError('bad order')
	if not isinstance(actions,list) or len(actions)>1024 or not isinstance(verified,dict) or not valid_hash(r['sandbox_policy_sha256']):raise ValueError('bad effects input')
	src=parse_policy(r['source_effects'],'robausam-source-effects-v1');host=parse_policy(r['host_grants'],'robausam-host-grants-v1')
	if set(src)!=set(order) or set(host)!=set(order):raise ValueError('component mismatch')
	for name in order:
		srow,sc=src[name];hrow,hc=host[name]
		if 'source_sha256' not in srow or 'bootstrap_receipt_key' not in srow or not hc<=sc or hrow.get('bootstrap_receipt_key') not in (None,srow['bootstrap_receipt_key']) or hrow.get('source_sha256') not in (None,srow['source_sha256']):raise ValueError('source/grant mismatch')
	for name,value in verified.items():
		if name not in order or not isinstance(value,dict) or set(value)!={'receipt_sha256','artifact_sha256'} or not all(valid_hash(x) for x in value.values()):raise ValueError('bad cache evidence')
	result=[];idx=0;seen_cache=[]
	for name in order:
		if idx==len(actions) or not isinstance(actions[idx],dict) or actions[idx].get('component')!=name:raise ValueError('action ordering')
		def allowed(kind,qualifier,value):
			cap={'kind':kind,'component':name,qualifier:value}
			if kind=='sandbox.execute':cap['sandbox']='network-none-v1'
			raw=canon(cap)
			if raw not in src[name][1] or raw not in host[name][1]:raise ValueError('capability denied: '+kind)
			return cap
		a=actions[idx]
		if a.get('action')=='reuse-verified':
			if set(a)!={'action','component','key','artifact'} or not valid_hash(a['key']) or not isinstance(a['artifact'],str) or a['artifact'] in ('.','..') or A.fullmatch(a['artifact']) is None or name not in verified:raise ValueError('invalid reuse')
			cap=allowed('cache.read','profile','signed-bootstrap-cache-v1');v=verified[name]
			result.append({'sequence':idx,'kind':'cache.read','component':name,'bootstrap_receipt_key':src[name][0]['bootstrap_receipt_key'],'build_key':a['key'],'artifact':a['artifact'],'profile':cap['profile'],'receipt_sha256':v['receipt_sha256'],'artifact_sha256':v['artifact_sha256']});seen_cache.append(name);idx+=1
		else:
			if set(a)!={'action','component','key','source_sha256','artifact','builder'} or a['action'] not in ('compile-python-bytecode','compile-rust-native') or not valid_hash(a['key']) or not valid_hash(a['source_sha256']) or not isinstance(a['artifact'],str) or a['artifact'] in ('.','..') or A.fullmatch(a['artifact']) is None:raise ValueError('invalid compile')
			if a['source_sha256']!=src[name][0]['source_sha256']:raise ValueError('source changed')
			cap=allowed('compiler.invoke','builder',a['builder'])
			if a['action']!={'python-bytecode-v1':'compile-python-bytecode','rust-native-v1':'compile-rust-native'}[cap['builder']]:raise ValueError('builder/action mismatch')
			result.append({'sequence':idx,'kind':'compiler.invoke','component':name,'bootstrap_receipt_key':src[name][0]['bootstrap_receipt_key'],'build_key':a['key'],'source_sha256':a['source_sha256'],'artifact':a['artifact'],'builder':cap['builder']});idx+=1
			if idx==len(actions):raise ValueError('missing test')
			t=actions[idx]
			if not isinstance(t,dict) or set(t)!={'action','component','key','tests'} or t['action']!='test-component' or t['component']!=name or t['key']!=a['key']:raise ValueError('test order or identity')
			cap=allowed('sandbox.execute','suite',t['tests']);result.append({'sequence':idx,'kind':'sandbox.execute','component':name,'bootstrap_receipt_key':src[name][0]['bootstrap_receipt_key'],'build_key':t['key'],'artifact':a['artifact'],'suite':cap['suite'],'sandbox': 'network-none-v1','sandbox_policy_sha256':r['sandbox_policy_sha256']});idx+=1
			if idx==len(actions):raise ValueError('missing publish')
			q=actions[idx]
			if not isinstance(q,dict) or set(q)!={'action','component','key','artifact'} or q['action']!='publish-successor' or q['component']!=name or q['key']!=a['key'] or q['artifact']!=a['artifact']:raise ValueError('publish order or identity')
			cap=allowed('artifact.publish','receipt_schema','robausam-bootstrap-store-v1');result.append({'sequence':idx,'kind':'artifact.publish','component':name,'bootstrap_receipt_key':src[name][0]['bootstrap_receipt_key'],'build_key':q['key'],'artifact':q['artifact'],'receipt_schema':cap['receipt_schema']});idx+=1
	if idx!=len(actions) or set(seen_cache)!=set(verified):raise ValueError('unused action or receipt')
	return {'schema':RESULT,'build_plan_sha256':digest(canon(p)),'source_effects_sha256':digest(canon(r['source_effects'])),'host_grants_sha256':digest(canon(r['host_grants'])),'sandbox_policy_sha256':r['sandbox_policy_sha256'],'effects':result}

def main():
	def reject(_):raise ValueError('nonfinite JSON')
	items=json.load(sys.stdin,parse_constant=reject);out=[]
	for item in items:
		try:
			if item.get('op')!='authorize':raise ValueError('unknown operation')
			out.append({'ok':True,'value':plan(item['request'])})
		except (ValueError,TypeError,KeyError,AttributeError):out.append({'ok':False})
	json.dump(out,sys.stdout,separators=(',',':'),allow_nan=False);sys.stdout.write('\n')
if __name__=='__main__':main()
