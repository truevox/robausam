"""Frontier-authored declarative bootstrap coordinator proposal."""
import json
import re
import sys

H='[0-9a-f]{64}'
N='[a-z][a-z0-9_-]{0,63}'
A='[a-zA-Z0-9_.-]{1,80}'
BUILDERS={'python-bytecode-v1','rust-native-v1'}
TESTS={'coordinator-v1','planner-v1','proof-v1','effects-v1'}
SCHEMA='robausam-build-actions-v1'

def plan(r):
	if not isinstance(r,dict) or r.get('schema')!=SCHEMA or set(r)!={'schema','components'} or not isinstance(r['components'],list) or len(r['components'])>256:raise ValueError('invalid request')
	by={}
	for c in r['components']:
		if not isinstance(c,dict) or set(c)!={'name','key','dependencies','status','builder','source_sha256','artifact','tests'}:raise ValueError('invalid record')
		n=c['name']
		if not isinstance(n,str) or re.fullmatch(N,n) is None or n in by:raise ValueError('invalid name')
		if not isinstance(c['key'],str) or re.fullmatch(H,c['key']) is None or not isinstance(c['source_sha256'],str) or re.fullmatch(H,c['source_sha256']) is None:raise ValueError('invalid hash')
		if c['status'] not in ('verified','missing') or c['builder'] not in BUILDERS or c['tests'] not in TESTS:raise ValueError('unapproved state')
		if not isinstance(c['artifact'],str) or c['artifact'] in ('.','..') or re.fullmatch(A,c['artifact']) is None:raise ValueError('invalid artifact')
		deps=c['dependencies']
		if not isinstance(deps,list) or len(deps)>256 or any(not isinstance(d,str) for d in deps) or len(deps)!=len(set(deps)):raise ValueError('invalid dependencies')
		by[n]=c
	for c in by.values():
		if any(d not in by for d in c['dependencies']):raise ValueError('unknown dependency')
		if c['status']=='verified' and any(by[d]['status']=='missing' for d in c['dependencies']):raise ValueError('stale dependency')
	# Kahn's algorithm provides an independent ordering implementation.
	remaining={n:set(c['dependencies']) for n,c in by.items()};order=[]
	while remaining:
		ready=sorted(n for n,deps in remaining.items() if not deps)
		if not ready:raise ValueError('cyclic dependency')
		for n in ready:
			order.append(n);del remaining[n]
		for deps in remaining.values():deps.difference_update(ready)
	a=[]
	for n in order:
		c=by[n];base={'component':n,'key':c['key']}
		if c['status']=='verified':a.append({'action':'reuse-verified',**base,'artifact':c['artifact']})
		else:
			a.append({'action':{'python-bytecode-v1':'compile-python-bytecode','rust-native-v1':'compile-rust-native'}[c['builder']],**base,'source_sha256':c['source_sha256'],'artifact':c['artifact'],'builder':c['builder']})
			a.append({'action':'test-component',**base,'tests':c['tests']})
			a.append({'action':'publish-successor',**base,'artifact':c['artifact']})
	return {'schema':SCHEMA,'order':order,'actions':a}

def main():
	def reject(_):raise ValueError('nonfinite JSON')
	items=json.load(sys.stdin,parse_constant=reject);out=[]
	for x in items:
		try:
			if x.get('op')!='plan':raise ValueError('unsupported operation')
			out.append({'ok':True,'value':plan(x['request'])})
		except (ValueError,TypeError,KeyError):out.append({'ok':False})
	json.dump(out,sys.stdout,separators=(',',':'),allow_nan=False);sys.stdout.write('\n')
if __name__=='__main__':main()
