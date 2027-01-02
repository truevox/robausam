"""Trusted reference for declarative, effect-limited bootstrap build plans.

This module plans actions only. A separate trusted host adapter verifies receipts
and executes a fixed allowlist; generated plans never contain arbitrary commands.
"""
import re

KEY=re.compile(r'[0-9a-f]{64}\Z')
NAME=re.compile(r'[a-z][a-z0-9_-]{0,63}\Z')
ARTIFACT=re.compile(r'[a-zA-Z0-9_.-]{1,80}\Z')
BUILDERS={'python-bytecode-v1','rust-native-v1'}
TESTS={'coordinator-v1','planner-v1','proof-v1','effects-v1'}
SCHEMA='robausam-build-actions-v1'

def plan(request):
	if not isinstance(request,dict) or request.get('schema')!=SCHEMA or set(request)!={'schema','components'}:raise ValueError('invalid build request')
	components=request['components']
	if not isinstance(components,list) or len(components)>256:raise ValueError('components must be a list of at most 256 records')
	by={}
	for c in components:
		if not isinstance(c,dict) or set(c)!={'name','key','dependencies','status','builder','source_sha256','artifact','tests'}:raise ValueError('invalid component record')
		n=c['name']
		if not isinstance(n,str) or not NAME.fullmatch(n) or n in by:raise ValueError('invalid or duplicate component name')
		if not isinstance(c['key'],str) or not KEY.fullmatch(c['key']) or not isinstance(c['source_sha256'],str) or not KEY.fullmatch(c['source_sha256']):raise ValueError('invalid content identity')
		if c['status'] not in ('verified','missing'):raise ValueError('invalid cache status')
		if c['builder'] not in BUILDERS or c['tests'] not in TESTS:raise ValueError('builder or test suite not allowlisted')
		if not isinstance(c['artifact'],str) or c['artifact'] in ('.','..') or not ARTIFACT.fullmatch(c['artifact']):raise ValueError('invalid artifact name')
		if not isinstance(c['dependencies'],list) or len(c['dependencies'])>256 or any(not isinstance(d,str) for d in c['dependencies']) or len(set(c['dependencies']))!=len(c['dependencies']):raise ValueError('invalid dependencies')
		by[n]=c
	for n,c in by.items():
		if any(d not in by for d in c['dependencies']):raise ValueError('unknown dependency')
		if c['status']=='verified' and any(by[d]['status']=='missing' for d in c['dependencies']):raise ValueError('verified component has missing dependency')
	# Independent recursive reference: depth is longest dependency path.
	depths={};active=set()
	def visit(n):
		if n in depths:return depths[n]
		if n in active:raise ValueError('cyclic dependency')
		active.add(n);d=0 if not by[n]['dependencies'] else 1+max(visit(x) for x in by[n]['dependencies']);active.remove(n);depths[n]=d;return d
	for n in sorted(by):visit(n)
	order=sorted(by,key=lambda n:(depths[n],n))
	actions=[]
	for n in order:
		c=by[n]
		if c['status']=='verified':actions.append({'action':'reuse-verified','component':n,'key':c['key'],'artifact':c['artifact']})
		else:
			actions.append({'action':{'python-bytecode-v1':'compile-python-bytecode','rust-native-v1':'compile-rust-native'}[c['builder']],'component':n,'key':c['key'],'source_sha256':c['source_sha256'],'artifact':c['artifact'],'builder':c['builder']})
			actions.append({'action':'test-component','component':n,'key':c['key'],'tests':c['tests']})
			actions.append({'action':'publish-successor','component':n,'key':c['key'],'artifact':c['artifact']})
	return {'schema':SCHEMA,'order':order,'actions':actions}
