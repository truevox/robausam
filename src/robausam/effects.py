"""Trusted reference for typed, least-privilege bootstrap effect authorization.

This module plans capabilities only. The trusted stage-0 host owns every effect,
path, executable, sandbox, signer and filesystem operation.
"""
import hashlib
import json
import re

REQUEST_SCHEMA='robausam-effect-request-v1'
PLAN_SCHEMA='robausam-build-actions-v1'
RESULT_SCHEMA='robausam-effect-plan-v1'
AUTH_SCHEMA='robausam-effect-authorization-v1'
NAME=re.compile(r'[a-z][a-z0-9_-]{0,63}\Z')
HASH=re.compile(r'[0-9a-f]{64}\Z')
ARTIFACT=re.compile(r'[A-Za-z0-9_.-]{1,80}\Z')
BUILDERS={'python-bytecode-v1','rust-native-v1'}
TESTS={'planner-v1','proof-v1','effects-v1','coordinator-v1'}
SANDBOXES={'network-none-v1'}
RECEIPTS={'robausam-bootstrap-store-v1'}
PROFILES={'signed-bootstrap-cache-v1'}
CAP_FIELDS={
	'cache.read':{'kind','component','profile'},
	'compiler.invoke':{'kind','component','builder'},
	'sandbox.execute':{'kind','component','suite','sandbox'},
	'artifact.publish':{'kind','component','receipt_schema'},
}

def canonical(value):
	return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()

def sha(value):return hashlib.sha256(value).hexdigest()

def _hash(value):return isinstance(value,str) and HASH.fullmatch(value) is not None

def _name(value):return isinstance(value,str) and NAME.fullmatch(value) is not None

def _capability(cap,component):
	if not isinstance(cap,dict) or not isinstance(cap.get('kind'),str) or cap.get('kind') not in CAP_FIELDS or set(cap)!=CAP_FIELDS[cap['kind']]:raise ValueError('invalid capability shape')
	if cap['component']!=component:raise ValueError('capability component mismatch')
	if cap['kind']=='cache.read' and (not isinstance(cap['profile'],str) or cap['profile'] not in PROFILES):raise ValueError('unapproved cache profile')
	if cap['kind']=='compiler.invoke' and (not isinstance(cap['builder'],str) or cap['builder'] not in BUILDERS):raise ValueError('unapproved compiler')
	if cap['kind']=='sandbox.execute' and (not isinstance(cap['suite'],str) or cap['suite'] not in TESTS or not isinstance(cap['sandbox'],str) or cap['sandbox'] not in SANDBOXES):raise ValueError('unapproved sandbox suite or policy')
	if cap['kind']=='artifact.publish' and (not isinstance(cap['receipt_schema'],str) or cap['receipt_schema'] not in RECEIPTS):raise ValueError('unapproved receipt schema')
	return canonical(cap)

def _policy(policy,schema):
	if not isinstance(policy,dict) or set(policy)!={'schema','components'} or policy['schema']!=schema or not isinstance(policy['components'],list) or len(policy['components'])>256:raise ValueError('invalid capability policy')
	out={}
	for row in policy['components']:
		if not isinstance(row,dict) or set(row)-{'component','capabilities','source_sha256','bootstrap_receipt_key'} or not {'component','capabilities'}<=set(row):raise ValueError('invalid component policy record')
		n=row['component']
		if not _name(n) or n in out or not isinstance(row['capabilities'],list) or len(row['capabilities'])>16:raise ValueError('invalid or duplicate component policy')
		if 'source_sha256' in row and not _hash(row['source_sha256']):raise ValueError('invalid component source identity')
		if 'bootstrap_receipt_key' in row and not _hash(row['bootstrap_receipt_key']):raise ValueError('invalid bootstrap receipt identity')
		caps=[_capability(c,n) for c in row['capabilities']]
		if len(caps)!=len(set(caps)):raise ValueError('duplicate capability declaration')
		out[n]=(row,caps)
	return out

def authorize(request):
	"""Authorize each generated action only when both source IR and host grant it."""
	if not isinstance(request,dict) or set(request)!={'schema','plan','source_effects','host_grants','verified','sandbox_policy_sha256'} or request['schema']!=REQUEST_SCHEMA:raise ValueError('invalid effect request')
	plan=request['plan']
	if not isinstance(plan,dict) or set(plan)!={'schema','order','actions'} or plan['schema']!=PLAN_SCHEMA:raise ValueError('invalid build plan')
	order=plan['order'];actions=plan['actions'];verified=request['verified']
	if not isinstance(order,list) or len(order)>256 or any(not _name(n) for n in order) or len(order)!=len(set(order)):raise ValueError('invalid component order')
	if not isinstance(actions,list) or len(actions)>1024 or not isinstance(verified,dict):raise ValueError('invalid action or verified-artifact collection')
	if not _hash(request['sandbox_policy_sha256']):raise ValueError('invalid sandbox policy identity')
	decl=_policy(request['source_effects'],'robausam-source-effects-v1');grants=_policy(request['host_grants'],'robausam-host-grants-v1')
	if set(decl)!=set(order) or set(grants)!=set(order):raise ValueError('policy component set mismatch')
	for n in order:
		row,caps=decl[n];grows,gcaps=grants[n]
		if 'source_sha256' not in row or 'bootstrap_receipt_key' not in row:raise ValueError('source declaration lacks source/receipt identity')
		if not set(gcaps)<=set(caps):raise ValueError('host grants exceed source declarations')
		if grows.get('bootstrap_receipt_key') not in (None,row['bootstrap_receipt_key']):raise ValueError('grant receipt identity mismatch')
		if grows.get('source_sha256') not in (None,row['source_sha256']):raise ValueError('grant source identity mismatch')
	if not isinstance(verified,dict) or any(n not in order for n in verified):raise ValueError('unknown verified component')
	for n,v in verified.items():
		if not isinstance(v,dict) or set(v)!={'receipt_sha256','artifact_sha256'} or not _hash(v['receipt_sha256']) or not _hash(v['artifact_sha256']):raise ValueError('invalid verified artifact evidence')
	pos=0;effects=[];reused=set()
	for component in order:
		if pos>=len(actions):raise ValueError('missing component action')
		first=actions[pos]
		if not isinstance(first,dict) or first.get('component')!=component:raise ValueError('action order differs from component order')
		def require(kind,**fields):
			cap={'kind':kind,'component':component,**fields};encoded=_capability(cap,component)
			if encoded not in decl[component][1]:raise ValueError('effect not declared by source IR: '+kind)
			if encoded not in grants[component][1]:raise ValueError('effect not granted by host policy: '+kind)
			return cap
		if first.get('action')=='reuse-verified':
			if set(first)!={'action','component','key','artifact'} or not _hash(first['key']) or not isinstance(first['artifact'],str) or first['artifact'] in ('.','..') or not ARTIFACT.fullmatch(first['artifact']):raise ValueError('invalid cache reuse action')
			if component not in verified:raise ValueError('cache reuse lacks verified evidence')
			v=verified[component];cap=require('cache.read',profile='signed-bootstrap-cache-v1')
			effects.append({'sequence':pos,'kind':'cache.read','component':component,'bootstrap_receipt_key':decl[component][0]['bootstrap_receipt_key'],'build_key':first['key'],'artifact':first['artifact'],'profile':cap['profile'],'receipt_sha256':v['receipt_sha256'],'artifact_sha256':v['artifact_sha256']});reused.add(component);pos+=1
		else:
			compile_action=first
			if set(compile_action)!={'action','component','key','source_sha256','artifact','builder'} or compile_action.get('action') not in ('compile-python-bytecode','compile-rust-native') or not _hash(compile_action['key']) or not _hash(compile_action['source_sha256']) or not isinstance(compile_action['artifact'],str) or compile_action['artifact'] in ('.','..') or not ARTIFACT.fullmatch(compile_action['artifact']):raise ValueError('invalid compile action')
			if compile_action['source_sha256']!=decl[component][0]['source_sha256']:raise ValueError('compile source differs from source declaration')
			cap=require('compiler.invoke',builder=compile_action['builder'])
			if compile_action['action']!={'python-bytecode-v1':'compile-python-bytecode','rust-native-v1':'compile-rust-native'}[cap['builder']]:raise ValueError('builder/action mismatch')
			effects.append({'sequence':pos,'kind':'compiler.invoke','component':component,'bootstrap_receipt_key':decl[component][0]['bootstrap_receipt_key'],'build_key':compile_action['key'],'source_sha256':compile_action['source_sha256'],'artifact':compile_action['artifact'],'builder':cap['builder']});pos+=1
			if pos>=len(actions):raise ValueError('missing test action')
			test=actions[pos]
			if not isinstance(test,dict) or set(test)!={'action','component','key','tests'} or test['action']!='test-component' or test['component']!=component or test['key']!=compile_action['key']:raise ValueError('invalid test action order or identity')
			cap=require('sandbox.execute',suite=test['tests'],sandbox='network-none-v1')
			effects.append({'sequence':pos,'kind':'sandbox.execute','component':component,'bootstrap_receipt_key':decl[component][0]['bootstrap_receipt_key'],'build_key':test['key'],'artifact':compile_action['artifact'],'suite':cap['suite'],'sandbox':cap['sandbox'],'sandbox_policy_sha256':request['sandbox_policy_sha256']});pos+=1
			if pos>=len(actions):raise ValueError('missing publish action')
			publish=actions[pos]
			if not isinstance(publish,dict) or set(publish)!={'action','component','key','artifact'} or publish['action']!='publish-successor' or publish['component']!=component or publish['key']!=compile_action['key'] or publish['artifact']!=compile_action['artifact']:raise ValueError('invalid publish action order or identity')
			cap=require('artifact.publish',receipt_schema='robausam-bootstrap-store-v1')
			effects.append({'sequence':pos,'kind':'artifact.publish','component':component,'bootstrap_receipt_key':decl[component][0]['bootstrap_receipt_key'],'build_key':publish['key'],'artifact':publish['artifact'],'receipt_schema':cap['receipt_schema']});pos+=1
	if pos!=len(actions) or reused!=set(verified):raise ValueError('unexpected or unused action/evidence')
	return {'schema':RESULT_SCHEMA,'build_plan_sha256':sha(canonical(plan)),'source_effects_sha256':sha(canonical(request['source_effects'])),'host_grants_sha256':sha(canonical(request['host_grants'])),'sandbox_policy_sha256':request['sandbox_policy_sha256'],'effects':effects}

def validate_authorization(auth,component,source_sha256,identity=None,bootstrap_receipt_key=None,artifact_name=None):
	"""Validate the exact effect trace embedded in a signed component receipt."""
	fields={'schema','component','source_sha256','bootstrap_receipt_key','component_build_key','build_plan_sha256','source_effects_sha256','source_effects_policy_sha256','host_grants_sha256','sandbox_policy_sha256','effects'}
	if not isinstance(auth,dict) or set(auth)!=fields or auth['schema']!=AUTH_SCHEMA:raise ValueError('invalid effect authorization receipt')
	if auth['component']!=component or auth['source_sha256']!=source_sha256 or not _hash(auth['bootstrap_receipt_key']) or not _hash(auth['component_build_key']) or any(not _hash(auth[k]) for k in ('build_plan_sha256','source_effects_sha256','source_effects_policy_sha256','host_grants_sha256','sandbox_policy_sha256')):raise ValueError('effect authorization identity mismatch')
	if bootstrap_receipt_key is not None and auth['bootstrap_receipt_key']!=bootstrap_receipt_key:raise ValueError('bootstrap receipt key mismatch')
	if identity is not None and (auth['source_effects_policy_sha256']!=identity['source_effects_sha256'] or auth['host_grants_sha256']!=identity['host_grants_sha256'] or auth['sandbox_policy_sha256']!=identity['sandbox_policy_sha256']):raise ValueError('effect policy differs from component build identity')
	effects=auth['effects']
	if not isinstance(effects,list) or len(effects)!=3:raise ValueError('successor requires exactly compile, test and publish effects')
	kinds=['compiler.invoke','sandbox.execute','artifact.publish']
	if [e.get('kind') if isinstance(e,dict) else None for e in effects]!=kinds:raise ValueError('invalid effect execution sequence')
	if any(e.get('component')!=component for e in effects):raise ValueError('effect component mismatch')
	if any(not _hash(e.get('build_key','')) for e in effects) or len({e['build_key'] for e in effects})!=1 or effects[0]['build_key']!=auth['component_build_key']:raise ValueError('effect build identity mismatch')
	if len({e.get('bootstrap_receipt_key') for e in effects})!=1 or effects[0].get('bootstrap_receipt_key')!=auth['bootstrap_receipt_key']:raise ValueError('effect receipt key mismatch')
	if effects[0].get('source_sha256')!=source_sha256:raise ValueError('effect source identity mismatch')
	compile_fields={'sequence','kind','component','bootstrap_receipt_key','build_key','source_sha256','artifact','builder'}
	test_fields={'sequence','kind','component','bootstrap_receipt_key','build_key','artifact','suite','sandbox','sandbox_policy_sha256'}
	publish_fields={'sequence','kind','component','bootstrap_receipt_key','build_key','artifact','receipt_schema'}
	if set(effects[0])!=compile_fields or set(effects[1])!=test_fields or set(effects[2])!=publish_fields:raise ValueError('effect record has missing or extra fields')
	if any(type(e['sequence']) is not int or e['sequence']<0 for e in effects) or not (effects[0]['sequence']<effects[1]['sequence']<effects[2]['sequence']):raise ValueError('effect sequence is invalid')
	if any(not isinstance(e['artifact'],str) or e['artifact'] in ('.','..') or not ARTIFACT.fullmatch(e['artifact']) for e in effects) or len({e['artifact'] for e in effects})!=1:raise ValueError('artifact identity mismatch')
	if artifact_name is not None and effects[0]['artifact']!=artifact_name:raise ValueError('effect artifact differs from trusted component target')
	if not isinstance(effects[0]['builder'],str) or effects[0]['builder'] not in BUILDERS or not isinstance(effects[1]['suite'],str) or effects[1]['suite'] not in TESTS or not isinstance(effects[1]['sandbox'],str) or effects[1]['sandbox'] not in SANDBOXES or not isinstance(effects[2]['receipt_schema'],str) or effects[2]['receipt_schema'] not in RECEIPTS:raise ValueError('unapproved effect capability')
	if effects[1]['sandbox_policy_sha256']!=auth['sandbox_policy_sha256']:raise ValueError('sandbox policy mismatch')
	if identity is not None and effects[0]['builder']!=('rust-native-v1' if identity.get('target')=='rust-native-linux-x86_64' else 'python-bytecode-v1'):raise ValueError('builder differs from trusted target')
	if identity is not None and 'graph_build_key' in identity and auth['component_build_key']!=identity['graph_build_key']:raise ValueError('graph build key mismatch')
	expected_suites={'planner':'planner-v1','proof':'proof-v1','effects':'effects-v1','coordinator':'coordinator-v1'}
	if component in expected_suites and effects[1]['suite']!=expected_suites[component]:raise ValueError('effect test suite differs from component registry')
	return True


def validate_cache_read_effect(effect,component,component_build_key,bootstrap_receipt_key,artifact_name,receipt_sha256,artifact_sha256):
	"""Bind a generated cache-read grant to the exact trusted receipt and bytes."""
	fields={'sequence','kind','component','bootstrap_receipt_key','build_key','artifact','profile','receipt_sha256','artifact_sha256'}
	if not isinstance(effect,dict) or set(effect)!=fields or type(effect['sequence']) is not int or effect['sequence']<0:raise ValueError('invalid cache-read effect record')
	expected={'kind':'cache.read','component':component,'bootstrap_receipt_key':bootstrap_receipt_key,'build_key':component_build_key,'artifact':artifact_name,'profile':'signed-bootstrap-cache-v1','receipt_sha256':receipt_sha256,'artifact_sha256':artifact_sha256}
	if any(effect[k]!=v for k,v in expected.items()):raise ValueError('cache-read effect does not match verified component evidence')
	if not all(_hash(effect[k]) for k in ('bootstrap_receipt_key','build_key','receipt_sha256','artifact_sha256')):raise ValueError('invalid cache-read content identity')
	if not isinstance(effect['artifact'],str) or effect['artifact'] in ('.','..') or not ARTIFACT.fullmatch(effect['artifact']):raise ValueError('unsafe cache-read artifact')
	return True
