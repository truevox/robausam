"""Frontier-authored bootstrap proposal for build-planner.robau.
Pure planner, with JSON transport adapter. No imports from the reference.
"""
import hashlib
import json
import sys

FIELDS=('contract','build','unit_verification','integration')

def digest(kind,value):
	encoded=json.dumps(['robausam-key-v1',kind,value],ensure_ascii=False,allow_nan=False,sort_keys=True,separators=(',',':')).encode('utf-8')
	return hashlib.sha256(encoded).hexdigest()

def plan(request):
	blocks=request['blocks'];toolchain=request['toolchain'];policy=request['verification_policy'];integration_tests=request.get('integration_tests')
	# Validate structure before traversing. Use explicit stack, no recursive graph walk.
	by_name={}
	for b in blocks:
		name=b['name']
		if not isinstance(name,str) or name in by_name:raise ValueError('duplicate or invalid block name')
		by_name[name]=b
	for name,b in by_name.items():
		deps=b.get('dependencies',[]);iface=b.get('interface_only',[])
		if not isinstance(deps,list) or not isinstance(iface,list) or any(not isinstance(d,str) for d in deps+iface):raise ValueError('invalid dependency declaration')
		if len(set(deps))!=len(deps) or not set(iface)<=set(deps):raise ValueError('invalid dependency declaration')
		if any(d not in by_name for d in deps):raise ValueError('unknown dependency')
	# Validate finite JSON even if graph is empty.
	json.dumps(request,allow_nan=False)
	result={};active=set()
	for root in sorted(by_name):
		if root in result:continue
		stack=[(root,False)]
		while stack:
			name,expanded=stack.pop()
			if name in result:continue
			b=by_name[name];deps=b.get('dependencies',[])
			if not expanded:
				if name in active:raise ValueError('cyclic dependency')
				active.add(name);stack.append((name,True))
				stack.extend((d,False) for d in reversed(deps) if d not in result)
				continue
			contract=digest('contract',[name,b['contract'],toolchain]);iface=set(b.get('interface_only',[]))
			inputs={d:['interface',result[d]['contract']] if d in iface else ['coupled',result[d]['build']] for d in deps}
			build=digest('build',[name,b['ir'],contract,inputs,toolchain]);unit=digest('unit-verification',[build,b.get('tests'),policy])
			integration=digest('integration',[build,unit,{d:result[d]['integration'] for d in deps},integration_tests,policy])
			result[name]=dict(zip(FIELDS,(contract,build,unit,integration)));active.remove(name)
	return result

def changes(old,new):
	return {f:sorted(n for n,k in new.items() if n not in old or old[n][f]!=k[f]) for f in FIELDS}

def dispatch(item):
	op=item['op']
	if op=='plan':return plan(item['request'])
	if op=='changes':return changes(item['old'],item['new'])
	if op=='digest':return digest(item['kind'],item['value'])
	raise ValueError('unsupported operation')

def main():
	# Batch requests are a transport optimization, not part of planning semantics.
	def reject(s):raise ValueError('nonfinite JSON number')
	items=json.load(sys.stdin,parse_constant=reject);out=[]
	for item in items:
		try:out.append({'ok':True,'value':dispatch(item)})
		except (ValueError,TypeError,KeyError,OverflowError):out.append({'ok':False})
	json.dump(out,sys.stdout,ensure_ascii=False,allow_nan=False,separators=(',',':'));sys.stdout.write('\n')
if __name__=='__main__':main()
