"""Native effect authorization transport; no semantic authorization here."""
import copy
import json
from pathlib import Path
import struct
from .bootstrap import BootstrapStore,ROOT,load_harness
from .native_proof import NativeHarness,NativeProofStore,DEFAULT_RUST,LIMIT
from .registry import canonical,sha,file_sha
from .application_effects import authorize_application

def encode(items):
	if len(items)>1024:raise ValueError('batch count')
	out=bytearray(struct.pack('>I',len(items)))
	def put(n):out.extend(struct.pack('>I',n))
	def string(s):
		b=s.encode()
		if len(b)>65536:raise ValueError('string limit')
		put(len(b));out.extend(b)
	def value(v,d=0):
		if d>32:raise ValueError('depth')
		if isinstance(v,str):out.append(1);string(v)
		elif isinstance(v,list):
			if len(v)>65536:raise ValueError('array count')
			out.append(2);put(len(v))
			for x in v:value(x,d+1)
		elif isinstance(v,dict):
			if len(v)>65536 or any(not isinstance(k,str) for k in v):raise ValueError('object keys')
			out.append(3);put(len(v))
			for k,x in v.items():string(k);value(x,d+1)
		else:out.append(0)
		if len(out)>LIMIT:raise ValueError('batch limit')
	for v in items:value(v)
	return bytes(out)

def decode(data,items):
	if len(data)>LIMIT:raise ValueError('output limit')
	pos=0
	def take(n):
		nonlocal pos
		if pos+n>len(data):raise ValueError('truncated result')
		x=data[pos:pos+n];pos+=n;return x
	def count(maximum):
		n=struct.unpack('>I',take(4))[0]
		if n>maximum:raise ValueError('result count')
		return n
	def string():return take(count(65536)).decode()
	def value(d=0):
		if d>32:raise ValueError('result depth')
		t=take(1)[0]
		if t==1:return string()
		if t==2:return [value(d+1) for _ in range(count(65536))]
		if t==3:
			m={}
			for _ in range(count(65536)):
				k=string()
				if k in m:raise ValueError('duplicate result key')
				m[k]=value(d+1)
			return m
		if t==4:return count(2**32-1)
		raise ValueError('invalid result tag')
	if count(1024)!=len(items):raise ValueError('result count mismatch')
	out=[]
	for item in items:
		ok=take(1)[0]
		if ok==0:out.append({'ok':False});continue
		if ok!=1:raise ValueError('invalid status')
		effects=value()
		if not isinstance(effects,list) or any(not isinstance(e,dict) for e in effects):raise ValueError('invalid effect result')
		r=item['request']
		if item['op']=='authorize-application':
			out.append({'ok':True,'value':{'schema':'robausam-application-effect-plan-v1','effects':effects}});continue
		out.append({'ok':True,'value':{'schema':'robausam-effect-plan-v1','build_plan_sha256':sha(canonical(r['plan'])),'source_effects_sha256':sha(canonical(r['source_effects'])),'host_grants_sha256':sha(canonical(r['host_grants'])),'sandbox_policy_sha256':r['sandbox_policy_sha256'],'effects':effects}})
	if pos!=len(data):raise ValueError('trailing result bytes')
	return out

class EffectsHarness(NativeHarness):
	def __init__(self,rust):
		super().__init__(rust)
		del self.fixtures
		self.reference_harness=load_harness('benchmarks/effect-bootstrap/harness.py');self.reference=self.reference_item
	def reference_item(self,item):
		if item.get('op')!='authorize-application':return self.reference_harness.reference(item)
		try:return {'ok':True,'value':authorize_application(item['request'])}
		except (ValueError,KeyError,TypeError):return {'ok':False}
	def fixtures(self):
		h=self.reference_harness;rows=h.fixtures()
		# Construct a genuinely native build of the effect planner itself.
		a,v=h.actions_for('effects',123,'build','effects-v1')
		a[0].update(action='compile-rust-native',builder='rust-native-v1',artifact='effects-native');a[2]['artifact']='effects-native'
		d=[{'component':'effects','source_sha256':a[0]['source_sha256'],'bootstrap_receipt_key':h.digest(900),'capabilities':h.caps('effects','effects-v1')}]
		d[0]['capabilities'][1]['builder']='rust-native-v1'
		base=h.request(['effects'],a,v,d)
		# Separate policy arrays: mutations must not accidentally change both.
		base=json.loads(json.dumps(base));rows.append(h.item(base))
		x=copy.deepcopy(base);x['host_grants']['components'][0].update(source_sha256=d[0]['source_sha256'],bootstrap_receipt_key=d[0]['bootstrap_receipt_key']);rows.append(h.item(x))
		x=copy.deepcopy(base);x['host_grants']['components'][0]['capabilities'].append({'kind':'compiler.invoke','component':'effects','builder':'python-bytecode-v1'});rows.append(h.item(x))
		x=copy.deepcopy(base);x['host_grants']['components'][0]['capabilities'].pop(1);rows.append(h.item(x))
		x=copy.deepcopy(base);x['host_grants']['components'][0]['bootstrap_receipt_key']='0'*64;rows.append(h.item(x))
		x=copy.deepcopy(base);x['host_grants']['components'][0]['source_sha256']='0'*64;rows.append(h.item(x))
		x=copy.deepcopy(base);x['plan']['actions'][0]['action']='compile-python-bytecode';rows.append(h.item(x))
		x=copy.deepcopy(base);x['plan']['actions'][0]['artifact']='.';rows.append(h.item(x))
		x=copy.deepcopy(base);x['source_effects']['components'].append(copy.deepcopy(x['source_effects']['components'][0]));rows.append(h.item(x))
		x=copy.deepcopy(base);x['host_grants']['components'][0]['capabilities'].append(copy.deepcopy(x['host_grants']['components'][0]['capabilities'][0]));rows.append(h.item(x))
		x=copy.deepcopy(base);x['verified']['effects']={'receipt_sha256':'1'*64,'artifact_sha256':'2'*64};rows.append(h.item(x))
		x=copy.deepcopy(base);x['plan']['actions'][0]['source_sha256']=False;rows.append(h.item(x))
		from .application_effects_fixtures import fixtures
		return rows+fixtures()
	def sandbox(self,path,items):return decode(self.raw(path,encode(items)),items)

class NativeEffectsStore(NativeProofStore):
	def __init__(self,store,public_key,rust=DEFAULT_RUST):
		super().__init__(store,public_key,rust)
		rust_identity={k:v for k,v in self.identity.items() if k.startswith('rust') or k in ('target','linker_sha256','cc_sha256')}
		BootstrapStore.__init__(self,store,public_key,'effects')
		self.h=EffectsHarness(rust);self.case_count=456;self.artifact_name='effects-native'
		if len(self.h.fixtures())!=self.case_count:raise ValueError('unexpected native effect fixture count')
		self.source=ROOT/'bootstrap/specs/build-effects-native.robau';self.proposal=ROOT/'bootstrap/proposals/build_effects.rs'
		parent=ROOT/'bootstrap/specs/build-effects.robau';manifest=ROOT/'bootstrap/proposals/build-effects-native.json';m=json.loads(manifest.read_text())
		if m['source']!=str(self.source.relative_to(ROOT)) or m['proposal']!=str(self.proposal.relative_to(ROOT)) or m['source_sha256']!=file_sha(self.source) or m['proposal_sha256']!=file_sha(self.proposal) or m['parent_source_sha256']!=file_sha(parent) or m['target']!='rust-native-linux-x86_64':raise ValueError('native effect proposal binding mismatch')
		self.source_bytes=self.source.read_bytes();self.proposal_bytes=self.proposal.read_bytes()
		self.identity.update(rust_identity,source_sha256=sha(self.source_bytes),proposal_sha256=sha(self.proposal_bytes),parent_source_sha256=file_sha(parent),manifest_sha256=file_sha(manifest),native_adapter_sha256=file_sha(Path(__file__)),native_transport_sha256=file_sha(ROOT/'src/robausam/native_proof.py'),native_cases=self.case_count,application_reference_sha256=file_sha(Path(__file__).with_name('application_effects.py')),application_fixtures_sha256=file_sha(Path(__file__).with_name('application_effects_fixtures.py')))
		self.key=sha(canonical(self.identity));self.entry=self.store/self.key
