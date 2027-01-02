"""Native coordinator transport. Structural validation only; Rust schedules."""
import json
from pathlib import Path
import struct
from .bootstrap import BootstrapStore,ROOT,load_harness
from .native_proof import NativeHarness,NativeProofStore,DEFAULT_RUST,LIMIT
from .registry import canonical,sha,file_sha

FIELDS=('name','key','status','builder','source_sha256','artifact','tests')
ACTIONS=('reuse-verified','compile-python-bytecode','compile-rust-native','test-component','publish-successor')

def structural(item):
	if not isinstance(item,dict) or set(item)!={'op','request'} or item['op']!='plan':return None
	r=item['request']
	if not isinstance(r,dict) or set(r)!={'schema','components'} or r['schema']!='robausam-build-actions-v1':return None
	nodes=r['components']
	if not isinstance(nodes,list) or len(nodes)>256:return None
	for n in nodes:
		if not isinstance(n,dict) or set(n)!={*FIELDS,'dependencies'} or any(not isinstance(n[k],str) for k in FIELDS):return None
		ds=n['dependencies']
		if not isinstance(ds,list) or len(ds)>256 or any(not isinstance(d,str) for d in ds):return None
	return nodes

def encode(items):
	if len(items)>1024:raise ValueError('batch count')
	out=bytearray()
	def put(n):out.extend(struct.pack('>I',n))
	def string(s):
		b=s.encode()
		if len(b)>65536:raise ValueError('string limit')
		put(len(b));out.extend(b)
	put(len(items))
	for item in items:
		nodes=structural(item);put(int(nodes is not None))
		if nodes is None:continue
		put(len(nodes))
		for n in nodes:
			string(n['name']);string(n['key']);put(len(n['dependencies']))
			for d in n['dependencies']:string(d)
			for k in FIELDS[2:]:string(n[k])
		if len(out)>LIMIT:raise ValueError('batch limit')
	return bytes(out)

def decode(data,items):
	if len(data)>LIMIT:raise ValueError('output limit')
	pos=0
	def take(maximum):
		nonlocal pos
		if pos+4>len(data):raise ValueError('truncated result')
		n=struct.unpack_from('>I',data,pos)[0];pos+=4
		if n>maximum:raise ValueError('result count limit')
		return n
	if take(1024)!=len(items):raise ValueError('result count mismatch')
	out=[]
	for item in items:
		if take(1)==0:out.append({'ok':False});continue
		nodes=structural(item)
		if nodes is None or take(256)!=len(nodes):raise ValueError('result shape mismatch')
		order=[];actions=[];seen=set()
		for _ in nodes:
			i=take(255)
			if i>=len(nodes) or i in seen:raise ValueError('invalid component index')
			seen.add(i);n=nodes[i];order.append(n['name'])
			for _ in range(take(3)):
				op=ACTIONS[take(4)];a={'action':op,'component':n['name'],'key':n['key']}
				if op in ('compile-python-bytecode','compile-rust-native'):a.update(source_sha256=n['source_sha256'],builder=n['builder'],artifact=n['artifact'])
				elif op=='test-component':a['tests']=n['tests']
				else:a['artifact']=n['artifact']
				actions.append(a)
		out.append({'ok':True,'value':{'schema':'robausam-build-actions-v1','order':order,'actions':actions}})
	if pos!=len(data):raise ValueError('trailing result bytes')
	return out

class CoordinatorHarness(NativeHarness):
	def __init__(self,rust):
		super().__init__(rust)
		del self.fixtures  # NativeHarness assigns proof fixtures on the instance.
		self.reference_harness=load_harness('benchmarks/coordinator-bootstrap/harness.py')
		self.reference=self.reference_harness.reference
	def fixtures(self):
		h=self.reference_harness;rows=h.fixtures()
		for builder in ('rust-native-v1','python-bytecode-v1'):
			rows.append({'op':'plan','request':h.request([h.component('proof',status='missing',builder=builder,artifact='proof-native'),h.component('coordinator',('proof',),status='missing',builder='rust-native-v1',artifact='coordinator-native')])})
		rows.append({'op':'plan','request':h.request([h.component('a',status='missing',builder='rust-native-v1'),h.component('b',('a',),status='verified')])})
		rows.append({'op':'plan','request':h.request([h.component('a',('a',),status='missing',builder='rust-native-v1')])})
		# Maximum graph length, ordered by dependency rather than input order.
		rows.append({'op':'plan','request':h.request([h.component('n%03d'%i,() if i==0 else ('n%03d'%(i-1),),status='missing',builder='rust-native-v1' if i%2 else 'python-bytecode-v1') for i in reversed(range(256))])})
		return rows
	def sandbox(self,path,items):return decode(self.raw(path,encode(items)),items)

class NativeCoordinatorStore(NativeProofStore):
	def __init__(self,store,public_key,rust=DEFAULT_RUST):
		# Reuse the pinned Rust toolchain identity, not the proof source identity.
		super().__init__(store,public_key,rust)
		identity_rust={k:v for k,v in self.identity.items() if k.startswith('rust') or k in ('target','linker_sha256','cc_sha256')}
		BootstrapStore.__init__(self,store,public_key,'coordinator')
		self.h=CoordinatorHarness(rust);self.case_count=429
		if len(self.h.fixtures())!=self.case_count:raise ValueError('unexpected native coordinator fixture count')
		self.artifact_name='coordinator-native'
		self.source=ROOT/'bootstrap/specs/build-coordinator-native.robau';self.proposal=ROOT/'bootstrap/proposals/build_coordinator.rs'
		parent=ROOT/'bootstrap/specs/build-coordinator.robau';manifest=ROOT/'bootstrap/proposals/build-coordinator-native.json';m=json.loads(manifest.read_text())
		if m['source']!=str(self.source.relative_to(ROOT)) or m['proposal']!=str(self.proposal.relative_to(ROOT)) or m['source_sha256']!=file_sha(self.source) or m['proposal_sha256']!=file_sha(self.proposal) or m['parent_source_sha256']!=file_sha(parent) or m['target']!='rust-native-linux-x86_64':raise ValueError('native coordinator proposal binding mismatch')
		self.source_bytes=self.source.read_bytes();self.proposal_bytes=self.proposal.read_bytes()
		self.identity.update(identity_rust,source_sha256=sha(self.source_bytes),proposal_sha256=sha(self.proposal_bytes),parent_source_sha256=file_sha(parent),manifest_sha256=file_sha(manifest),native_adapter_sha256=file_sha(Path(__file__)),native_transport_sha256=file_sha(ROOT/'src/robausam/native_proof.py'),native_cases=self.case_count)
		self.key=sha(canonical(self.identity));self.entry=self.store/self.key
