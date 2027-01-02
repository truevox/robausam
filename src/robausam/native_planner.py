"""Bounded native planner transport; canonical serialization stays in the host."""
import json
from pathlib import Path
import struct
from .bootstrap import BootstrapStore,ROOT,load_harness
from .native_proof import NativeHarness,NativeProofStore,DEFAULT_RUST,LIMIT
from .registry import canonical,sha,file_sha
FIELDS=('contract','build','unit_verification','integration')

def pack_item(item):
	out=bytearray()
	def put(n):out.extend(struct.pack('>I',n))
	def text(s):
		if not isinstance(s,str):raise ValueError('string required')
		b=s.encode()
		if len(b)>1024*1024:raise ValueError('string limit')
		put(len(b));out.extend(b)
	def value(v):text(json.dumps(v,sort_keys=True,ensure_ascii=False,separators=(',',':'),allow_nan=False))
	def names(v):
		if not isinstance(v,list) or len(v)>256:raise ValueError('name list')
		put(len(v))
		for n in v:text(n)
	def keys(m):
		if not isinstance(m,dict) or len(m)>256:raise ValueError('key map')
		put(len(m))
		for n,k in m.items():
			text(n)
			if not isinstance(k,dict) or set(k)!=set(FIELDS):raise ValueError('key fields')
			for f in FIELDS:text(k[f])
	try:
		op=item['op']
		if op=='plan':
			r=item['request'];blocks=r['blocks']
			if not isinstance(blocks,list) or len(blocks)>256:raise ValueError('block list')
			put(1);value(r['toolchain']);value(r['verification_policy']);value(r.get('integration_tests'));put(len(blocks))
			for b in blocks:
				text(b['name']);value(b['ir']);value(b['contract']);value(b.get('tests'));names(b.get('dependencies',[]));names(b.get('interface_only',[]))
		elif op=='digest':put(2);text(item['kind']);value(item['value'])
		elif op=='changes':put(3);keys(item['old']);keys(item['new'])
		else:raise ValueError('operation')
	except (ValueError,TypeError,KeyError,OverflowError,UnicodeError):return struct.pack('>I',0)
	return bytes(out)

def encode(items):
	if len(items)>1024:raise ValueError('batch count')
	out=bytearray(struct.pack('>I',len(items)))
	for item in items:
		out.extend(pack_item(item))
		if len(out)>LIMIT:raise ValueError('batch limit')
	return bytes(out)

def decode(data,items):
	if len(data)>LIMIT:raise ValueError('result size')
	pos=0
	def take(n):
		nonlocal pos
		if pos+n>len(data):raise ValueError('truncated result')
		x=data[pos:pos+n];pos+=n;return x
	def count(maximum):
		n=struct.unpack('>I',take(4))[0]
		if n>maximum:raise ValueError('result count')
		return n
	def text():return take(count(1024*1024)).decode()
	if count(1024)!=len(items):raise ValueError('result count mismatch')
	out=[]
	for item in items:
		if count(1)==0:out.append({'ok':False});continue
		op=item['op']
		if op=='plan':
			v={}
			for _ in range(count(256)):
				n=text()
				if n in v:raise ValueError('duplicate result name')
				v[n]={f:text() for f in FIELDS}
		elif op=='changes':v={f:[text() for _ in range(count(256))] for f in FIELDS}
		elif op=='digest':v=text()
		else:raise ValueError('invalid accepted operation')
		out.append({'ok':True,'value':v})
	if pos!=len(data):raise ValueError('trailing result bytes')
	return out

class PlannerHarness(NativeHarness):
	def __init__(self,rust):
		super().__init__(rust);del self.fixtures
		self.reference_harness=load_harness('benchmarks/bootstrap/run.py');self.reference=self.reference_harness.reference
	def fixtures(self):
		h=self.reference_harness;rows=h.fixtures()
		for value in ('','a'*55,'a'*56,'a'*64,'a'*1000,{'𐀀':'💜','é':'\u0000\b\f\n\r\t','a':'"\\'},[0.0,-0.0,1e-100,1e100,9007199254740993]):
			rows.append({'op':'digest','kind':'native-fixture','value':value})
		rows.append(h.item(h.req([h.block('β'),h.block('a"\\\n',('β',)),h.block('💜',('β','a"\\\n'),('β',))])))
		rows.append(h.item(h.req([h.block('n%03d'%i,() if i==0 else ('n%03d'%(i-1),)) for i in reversed(range(256))])))
		rows.append(h.item(h.req([h.block('a',('b',)),h.block('b',('c',)),h.block('c',('a',))])))
		return rows
	def sandbox(self,path,items):return decode(self.raw(path,encode(items)),items)

class NativePlannerStore(NativeProofStore):
	def __init__(self,store,public_key,rust=DEFAULT_RUST):
		super().__init__(store,public_key,rust)
		rust_identity={k:v for k,v in self.identity.items() if k.startswith('rust') or k in ('target','linker_sha256','cc_sha256')}
		BootstrapStore.__init__(self,store,public_key,'planner')
		self.h=PlannerHarness(rust);self.case_count=625;self.artifact_name='planner-native'
		if len(self.h.fixtures())!=self.case_count:raise ValueError('unexpected native planner fixture count')
		self.source=ROOT/'bootstrap/specs/build-planner-native.robau';self.proposal=ROOT/'bootstrap/proposals/build_planner.rs'
		parent=ROOT/'bootstrap/specs/build-planner.robau';manifest=ROOT/'bootstrap/proposals/build-planner-native.json';m=json.loads(manifest.read_text())
		if m['source']!=str(self.source.relative_to(ROOT)) or m['proposal']!=str(self.proposal.relative_to(ROOT)) or m['source_sha256']!=file_sha(self.source) or m['proposal_sha256']!=file_sha(self.proposal) or m['parent_source_sha256']!=file_sha(parent) or m['target']!='rust-native-linux-x86_64':raise ValueError('native planner proposal binding mismatch')
		self.source_bytes=self.source.read_bytes();self.proposal_bytes=self.proposal.read_bytes()
		self.identity.update(rust_identity,source_sha256=sha(self.source_bytes),proposal_sha256=sha(self.proposal_bytes),parent_source_sha256=file_sha(parent),manifest_sha256=file_sha(manifest),native_adapter_sha256=file_sha(Path(__file__)),native_transport_sha256=file_sha(ROOT/'src/robausam/native_proof.py'),native_cases=self.case_count)
		self.key=sha(canonical(self.identity));self.entry=self.store/self.key
