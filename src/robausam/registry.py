"""Experimental structured capability discovery for reviewed i64 floor blocks.

SQLite is an index, never an authority. Signed receipt metadata plus artifact
integrity and a bounded symbolic contract check are required for selection.
The local signer is trusted; this is not remote attestation or a general solver.
"""
from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import subprocess

MIN, MAX = -(2**63), 2**63-1
SCHEMA = 'robausam-floor-i64-v1'
SOURCE = re.compile(r'# PURPOSE\nGiven a signed 64-bit integer X, return (0|[1-9][0-9]{0,2}) if X is less than \1; otherwise return X\.\n')


def canonical(value):
	return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def sha(data):
	return hashlib.sha256(data).hexdigest()


def file_sha(path):
	return sha(path.read_bytes())


def safe_file(root, name):
	if Path(name).name != name or name in ('', '.', '..'):
		raise ValueError('invalid file name')
	p = root / name
	if p.is_symlink() or not p.is_file():
		raise ValueError('missing or unsafe file: '+name)
	return p


@dataclass(frozen=True)
class Query:
	input_type: str = 'i64'
	output_type: str = 'i64'
	platform: str = 'linux-x86_64'
	abi: str = 'C'
	allowed_effects: tuple = ()
	input_min: int = MIN
	input_max: int = MAX
	output_min: int | None = None
	output_max: int | None = None
	nondecreasing_input: bool = False  # result >= input, not monotonicity
	exact_floor: int | None = None

	def __post_init__(self):
		for n in (self.input_min,self.input_max,self.output_min,self.output_max,self.exact_floor):
			if n is not None and (type(n) is not int or not MIN <= n <= MAX):
				raise ValueError('expected signed i64 integer')
		if self.input_min > self.input_max or (self.output_min is not None and self.output_max is not None and self.output_min > self.output_max):
			raise ValueError('empty interval')
		if self.output_min is None and self.output_max is None and not self.nondecreasing_input and self.exact_floor is None:
			# Signature-only search is discovery, not authorization to select.
			pass


def contract_matches(q, m):
	"""Exact decision procedure for f(x)=max(k,x), on an integer interval.
	For exact-function comparison, max(a,x)=max(b,x) throughout iff a=b
	or the interval starts at or above both thresholds. Unknown schema rejects.
	"""
	if m['schema'] != SCHEMA or (m['input_type'],m['output_type'],m['platform'],m['abi']) != (q.input_type,q.output_type,q.platform,q.abi): return False
	if not set(m['effects']) <= set(q.allowed_effects): return False
	if m['input_min'] > q.input_min or m['input_max'] < q.input_max: return False
	k=m['threshold']
	if q.output_min is not None and max(k,q.input_min) < q.output_min: return False
	if q.output_max is not None and max(k,q.input_max) > q.output_max: return False
	# Every floor operation is >= input for all integers by definition.
	if q.exact_floor is not None and k != q.exact_floor and q.input_min < max(k,q.exact_floor): return False
	return True


def openssl(args, data=None):
	return subprocess.run(['openssl',*map(str,args)],input=data,capture_output=True,timeout=10,check=True).stdout


def derive(entry):
	"""Review/import only local trusted receipts from the pinned component demo.
	Do not infer semantics from description text or accept arbitrary self-declared metadata.
	"""
	if entry.is_symlink() or not entry.is_dir(): raise ValueError('unsafe entry')
	r=json.loads(safe_file(entry,'receipt.json').read_text())
	if r['kind']!='block' or r['status']!='verified-local-demo' or entry.name!=r['key']: raise ValueError('not a trusted demo block receipt')
	for name,h in r['files'].items():
		if file_sha(safe_file(entry,name))!=h: raise ValueError('artifact integrity mismatch: '+name)
	for n in ('source.robau','source.ace','ape.xml','block.quod','block.rs','proof.txt','lib.rs'):
		if n not in r['files']: raise ValueError('missing evidence: '+n)
	m=SOURCE.fullmatch(safe_file(entry,'source.robau').read_text())
	if not m: raise ValueError('unsupported source')
	k=int(m[1]); expected=f'fn floor_value(x: int) -> int\n  requires {MIN} <= x <= {MAX}\n  ensures x < {k} ==> result == {k}\n  ensures x >= {k} ==> result == x\n{{ if x < {k} {{ {k} }} else {{ x }} }}\n'
	if safe_file(entry,'block.quod').read_text()!=expected: raise ValueError('contract mismatch')
	proof=safe_file(entry,'proof.txt').read_text().strip()
	if not re.search(r'\b2 proof obligation\(s\) proved\b',proof) or '1 of 1 contract(s) determine their result' not in proof or re.search(r'\b(warning|unknown|timeout|rejected|failed)\b',proof,re.I): raise ValueError('proof not accepted')
	if proof!=r['evidence']['proof']: raise ValueError('proof mismatch')
	libs=[n for n in r['files'] if re.fullmatch(r'libfloor_[ab]\.so',n)]
	if len(libs)!=1: raise ValueError('unsupported library')
	lib=libs[0]; symbol=lib[3:-3]
	if safe_file(entry,'lib.rs').read_text()!=f'#[path="block.rs"] mod block;\n#[no_mangle]\npub extern "C" fn {symbol}(x: i64) -> i64 {{ block::floor_value(x) }}\n': raise ValueError('unexpected ABI adapter')
	cases=r['evidence']['cases']; required={MIN,MIN+1,-1000,-1,0,1,k-1,k,k+1,1000,MAX-1,MAX}
	if {x for x,y in cases}!=required or any(y!=max(k,x) for x,y in cases): raise ValueError('unit evidence mismatch')
	return {'schema':SCHEMA,'description':f'Floor an integer at {k}; return max(input, {k}).','input_type':'i64','output_type':'i64','platform':'linux-x86_64','abi':'C','effects':[],'input_min':MIN,'input_max':MAX,'threshold':k,'dependencies':[],'artifact':lib,'symbol':symbol,'artifact_sha256':r['files'][lib],'artifact_bytes':safe_file(entry,lib).stat().st_size,'receipt_sha256':file_sha(entry/'receipt.json'),'source_sha256':r['files']['source.robau'],'receipt_key':r['key'],'verification':'reviewed-local-demo','unit_cases':len(cases),'toolchain':r['identity']['tools']}


class Registry:
	def __init__(self, db, cache, public_key):
		self.cache=Path(cache).resolve(); self.public_key=Path(public_key).resolve()
		self.db=sqlite3.connect(db)
		self.db.execute('CREATE TABLE IF NOT EXISTS capabilities (id TEXT PRIMARY KEY, input_type TEXT NOT NULL, output_type TEXT NOT NULL, platform TEXT NOT NULL, abi TEXT NOT NULL, manifest BLOB NOT NULL, signature BLOB NOT NULL)')
		self.db.execute('CREATE INDEX IF NOT EXISTS signature_index ON capabilities(input_type,output_type,platform,abi)')
		self.db.execute('CREATE TABLE IF NOT EXISTS revoked (id TEXT PRIMARY KEY)'); self.db.commit()

	def register(self, entry, private_key):
		import tempfile
		entry=Path(entry)
		if entry.parent.resolve()!=self.cache: raise ValueError('entry outside trusted cache')
		m=derive(entry); payload=canonical(m); ident=sha(payload)
		with tempfile.TemporaryDirectory() as tmp:
			p=Path(tmp)/'manifest'; p.write_bytes(payload)
			sig=openssl(['pkeyutl','-sign','-rawin','-inkey',private_key,'-in',p])
			self._verify(payload,sig)
		with self.db:
			self.db.execute('INSERT OR IGNORE INTO capabilities VALUES (?,?,?,?,?,?,?)',(ident,m['input_type'],m['output_type'],m['platform'],m['abi'],payload,sig))
		return ident

	def _verify(self,payload,sig):
		import tempfile
		with tempfile.TemporaryDirectory() as t:
			p=Path(t)/'manifest'; s=Path(t)/'signature'; p.write_bytes(payload); s.write_bytes(sig)
			try: openssl(['pkeyutl','-verify','-rawin','-pubin','-inkey',self.public_key,'-in',p,'-sigfile',s])
			except subprocess.CalledProcessError as e: raise ValueError('untrusted signature') from e

	def revoke(self,ident):
		with self.db: self.db.execute('INSERT OR IGNORE INTO revoked VALUES (?)',(ident,))

	def search(self,q):
		results=[]; rejected=[]
		rows=self.db.execute('SELECT id,manifest,signature FROM capabilities WHERE input_type=? AND output_type=? AND platform=? AND abi=? AND id NOT IN (SELECT id FROM revoked)',(q.input_type,q.output_type,q.platform,q.abi))
		for ident,payload,sig in rows:
			try:
				if sha(payload)!=ident: raise ValueError('manifest identity mismatch')
				self._verify(payload,sig); m=json.loads(payload)
				if canonical(m)!=payload: raise ValueError('noncanonical manifest')
				if not re.fullmatch('[0-9a-f]{64}',m['receipt_key']): raise ValueError('invalid receipt key')
				if derive(self.cache/m['receipt_key'])!=m: raise ValueError('receipt/metadata mismatch')
				if contract_matches(q,m): results.append({'id':ident,**m})
			except (ValueError,KeyError,TypeError,OSError,subprocess.SubprocessError) as e: rejected.append({'id':ident,'reason':str(e)})
		return sorted(results,key=lambda m:(m['artifact_bytes'],m['id'])),rejected

	def search_typed(self, request, solver):
		"""General contract query over the existing reviewed floor-only importer.

		Never promote arbitrary contracts to signed capabilities. First reuse the
		legacy signature/evidence checks, then prove contract compatibility.
		"""
		from .contracts import compatibility, floor_contract
		if len(request.inputs)!=1 or len(request.outputs)!=1:
			return [],[{'reason':'no registered component of this signature'}]
		query=Query(input_type=request.inputs[0],output_type=request.outputs[0],platform=request.platform,abi=request.abi,allowed_effects=request.effects)
		candidates,rejected=self.search(query); accepted=[]
		for m in candidates:
			proof=compatibility(request,floor_contract(m['threshold']),solver)
			if proof['status']=='compatible':accepted.append({'manifest':m,'compatibility':proof})
			else:rejected.append({'id':m['id'],'compatibility':proof})
		return accepted,rejected
