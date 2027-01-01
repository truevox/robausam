"""Experimental native proof generator, source-bound signed store and transport.

Rust is the approved executable target. The handwritten host remains responsible
for transport, build, sandboxing and signature validation. The Python reference
still checks every generated record before the solver receives it.
"""
import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
from .bootstrap import BootstrapStore, ROOT, load_harness
from .registry import canonical, sha, file_sha

LIMIT=16*1024*1024
FIELDS=('input_domain','output_domain','request_pre','request_post','candidate_pre','candidate_post')
DEFAULT_RUST=Path('/tmp/robausam-rust.qRe2P6/rust-wrapper')


def encode(items):
	if len(items)>1024:raise ValueError('native request count limit')
	out=bytearray(struct.pack('>I',len(items)))
	def string(s):
		b=s.encode('utf-8')
		if len(b)>65536:raise ValueError('native string limit')
		out.extend(struct.pack('>I',len(b)));out.extend(b)
	for p in items:
		if set(p)!={'inputs','outputs',*FIELDS}:raise ValueError('unexpected prepared request fields')
		for k in ('inputs','outputs'):
			e=p[k]
			if not 1<=len(e)<=8:raise ValueError('native environment limit')
			out.extend(struct.pack('>I',len(e)))
			for row in e:
				if len(row)!=3:raise ValueError('invalid environment row')
				for s in row:string(s)
		for k in FIELDS:string(p[k])
		if len(out)>LIMIT:raise ValueError('native batch size limit')
	return bytes(out)


def decode(data,expected_count):
	if len(data)>LIMIT:raise ValueError('native result size limit')
	pos=0
	def take(n):
		nonlocal pos
		if pos+n>len(data):raise ValueError('truncated native result')
		v=data[pos:pos+n];pos+=n;return v
	def count(maximum):
		n=struct.unpack('>I',take(4))[0]
		if n>maximum:raise ValueError('native result count limit')
		return n
	def string():return take(count(LIMIT)).decode('utf-8')
	if count(1024)!=expected_count:raise ValueError('native result count mismatch')
	out=[]
	for _ in range(expected_count):
		if count(4)!=4:raise ValueError('native obligation count mismatch')
		rows=[]
		for _ in range(4):
			name=string();env=[[string(),string(),string()] for _ in range(count(16))];rows.append([name,env,string(),string(),string()])
		out.append(rows)
	if pos!=len(data):raise ValueError('trailing native result bytes')
	return out


class NativeHarness:
	def __init__(self,rust):
		self.rust=Path(rust).absolute();self.reference_harness=load_harness('benchmarks/proof-bootstrap/harness.py')
		for name in ('fixtures','reference','pack','encode','decode'):setattr(self,name,getattr(self.reference_harness,name))
		self.compile_calls=0;self.execution_calls=0
	def compile_candidate(self,src,dst):
		self.compile_calls+=1
		subprocess.run([str(self.rust),'--edition=2021','--crate-name','robau_proof','-C','opt-level=2','-C','debuginfo=0','-C','panic=abort','--remap-path-prefix',str(src.parent)+'=/robausam/bootstrap',str(src),'-o',str(dst)],check=True,capture_output=True,timeout=60)
	def raw(self,path,data):
		self.execution_calls+=1
		# The artifact is a checked private snapshot; executable permission is
		# needed after BootstrapStore copies its verified bytes into scratch.
		path.chmod(0o500)
		cmd=['bwrap','--unshare-all','--die-with-parent','--new-session','--ro-bind','/usr','/usr','--ro-bind','/lib','/lib','--ro-bind','/lib64','/lib64','--proc','/proc','--dev','/dev','--tmpfs','/tmp','--clearenv','--ro-bind',str(path),'/tmp/proof','/tmp/proof']
		return subprocess.run(cmd,input=data,capture_output=True,check=True,timeout=30).stdout
	def sandbox(self,path,items):return decode(self.raw(path,encode(items)),len(items))


class NativeProofStore(BootstrapStore):
	def __init__(self,store,public_key,rust=DEFAULT_RUST):
		super().__init__(store,public_key,'proof')
		self.artifact_name='proof-native';self.h=NativeHarness(rust)
		manifest=ROOT/'bootstrap/proposals/proof-obligations-native.json';m=json.loads(manifest.read_text())
		self.source=ROOT/'bootstrap/specs/proof-obligations-native.robau';self.proposal=ROOT/'bootstrap/proposals/proof_obligations.rs'
		parent=ROOT/'bootstrap/specs/proof-obligations.robau'
		if m['source']!=str(self.source.relative_to(ROOT)) or m['proposal']!=str(self.proposal.relative_to(ROOT)) or m['source_sha256']!=file_sha(self.source) or m['proposal_sha256']!=file_sha(self.proposal) or m['parent_source_sha256']!=file_sha(parent) or m['target']!='rust-native-linux-x86_64':raise ValueError('native proposal binding mismatch')
		self.source_bytes=self.source.read_bytes();self.proposal_bytes=self.proposal.read_bytes()
		# Pin the selected private rustc installation, including the actual
		# sysroot libraries used by this local prototype, not just the wrapper.
		r=self.h.rust;root=r.parent/'root/usr';compiler=root/'bin/rustc';libs=root/'lib/rustlib/x86_64-unknown-linux-gnu/lib';manifest_tools=r.parent/'manifest.txt'
		if not compiler.is_file() or not libs.is_dir():raise ValueError('expected pinned local Rust toolchain layout')
		tool_files={str(p.relative_to(root)):file_sha(p) for p in sorted(libs.iterdir()) if p.is_file()}
		tool_files.update({str(p.relative_to(root)):file_sha(p) for p in sorted((root/'lib/x86_64-linux-gnu').glob('*.so*')) if p.is_file()})
		self.identity.update(target='rust-native-linux-x86_64',source_sha256=sha(self.source_bytes),proposal_sha256=sha(self.proposal_bytes),parent_source_sha256=file_sha(parent),manifest_sha256=file_sha(manifest),native_adapter_sha256=file_sha(Path(__file__)),rust_wrapper_sha256=file_sha(r),rustc_sha256=file_sha(compiler),rust_sysroot_sha256=sha(canonical(tool_files)),rust_manifest_sha256=file_sha(manifest_tools),rust_version=subprocess.run([str(r),'--version'],capture_output=True,text=True,check=True,timeout=10).stdout.strip(),linker_sha256=file_sha(Path(shutil.which('ld')).resolve()),cc_sha256=file_sha(Path(shutil.which('cc')).resolve()))
		self.key=sha(canonical(self.identity));self.entry=self.store/self.key
	def build(self,private_key=None,*,effect_authorization=None):
		if effect_authorization is not None:raise ValueError('native builder not yet in generated graph effect vocabulary')
		return super().build(private_key)
	def verified_bytes(self):
		r,b=super().verified_bytes()
		if r['effect_authorization'] is not None:raise ValueError('unexpected native effect authorization')
		return r,b


def main():
	p=argparse.ArgumentParser();p.add_argument('command',choices=('build','verify'));p.add_argument('--store',type=Path,required=True);p.add_argument('--public-key',type=Path,required=True);p.add_argument('--private-key',type=Path);p.add_argument('--rust',type=Path,default=DEFAULT_RUST);a=p.parse_args();store=NativeProofStore(a.store,a.public_key,a.rust);print(json.dumps(store.build(a.private_key) if a.command=='build' else store.verify(),indent=2))
if __name__=='__main__':main()
