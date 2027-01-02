//! Native effect authorization. No external crates or ambient effects.
use std::collections::{BTreeMap,BTreeSet};
use std::io::{self,Read,Write};
const MAX:usize=16*1024*1024;
type Map=BTreeMap<String,V>;
#[derive(Clone,Debug,Eq,PartialEq,Ord,PartialOrd)]
enum V{Bad,S(String),A(Vec<V>),M(Map),N(u32)}
impl V{
 fn m(&self)->Option<&Map>{if let V::M(x)=self{Some(x)}else{None}}
 fn a(&self)->Option<&[V]>{if let V::A(x)=self{Some(x)}else{None}}
 fn s(&self)->Option<&str>{if let V::S(x)=self{Some(x)}else{None}}
}
struct Reader<'a>{b:&'a[u8],p:usize}
impl<'a> Reader<'a>{
 fn take(&mut self,n:usize)->Result<&'a[u8],&'static str>{let end=self.p.checked_add(n).ok_or("overflow")?;let x=self.b.get(self.p..end).ok_or("truncated")?;self.p=end;Ok(x)}
 fn u32(&mut self,max:usize)->Result<usize,&'static str>{let x=u32::from_be_bytes(self.take(4)?.try_into().unwrap()) as usize;if x>max{Err("count")}else{Ok(x)}}
 fn str(&mut self)->Result<String,&'static str>{let n=self.u32(65536)?;String::from_utf8(self.take(n)?.to_vec()).map_err(|_|"utf8")}
 fn val(&mut self,d:usize)->Result<V,&'static str>{
  if d>32{return Err("depth")}
  match self.take(1)?[0]{
   0=>Ok(V::Bad),1=>Ok(V::S(self.str()?)),
   2=>{let n=self.u32(65536)?;let mut a=Vec::new();for _ in 0..n{a.push(self.val(d+1)?);}Ok(V::A(a))},
   3=>{let n=self.u32(65536)?;let mut m=Map::new();for _ in 0..n{let k=self.str()?;if m.insert(k,self.val(d+1)?).is_some(){return Err("duplicate key")}}Ok(V::M(m))},
   _=>Err("tag")
  }
 }
}
fn put(o:&mut Vec<u8>,n:usize){o.extend_from_slice(&(n as u32).to_be_bytes());}
fn string(o:&mut Vec<u8>,s:&str){put(o,s.len());o.extend_from_slice(s.as_bytes());}
fn emit(o:&mut Vec<u8>,v:&V){match v{
 V::Bad=>o.push(0),V::S(s)=>{o.push(1);string(o,s)},V::A(a)=>{o.push(2);put(o,a.len());for v in a{emit(o,v)}},V::M(m)=>{o.push(3);put(o,m.len());for(k,v)in m{string(o,k);emit(o,v)}},V::N(n)=>{o.push(4);put(o,*n as usize)}
}}
fn s(x:&str)->V{V::S(x.to_owned())}
fn fields(m:&Map,keys:&[&str])->bool{m.len()==keys.len()&&keys.iter().all(|k|m.contains_key(*k))}
fn get<'a>(m:&'a Map,k:&str)->Option<&'a str>{m.get(k)?.s()}
fn hash(x:&str)->bool{x.len()==64&&x.bytes().all(|c|c.is_ascii_digit()||(b'a'..=b'f').contains(&c))}
fn name(x:&str)->bool{!x.is_empty()&&x.len()<=64&&x.as_bytes()[0].is_ascii_lowercase()&&x.bytes().all(|c|c.is_ascii_lowercase()||c.is_ascii_digit()||b"_-".contains(&c))}
fn artifact(x:&str)->bool{!x.is_empty()&&x.len()<=80&&x!="."&&x!=".."&&x.bytes().all(|c|c.is_ascii_alphanumeric()||b"_.-".contains(&c))}
fn builder(x:&str)->bool{matches!(x,"python-bytecode-v1"|"rust-native-v1")}
fn suite(x:&str)->bool{matches!(x,"planner-v1"|"proof-v1"|"effects-v1"|"coordinator-v1")}
fn capability(v:&V,n:&str)->Option<V>{
 let m=v.m()?;if get(m,"component")?!=n{return None}
 let ok=match get(m,"kind")?{
 "cache.read"=>fields(m,&["kind","component","profile"])&&get(m,"profile")?=="signed-bootstrap-cache-v1",
 "compiler.invoke"=>fields(m,&["kind","component","builder"])&&builder(get(m,"builder")?),
 "sandbox.execute"=>fields(m,&["kind","component","suite","sandbox"])&&suite(get(m,"suite")?)&&get(m,"sandbox")?=="network-none-v1",
 "artifact.publish"=>fields(m,&["kind","component","receipt_schema"])&&get(m,"receipt_schema")?=="robausam-bootstrap-store-v1",_=>false};
 if ok{Some(v.clone())}else{None}
}
struct Policy{source:Option<String>,receipt:Option<String>,caps:BTreeSet<V>}
fn policy(v:&V,schema:&str)->Option<BTreeMap<String,Policy>>{
 let m=v.m()?;if !fields(m,&["schema","components"])||get(m,"schema")?!=schema{return None}
 let rows=m.get("components")?.a()?;if rows.len()>256{return None}
 let mut result=BTreeMap::new();
 for row in rows{
  let x=row.m()?;if x.keys().any(|k|!matches!(k.as_str(),"component"|"capabilities"|"source_sha256"|"bootstrap_receipt_key")){return None}
  let n=get(x,"component")?;if !name(n){return None}
  let opt=|k:&str|->Option<Option<String>>{match x.get(k){None=>Some(None),Some(v)=>{let y=v.s()?;if hash(y){Some(Some(y.into()))}else{None}}}};
  let source=opt("source_sha256")?;let receipt=opt("bootstrap_receipt_key")?;
  let c=x.get("capabilities")?.a()?;if c.len()>16{return None}
  let mut caps=BTreeSet::new();for v in c{if !caps.insert(capability(v,n)?){return None}}
  if result.insert(n.into(),Policy{source,receipt,caps}).is_some(){return None}
 }
 Some(result)
}
fn action<'a>(actions:&'a[V],i:usize,n:&str,op:&str,keys:&[&str])->Option<&'a Map>{
 let a=actions.get(i)?.m()?;if !fields(a,keys)||get(a,"action")?!=op||get(a,"component")?!=n{return None}Some(a)
}
fn record(i:usize,kind:&str,n:&str,r:&str,k:&str,a:&str,extra:&[(&str,V)])->V{
 let mut m=Map::new();
 for (key,val) in [("sequence",V::N(i as u32)),("kind",s(kind)),("component",s(n)),("bootstrap_receipt_key",s(r)),("build_key",s(k)),("artifact",s(a))]{m.insert(key.into(),val);}
 for (key,val) in extra{m.insert((*key).into(),val.clone());}
 V::M(m)
}
fn authorize(item:&V)->Option<V>{
 let item=item.m()?;if !fields(item,&["op","request"])||get(item,"op")?!="authorize"{return None}
 let r=item.get("request")?.m()?;if !fields(r,&["schema","plan","source_effects","host_grants","verified","sandbox_policy_sha256"])||get(r,"schema")?!="robausam-effect-request-v1"{return None}
 let sandbox=get(r,"sandbox_policy_sha256")?;if !hash(sandbox){return None}
 let p=r.get("plan")?.m()?;if !fields(p,&["schema","order","actions"])||get(p,"schema")?!="robausam-build-actions-v1"{return None}
 let order=p.get("order")?.a()?;let acts=p.get("actions")?.a()?;if order.len()>256||acts.len()>1024{return None}
 let mut names=BTreeSet::new();for v in order{let n=v.s()?;if !name(n)||!names.insert(n){return None}}
 let src=policy(r.get("source_effects")?,"robausam-source-effects-v1")?;
 let host=policy(r.get("host_grants")?,"robausam-host-grants-v1")?;
 if src.keys().map(String::as_str).collect::<BTreeSet<_>>()!=names||host.keys().map(String::as_str).collect::<BTreeSet<_>>()!=names{return None}
 for n in &names{
  let d=&src[*n];let g=&host[*n];if d.source.is_none()||d.receipt.is_none()||!g.caps.is_subset(&d.caps)||g.source.as_ref().is_some_and(|x|Some(x)!=d.source.as_ref())||g.receipt.as_ref().is_some_and(|x|Some(x)!=d.receipt.as_ref()){return None}
 }
 let verified=r.get("verified")?.m()?;
 for(n,v)in verified{let v=v.m()?;if !names.contains(n.as_str())||!fields(v,&["receipt_sha256","artifact_sha256"])||!hash(get(v,"receipt_sha256")?)||!hash(get(v,"artifact_sha256")?){return None}}
 let mut i=0;let mut result=Vec::new();let mut used=BTreeSet::new();
 for n in order{
  let n=n.s()?;let d=&src[n];let g=&host[n];let receipt=d.receipt.as_deref()?;
  let require=|kind:&str,extra:&[(&str,V)]|->bool{
   let mut m=Map::new();m.insert("kind".into(),s(kind));m.insert("component".into(),s(n));for(k,v)in extra{m.insert((*k).into(),v.clone());}
   let c=V::M(m);d.caps.contains(&c)&&g.caps.contains(&c)
  };
  let a=acts.get(i)?.m()?;let op=get(a,"action")?;let key=get(a,"key")?;let art=get(a,"artifact")?;
  if !hash(key)||!artifact(art){return None}
  if op=="reuse-verified"{
   action(acts,i,n,op,&["action","component","key","artifact"])?;
   let v=verified.get(n)?.m()?;let profile="signed-bootstrap-cache-v1";
   if !require("cache.read",&[("profile",s(profile))]){return None}
   result.push(record(i,"cache.read",n,receipt,key,art,&[("profile",s(profile)),("receipt_sha256",s(get(v,"receipt_sha256")?)),("artifact_sha256",s(get(v,"artifact_sha256")?))]));i+=1;used.insert(n);
  }else{
   action(acts,i,n,op,&["action","component","key","source_sha256","artifact","builder"])?;
   let b=get(a,"builder")?;let source=get(a,"source_sha256")?;
   if !builder(b)||op!=if b=="rust-native-v1"{"compile-rust-native"}else{"compile-python-bytecode"}||Some(source)!=d.source.as_deref()||!require("compiler.invoke",&[("builder",s(b))]){return None}
   result.push(record(i,"compiler.invoke",n,receipt,key,art,&[("source_sha256",s(source)),("builder",s(b))]));i+=1;
   let t=action(acts,i,n,"test-component",&["action","component","key","tests"])?;let suite=get(t,"tests")?;
   if get(t,"key")?!=key||!require("sandbox.execute",&[("suite",s(suite)),("sandbox",s("network-none-v1"))]){return None}
   result.push(record(i,"sandbox.execute",n,receipt,key,art,&[("suite",s(suite)),("sandbox",s("network-none-v1")),("sandbox_policy_sha256",s(sandbox))]));i+=1;
   let q=action(acts,i,n,"publish-successor",&["action","component","key","artifact"])?;let schema="robausam-bootstrap-store-v1";
   if get(q,"key")?!=key||get(q,"artifact")?!=art||!require("artifact.publish",&[("receipt_schema",s(schema))]){return None}
   result.push(record(i,"artifact.publish",n,receipt,key,art,&[("receipt_schema",s(schema))]));i+=1;
  }
 }
 if i!=acts.len()||used!=verified.keys().map(String::as_str).collect::<BTreeSet<_>>(){return None}
 Some(V::A(result))
}
fn authorize_application(item:&V)->Option<V>{
 let item=item.m()?;if !fields(item,&["op","request"])||get(item,"op")?!="authorize-application"{return None}
 let r=item.get("request")?.m()?;if !fields(r,&["schema","declaration","grant","verified","revocations"])||get(r,"schema")?!="robausam-application-effect-request-v1"{return None}
 let d=r.get("declaration")?.m()?;let g=r.get("grant")?.m()?;let v=r.get("verified")?.m()?;let l=r.get("revocations")?.m()?;
 let cap="filesystem.statvfs.read-v1";
 if !fields(d,&["capability","resource","source_sha256"])||get(d,"capability")?!=cap{return None}
 let resource=get(d,"resource")?;let source=get(d,"source_sha256")?;
 if !name(resource)||resource.len()>32||!hash(source){return None}
 let ids=["source_sha256","receipt_key","artifact_sha256"];
 if !fields(g,&["capability","resource","source_sha256","receipt_key","artifact_sha256","path_sha256"])||get(g,"capability")?!=cap||get(g,"resource")?!=resource||!hash(get(g,"path_sha256")?)||!fields(v,&ids)||get(v,"source_sha256")?!=source{return None}
 for k in ids{let x=get(v,k)?;if !hash(x)||get(g,k)?!=x{return None}}
 if !fields(l,&["ledger_sha256","revoked_sources"])||!hash(get(l,"ledger_sha256")?){return None}
 let revoked=l.get("revoked_sources")?.a()?;if revoked.len()>1024{return None}
 let mut last:Option<&str>=None;
 for x in revoked{let x=x.s()?;if !hash(x)||x==source||last.is_some_and(|p|p>=x){return None}last=Some(x)}
 let mut m=v.clone();m.insert("sequence".into(),V::N(0));m.insert("kind".into(),s(cap));m.insert("resource".into(),s(resource));m.insert("path_sha256".into(),s(get(g,"path_sha256")?));m.insert("ledger_sha256".into(),s(get(l,"ledger_sha256")?));
 Some(V::A(vec![V::M(m)]))
}
fn run(data:&[u8])->Result<Vec<u8>,&'static str>{
 let mut r=Reader{b:data,p:0};let n=r.u32(1024)?;let mut out=Vec::new();put(&mut out,n);
 for _ in 0..n{let v=r.val(0)?;match if v.m().and_then(|m|get(m,"op"))==Some("authorize-application"){authorize_application(&v)}else{authorize(&v)}{None=>out.push(0),Some(a)=>{out.push(1);emit(&mut out,&a)}}if out.len()>MAX{return Err("output limit")}}
 if r.p!=data.len(){return Err("trailing bytes")}Ok(out)
}
fn main()->Result<(),Box<dyn std::error::Error>>{
 let mut data=Vec::new();io::stdin().take((MAX+1) as u64).read_to_end(&mut data)?;if data.len()>MAX{return Err("input limit".into())}
 io::stdout().write_all(&run(&data).map_err(io::Error::other)?)?;Ok(())
}
