//! Native v1 build identity planner. Canonical opaque JSON values come from host.
use std::collections::{BTreeMap,BTreeSet};
use std::io::{self,Read,Write};
const MAX:usize=16*1024*1024;
const FIELDS:[&str;4]=["contract","build","unit_verification","integration"];
const K:[u32;64]=[
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
fn sha256(data:&[u8])->String{
 let mut h=[0x6a09e667u32,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
 let mut p=data.to_vec();p.push(0x80);while p.len()%64!=56{p.push(0)}p.extend_from_slice(&((data.len() as u64)*8).to_be_bytes());
 for block in p.chunks_exact(64){
  let mut w=[0u32;64];for(i,c)in block.chunks_exact(4).enumerate(){w[i]=u32::from_be_bytes(c.try_into().unwrap())}
  for i in 16..64{let x=w[i-15];let y=w[i-2];w[i]=w[i-16].wrapping_add(x.rotate_right(7)^x.rotate_right(18)^(x>>3)).wrapping_add(w[i-7]).wrapping_add(y.rotate_right(17)^y.rotate_right(19)^(y>>10));}
  let [mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut z]=h;
  for i in 0..64{let t=z.wrapping_add(e.rotate_right(6)^e.rotate_right(11)^e.rotate_right(25)).wrapping_add((e&f)^(!e&g)).wrapping_add(K[i]).wrapping_add(w[i]);let u=(a.rotate_right(2)^a.rotate_right(13)^a.rotate_right(22)).wrapping_add((a&b)^(a&c)^(b&c));z=g;g=f;f=e;e=d.wrapping_add(t);d=c;c=b;b=a;a=t.wrapping_add(u);}
  for(i,x)in[a,b,c,d,e,f,g,z].iter().enumerate(){h[i]=h[i].wrapping_add(*x)}
 }
 h.iter().map(|x|format!("{x:08x}")).collect()
}
fn quote(s:&str)->String{
 let mut o=String::from("\"");
 for c in s.chars(){match c{'"'=>o.push_str("\\\""),'\\'=>o.push_str("\\\\"),'\u{8}'=>o.push_str("\\b"),'\u{c}'=>o.push_str("\\f"),'\n'=>o.push_str("\\n"),'\r'=>o.push_str("\\r"),'\t'=>o.push_str("\\t"),c if (c as u32)<32=>o.push_str(&format!("\\u{:04x}",c as u32)),c=>o.push(c)}}o.push('"');o
}
fn arr(xs:&[&str])->String{format!("[{}]",xs.join(","))}
fn object(xs:&BTreeMap<String,String>)->String{format!("{{{}}}",xs.iter().map(|(k,v)|format!("{}:{}",quote(k),v)).collect::<Vec<_>>().join(","))}
fn digest(kind:&str,value:&str)->String{sha256(arr(&["\"robausam-key-v1\"",&quote(kind),value]).as_bytes())}
struct R<'a>{b:&'a[u8],p:usize}
impl<'a> R<'a>{
 fn take(&mut self,n:usize)->Result<&'a[u8],&'static str>{let e=self.p.checked_add(n).ok_or("overflow")?;let b=self.b.get(self.p..e).ok_or("truncated")?;self.p=e;Ok(b)}
 fn num(&mut self,max:usize)->Result<usize,&'static str>{let n=u32::from_be_bytes(self.take(4)?.try_into().unwrap())as usize;if n>max{Err("count")}else{Ok(n)}}
 fn text(&mut self)->Result<String,&'static str>{let n=self.num(1024*1024)?;String::from_utf8(self.take(n)?.to_vec()).map_err(|_|"utf8")}
 fn strings(&mut self)->Result<Vec<String>,&'static str>{let n=self.num(256)?;(0..n).map(|_|self.text()).collect()}
}
fn put(o:&mut Vec<u8>,n:usize){o.extend_from_slice(&(n as u32).to_be_bytes())}
fn text(o:&mut Vec<u8>,s:&str){put(o,s.len());o.extend_from_slice(s.as_bytes())}
type Keys=[String;4];type KeyMap=BTreeMap<String,Keys>;
struct Block{name:String,ir:String,contract:String,tests:String,deps:Vec<String>,iface:Vec<String>}
fn plan(blocks:Vec<Block>,tool:&str,policy:&str,tests:&str)->Option<KeyMap>{
 let mut map=BTreeMap::new();for b in blocks{if map.insert(b.name.clone(),b).is_some(){return None}}
 for b in map.values(){let ds:BTreeSet<_>=b.deps.iter().collect();if ds.len()!=b.deps.len()||b.iface.iter().any(|d|!ds.contains(d))||b.deps.iter().any(|d|!map.contains_key(d)){return None}}
 let mut result:KeyMap=BTreeMap::new();
 while result.len()!=map.len(){
  let ready:Vec<_>=map.values().filter(|b|!result.contains_key(&b.name)&&b.deps.iter().all(|d|result.contains_key(d))).collect();
  if ready.is_empty(){return None}
  for b in ready{
   let name=quote(&b.name);let c=digest("contract",&arr(&[&name,&b.contract,tool]));let mut deps=BTreeMap::new();let mut integrations=BTreeMap::new();
   for d in &b.deps{let k=&result[d];let interface=b.iface.contains(d);deps.insert(d.clone(),arr(&[if interface{"\"interface\""}else{"\"coupled\""},&quote(&k[if interface{0}else{1}]) ]));integrations.insert(d.clone(),quote(&k[3]));}
   let build=digest("build",&arr(&[&name,&b.ir,&quote(&c),&object(&deps),tool]));
   let unit=digest("unit-verification",&arr(&[&quote(&build),&b.tests,policy]));
   let integration=digest("integration",&arr(&[&quote(&build),&quote(&unit),&object(&integrations),tests,policy]));
   result.insert(b.name.clone(),[c,build,unit,integration]);
  }
 }
 Some(result)
}
fn map_in(r:&mut R)->Result<Option<KeyMap>,&'static str>{let n=r.num(256)?;let mut m=KeyMap::new();for _ in 0..n{let k=r.text()?;let v=[r.text()?,r.text()?,r.text()?,r.text()?];if m.insert(k,v).is_some(){return Ok(None)}}Ok(Some(m))}
fn run(data:&[u8])->Result<Vec<u8>,&'static str>{
 let mut r=R{b:data,p:0};let n=r.num(1024)?;let mut o=Vec::new();put(&mut o,n);
 for _ in 0..n{
  match r.num(3)?{
   0=>put(&mut o,0),
   1=>{let tool=r.text()?;let policy=r.text()?;let tests=r.text()?;let n=r.num(256)?;let mut bs=Vec::new();for _ in 0..n{bs.push(Block{name:r.text()?,ir:r.text()?,contract:r.text()?,tests:r.text()?,deps:r.strings()?,iface:r.strings()?})}
    match plan(bs,&tool,&policy,&tests){None=>put(&mut o,0),Some(m)=>{put(&mut o,1);put(&mut o,m.len());for(k,v)in m{text(&mut o,&k);for x in v{text(&mut o,&x)}}}}
   },
   2=>{let kind=r.text()?;let value=r.text()?;put(&mut o,1);text(&mut o,&digest(&kind,&value))},
   3=>{let old=map_in(&mut r)?;let new=map_in(&mut r)?;match(old,new){(Some(old),Some(new))=>{put(&mut o,1);for i in 0..FIELDS.len(){let names:Vec<_>=new.iter().filter(|(n,k)|old.get(*n).map_or(true,|x|x[i]!=k[i])).map(|(n,_)|n).collect();put(&mut o,names.len());for n in names{text(&mut o,n)}}},_=>put(&mut o,0)}},
   _=>unreachable!()
  }
  if o.len()>MAX{return Err("output limit")}
 }
 if r.p!=data.len(){return Err("trailing bytes")}Ok(o)
}
fn main()->Result<(),Box<dyn std::error::Error>>{let mut data=Vec::new();io::stdin().take((MAX+1)as u64).read_to_end(&mut data)?;if data.len()>MAX{return Err("input limit".into())}io::stdout().write_all(&run(&data).map_err(io::Error::other)?)?;Ok(())}
