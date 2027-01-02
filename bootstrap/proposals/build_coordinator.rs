//! Source-bound native coordinator, std only. Binary request/response transport.
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};
const MAX: usize = 16*1024*1024;
struct Reader<'a> { data: &'a [u8], p: usize }
impl<'a> Reader<'a> {
    fn take(&mut self,n:usize)->Result<&'a [u8], &'static str>{
        let end=self.p.checked_add(n).ok_or("overflow")?;
        let r=self.data.get(self.p..end).ok_or("truncated")?; self.p=end; Ok(r)
    }
    fn u32(&mut self,max:usize)->Result<usize,&'static str>{
        let x=u32::from_be_bytes(self.take(4)?.try_into().unwrap()) as usize;
        if x>max {Err("limit")} else {Ok(x)}
    }
    fn text(&mut self)->Result<String,&'static str>{
        let n=self.u32(65536)?;
        String::from_utf8(self.take(n)?.to_vec()).map_err(|_|"utf8")
    }
}
struct Node { name:String, key:String, deps:Vec<String>, status:String, builder:String, source:String, artifact:String, tests:String }
fn name(s:&str)->bool{
    let b=s.as_bytes(); !b.is_empty()&&b.len()<=64&&b[0].is_ascii_lowercase()&&b.iter().all(|c|c.is_ascii_lowercase()||c.is_ascii_digit()||*c==b'_'||*c==b'-')
}
fn hash(s:&str)->bool{s.len()==64&&s.bytes().all(|c|c.is_ascii_digit()||(b'a'..=b'f').contains(&c))}
fn artifact(s:&str)->bool{!s.is_empty()&&s.len()<=80&&s!="."&&s!=".."&&s.bytes().all(|c|c.is_ascii_alphanumeric()||b"_.-".contains(&c))}
fn plan(nodes:&[Node])->Option<Vec<(usize,Vec<u32>)>>{
    let mut map=BTreeMap::new();
    for (i,n) in nodes.iter().enumerate(){
        if !name(&n.name)||!hash(&n.key)||!hash(&n.source)||!artifact(&n.artifact)
            ||!matches!(n.status.as_str(),"verified"|"missing")
            ||!matches!(n.builder.as_str(),"python-bytecode-v1"|"rust-native-v1")
            ||!matches!(n.tests.as_str(),"planner-v1"|"proof-v1"|"effects-v1"|"coordinator-v1")
            ||map.insert(n.name.as_str(),i).is_some(){return None;}
    }
    let mut remaining=BTreeMap::new();
    for n in nodes{
        let mut deps=BTreeSet::new();
        for d in &n.deps{
            let other=&nodes[*map.get(d.as_str())?];
            if !deps.insert(d.as_str())||(n.status=="verified"&&other.status=="missing"){return None;}
        }
        remaining.insert(n.name.as_str(),deps);
    }
    let mut result=Vec::new();
    while !remaining.is_empty(){
        let ready:Vec<_>=remaining.iter().filter_map(|(n,d)|if d.is_empty(){Some(*n)}else{None}).collect();
        if ready.is_empty(){return None;}
        for n in &ready{
            remaining.remove(n);
            let i=map[n]; let node=&nodes[i];
            let ops=if node.status=="verified"{vec![0]}else if node.builder=="rust-native-v1"{vec![2,3,4]}else{vec![1,3,4]};
            result.push((i,ops));
        }
        for d in remaining.values_mut(){for n in &ready{d.remove(n);}}
    }
    Some(result)
}
fn put(out:&mut Vec<u8>,n:usize){out.extend_from_slice(&(n as u32).to_be_bytes());}
fn generate(data:&[u8])->Result<Vec<u8>,&'static str>{
    let mut r=Reader{data,p:0};let count=r.u32(1024)?;let mut out=Vec::new();put(&mut out,count);
    for _ in 0..count{
        if r.u32(1)?==0{put(&mut out,0);continue;}
        let n=r.u32(256)?;let mut nodes=Vec::with_capacity(n);
        for _ in 0..n{
            let name=r.text()?;let key=r.text()?;let dc=r.u32(256)?;let mut deps=Vec::with_capacity(dc);
            for _ in 0..dc{deps.push(r.text()?);}
            nodes.push(Node{name,key,deps,status:r.text()?,builder:r.text()?,source:r.text()?,artifact:r.text()?,tests:r.text()?});
        }
        match plan(&nodes){
            None=>put(&mut out,0),
            Some(rows)=>{put(&mut out,1);put(&mut out,rows.len());for (i,ops) in rows{put(&mut out,i);put(&mut out,ops.len());for op in ops{put(&mut out,op as usize);}}}
        }
        if out.len()>MAX{return Err("output limit");}
    }
    if r.p!=data.len(){return Err("trailing bytes");}
    Ok(out)
}
fn main()->Result<(),Box<dyn std::error::Error>>{
    let mut data=Vec::new();io::stdin().take((MAX+1) as u64).read_to_end(&mut data)?;
    if data.len()>MAX{return Err("input limit".into());}
    io::stdout().write_all(&generate(&data).map_err(io::Error::other)?)?;Ok(())
}
