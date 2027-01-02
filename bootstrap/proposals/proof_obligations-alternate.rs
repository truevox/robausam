//! Frontier proposal from proof-obligations.robau. No dependencies beyond std.
//! The host transports the already prepared JSON records as bounded UTF-8 frames.
use std::io::{self, Read, Write};
type Env = Vec<[String; 3]>;
const MAX_BYTES: usize = 16 * 1024 * 1024;
struct Reader<'a> { buf: &'a [u8], pos: usize }
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        let end = self.pos.checked_add(n).ok_or("length overflow")?;
        let result = self.buf.get(self.pos..end).ok_or("truncated frame")?;
        self.pos = end; Ok(result)
    }
    fn count(&mut self, max: usize) -> Result<usize, &'static str> {
        let n = u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| "count")?) as usize;
        if n > max { return Err("limit exceeded"); } Ok(n)
    }
    fn string(&mut self) -> Result<String, &'static str> {
        let n = self.count(65536)?;
        String::from_utf8(self.take(n)?.to_vec()).map_err(|_| "invalid UTF-8")
    }
    fn env(&mut self) -> Result<Env, &'static str> {
        let count = self.count(8)?; let mut result = Vec::new();
        if count == 0 { return Err("empty environment"); }
        for _ in 0..count { result.push([self.string()?, self.string()?, self.string()?]); }
        Ok(result)
    }
}
fn conjunction(parts: &[&str]) -> String {
    let mut result = String::from("(and");
    for part in parts { result.push(' '); result.push_str(part); }
    result.push(')'); result
}
fn neg(s: &str) -> String { format!("(not {s})") }
fn put_count(out: &mut Vec<u8>, n: usize) { out.extend_from_slice(&(n as u32).to_be_bytes()); }
fn put_str(out: &mut Vec<u8>, s: &str) { put_count(out,s.len()); out.extend_from_slice(s.as_bytes()); }
fn put_record(out: &mut Vec<u8>, name: &str, env: &Env, formula: &str, result: &str, reason: &str) {
    put_str(out,name); put_count(out,env.len());
    for e in env { for field in e { put_str(out,field); } }
    put_str(out,formula); put_str(out,result); put_str(out,reason);
}
fn generate(data: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut r = Reader { buf:data, pos:0 }; let count=r.count(1024)?;
    let mut out=Vec::new(); put_count(&mut out,count);
    for _ in 0..count {
        let i=r.env()?; let o=r.env()?;
        let di=r.string()?; let od=r.string()?; let rp=r.string()?;
        let rq=r.string()?; let cp=r.string()?; let cq=r.string()?;
        let base=conjunction(&[&di,&rp]);
        let binders=o.iter().map(|row| format!("({} {})",row[0],row[1])).collect::<Vec<_>>().join(" ");
        let total=neg(&format!("(exists ({binders}) {})",conjunction(&[&od,&cq])));
        let mut both=i.clone(); both.extend(o);
        put_count(&mut out,4);
        put_record(&mut out,"request_nonempty",&i,&base,"sat","empty request domain");
        put_record(&mut out,"precondition_coverage",&i,&conjunction(&[&base,&neg(&cp)]),"unsat","candidate rejects an allowed input");
        put_record(&mut out,"candidate_totality",&i,&conjunction(&[&base,&total]),"unsat","candidate has no permitted output for some input");
        put_record(&mut out,"postcondition_implication",&both,&conjunction(&[&base,&cp,&od,&cq,&neg(&rq)]),"unsat","candidate permits a forbidden output");
        if out.len()>MAX_BYTES { return Err("output limit"); }
    }
    if r.pos != data.len() { return Err("trailing bytes"); }
    Ok(out)
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut data=Vec::new(); io::stdin().take((MAX_BYTES+1) as u64).read_to_end(&mut data)?;
    if data.len()>MAX_BYTES { return Err("input limit".into()); }
    let result=generate(&data).map_err(io::Error::other)?;
    io::stdout().write_all(&result)?; Ok(())
}
