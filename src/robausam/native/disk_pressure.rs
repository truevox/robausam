// Reviewed, fixed pure kernel. The host alone obtains filesystem counters.
use std::io::{self,Read};
const THRESHOLD:u128=__THRESHOLD__;
fn metric(total:u64,free:u64,avail:u64,unit:u64)->Option<String>{
 if free>total||avail>free||unit==0{return None}
 let t=total.checked_mul(unit)?;
 let used=(total-free).checked_mul(unit)?;
 let a=avail.checked_mul(unit)?;
 let denom=(used as u128)+(a as u128);
 if denom==0{return Some(format!("{t} {used} {a} - -"))}
 let numerator=10000*(used as u128);
 let bp=numerator/denom;
 let pressure=100*(used as u128)>=THRESHOLD*denom;
 Some(format!("{t} {used} {a} {bp} {}",if pressure{1}else{0}))
}
fn main()->Result<(),Box<dyn std::error::Error>>{
 let mut input=String::new();io::stdin().take(262145).read_to_string(&mut input)?;
 if input.len()>262144{return Err("input limit".into())}
 let mut lines=input.lines();let count:usize=lines.next().ok_or("count")?.parse()?;
 if count>1024{return Err("count limit".into())}
 let mut out=Vec::new();
 for _ in 0..count{
  let line=lines.next().ok_or("missing row")?;
  let v:Result<Vec<u64>,_>=line.split_ascii_whitespace().map(str::parse).collect();
  let result=v.ok().and_then(|v|{
   if v.len()!=7{return None}
   Some(format!("ok {} {}",metric(v[0],v[1],v[2],v[3])?,metric(v[4],v[5],v[6],1)?))
  });
  out.push(result.unwrap_or_else(||"invalid".into()));
 }
 if lines.next().is_some(){return Err("trailing rows".into())}
 println!("{}",out.join("\n"));Ok(())
}
