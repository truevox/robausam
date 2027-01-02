// Reviewed collection kernel, specialized only from validated typed bindings.
use std::io::{self,Read};
const LIMIT:usize=__LIMIT__;
const WIDTH:usize=__WIDTH__;
const BITS:u32=__BITS__;
const OP:u8=__OP__;
const LEFT:usize=__LEFT__;
const RIGHT:usize=__RIGHT__;
const PLUS:bool=__PLUS__;
const GREATER:bool=__GREATER__;
const THRESHOLD:i128=__THRESHOLD__;
fn main()->Result<(),Box<dyn std::error::Error>>{
 let mut input=String::new();io::stdin().take(262145).read_to_string(&mut input)?;
 if input.len()>262144{return Err("input limit".into())}
 let mut lines=input.lines();let n:usize=lines.next().ok_or("count")?.parse()?;
 if n>LIMIT{return Err("list limit".into())}
 let lo=-(1i128<<(BITS-1));let hi=(1i128<<(BITS-1))-1;
 let mut out:Vec<Vec<i128>>=Vec::new();let mut total=0i128;
 for _ in 0..n{
  let row:Vec<i128>=lines.next().ok_or("missing row")?.split_ascii_whitespace().map(str::parse).collect::<Result<_,_>>()?;
  if row.len()!=WIDTH||row.iter().any(|&x|x<lo||x>hi){return Err("record domain".into())}
  match OP{
   0=>{let x=if PLUS{row[LEFT].checked_add(row[RIGHT])}else{row[LEFT].checked_sub(row[RIGHT])}.ok_or("overflow")?;out.push(vec![i64::try_from(x)? as i128]);},
   1=>{if if GREATER{row[LEFT]>THRESHOLD}else{row[LEFT]<THRESHOLD}{out.push(row)}},
   2=>{total=total.checked_add(row[LEFT]).ok_or("overflow")?;},
   _=>return Err("operation".into())
  }
 }
 if lines.next().is_some(){return Err("trailing rows".into())}
 if OP==2{out.push(vec![total,n as i128]);}
 println!("{}",out.len());
 for row in out{println!("{}",row.iter().map(ToString::to_string).collect::<Vec<_>>().join(" "));}
 Ok(())
}
