#[path = "block.rs"] mod block;
fn main() {
    let mut args = std::env::args().skip(1);
    let x: i64 = args.next().expect("one integer").parse().expect("signed 64-bit integer");
    assert!(args.next().is_none(), "one integer");
    println!("{}", block::floor_value(x));
}
