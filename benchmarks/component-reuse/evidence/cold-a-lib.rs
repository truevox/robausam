#[path="block.rs"] mod block;
#[no_mangle]
pub extern "C" fn floor_a(x: i64) -> i64 { block::floor_value(x) }
