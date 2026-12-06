pub fn same() -> u32 {
    1
}
pub struct same {
    pub v: u32,
}
// Record shape: types-only, so `same` legally spans two
// namespaces. A unit struct would collide in values (E0428;
// pinned by `ox_dup_cross_ns`).
