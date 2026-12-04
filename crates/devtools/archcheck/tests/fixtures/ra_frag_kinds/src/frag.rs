pub fn frag_fn() -> u32 { 1 }
pub struct FragStruct { pub f: u32 }
pub enum FragEnum { A }
pub union FragUnion { pub f: u32 }
pub const FRAG_CONST: u32 = 5;
pub static FRAG_STATIC: u32 = 6;
pub type FragAlias = u32;
pub trait FragTrait { fn req(&self) -> u32; }
pub mod inner { pub fn nested_fn() -> u32 { 9 } }
pub struct Owner;
impl Owner {
    pub type same = u32;
    pub const same: u32 = 13;
    pub fn same(&self) -> u32 { 14 }
}
pub struct Other;
impl Other {
    pub fn same(&self) -> u32 { 18 }
    pub type same = u32;
    pub const same: u32 = 20;
}
impl crate::Outer {
    pub fn pathed(&self) -> u32 { 23 }
}
pub mod outer {
    pub mod deep {
        pub fn df() -> u32 { 27 }
    }
}
pub mod dup {
    pub mod dup {
        pub fn dd() -> u32 { 33 }
    }
}
