pub mod a {
    pub fn same() -> u32 { 1 }
    pub struct SA;
    impl SA {
        pub fn same(&self) -> u32 { 6 }
    }
}
pub mod b {
    pub fn same() -> u32 { 2 }
    pub struct SB;
    impl SB {
        pub fn same(&self) -> u32 { 13 }
    }
}
