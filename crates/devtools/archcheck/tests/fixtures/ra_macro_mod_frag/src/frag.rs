macro_rules! gen {
    () => {
        pub mod made {
            pub fn f() -> u32 {
                1
            }
        }
    };
}

gen!();
