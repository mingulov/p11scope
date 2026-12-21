//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `owned_state!`: a state struct whose fields only its owner module can use
//! in the shipped build.
//!
//! Outside test builds the fields are private, so only the module that
//! declares the struct, and that module's children, can read or write them.
//! Any other production code has to ask the owner through a method. In test
//! builds the fields are `pub(crate)`, so tests can still read and seed state
//! directly. `cargo check --all-targets` builds both, so a write from another
//! production module fails there.
//!
//! Rules for use:
//! - declare the struct in the owner's root file, not in a child module
//!   (a private field is visible only below the module that declares it);
//! - no field takes a visibility; widening one defeats the point;
//! - rustfmt leaves the braces alone and source tools that parse items do not
//!   see the struct inside them, so regroup a struct's fields before wrapping
//!   it.

/// Declare one owned state struct; see the module documentation.
///
/// ```text
/// owned_state! {
///     /// What this state is.
///     #[derive(Default)]
///     pub(in crate::discovery::engine) struct ExitTaps {
///         taps: u64,
///     }
/// }
/// ```
///
/// Type parameters may carry one trait bound each; lifetimes, `where` clauses
/// and tuple structs are not accepted.
// Nothing outside the tests below uses it yet; the first owner drops this.
#[cfg_attr(not(test), allow(unused_macros))]
macro_rules! owned_state {
    (
        $(#[$meta:meta])*
        $vis:vis struct $name:ident $(<$($param:ident $(: $bound:path)?),+ $(,)?>)? {
            $($(#[$field_meta:meta])* $field:ident : $ty:ty),* $(,)?
        }
    ) => {
        #[cfg(not(test))]
        $(#[$meta])*
        $vis struct $name $(<$($param $(: $bound)?),+>)? {
            $($(#[$field_meta])* $field: $ty,)*
        }

        #[cfg(test)]
        $(#[$meta])*
        $vis struct $name $(<$($param $(: $bound)?),+>)? {
            $($(#[$field_meta])* pub(crate) $field: $ty,)*
        }
    };
}

#[cfg(test)]
mod tests {
    mod owner {
        owned_state! {
            /// A counter only this module advances in the shipped build.
            #[derive(Default)]
            pub(super) struct Tally {
                /// Events seen.
                seen: u32,
                #[cfg(test)]
                seeded: bool,
            }
        }

        impl Tally {
            pub(super) fn record(&mut self) -> u32 {
                self.seen += 1;
                self.seen
            }
        }

        owned_state! {
            pub(super) struct Held<T: Copy> {
                value: T,
            }
        }

        impl<T: Copy> Held<T> {
            pub(super) fn new(value: T) -> Self {
                Self { value }
            }

            pub(super) fn value(&self) -> T {
                self.value
            }
        }
    }

    #[test]
    fn test_builds_read_and_write_owned_fields_from_outside() {
        let mut tally = owner::Tally::default();
        assert_eq!(tally.record(), 1);
        tally.seen = 40;
        tally.seeded = true;
        assert_eq!(tally.record(), 41);
        assert!(tally.seeded);

        let mut held = owner::Held::new(7_u8);
        held.value = 9;
        assert_eq!(held.value(), 9);
    }
}
