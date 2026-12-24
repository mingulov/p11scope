//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The identity iterator's scope, in its own loaded object. Only userspace
//! writes; the iterator reads.

pub(crate) mod words {
    use crate::bpf_maps::Ebpf;
    use crate::bpf_maps::keys::{Key, map_key};
    use aya::maps::{Array, MapData, MapError};

    const NAME: Key = map_key!("scope_bitmap");

    pub(crate) struct ScopeWords<'a>(Array<&'a mut MapData, u64>);

    /// The words for changes; `None` when the object has no bitmap.
    pub(crate) fn open(ebpf: &mut Ebpf) -> Option<Result<ScopeWords<'_>, MapError>> {
        ebpf.map_mut(NAME)
            .map(|map| Array::try_from(map).map(ScopeWords))
    }

    impl ScopeWords<'_> {
        /// Puts exactly the tasks of `bits` of one word in scope.
        pub(crate) fn scope_tasks(&mut self, word: u32, bits: u64) -> Result<(), MapError> {
            self.0.set(word, bits, 0)
        }
    }
}
