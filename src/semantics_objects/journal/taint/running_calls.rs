//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Calls whose beginning no history has, although they may still be running.

use super::*;

/// Whether no key may be told while such a call is running: it can free a
/// handle, and the provider can give the number to another key before the
/// call has returned. A start of the library frees nothing that the program
/// got since: the library gives out no handle before it has started.
fn hides_keys(function: u32) -> bool {
    call_may_free_a_handle(function, 0)
        && usize::try_from(function)
            .ok()
            .and_then(pkcs11_module::function_name)
            != Some("C_Initialize")
}

/// Each leaves with its end, or with its program.
#[derive(Default)]
pub(in crate::semantics_objects::journal) struct RunningCalls {
    calls: BTreeMap<((u64, u64), JournalNativeKey), u32>,
    /// How many of them hide the keys, by program.
    hiding: BTreeMap<(u64, u64), usize>,
}

impl RunningCalls {
    pub(super) fn calls(&self) -> &BTreeMap<((u64, u64), JournalNativeKey), u32> {
        &self.calls
    }

    pub(in crate::semantics_objects::journal) fn len(&self) -> usize {
        self.calls.len()
    }

    pub(super) fn insert(&mut self, image: (u64, u64), key: JournalNativeKey, function: u32) {
        self.remove(image, key);
        self.calls.insert((image, key), function);
        if hides_keys(function) {
            *self.hiding.entry(image).or_insert(0) += 1;
        }
    }

    pub(super) fn remove(&mut self, image: (u64, u64), key: JournalNativeKey) -> Option<u32> {
        let function = self.calls.remove(&(image, key))?;
        if hides_keys(function)
            && let Some(count) = self.hiding.get_mut(&image)
        {
            *count -= 1;
            if *count == 0 {
                self.hiding.remove(&image);
            }
        }
        Some(function)
    }

    pub(super) fn hide_keys_of(&self, image: (u64, u64)) -> bool {
        self.hiding.contains_key(&image)
    }

    /// Forget the calls of one process in every program it ran before
    /// `before`: nothing of them runs any more.
    pub(super) fn forget(&mut self, task_cookie: u64, before: u64) {
        let from = ((task_cookie, 0), (0, 0));
        let to = ((task_cookie, before), (0, 0));
        while let Some((image, key)) = self.calls.range(from..to).next().map(|(at, _)| *at) {
            self.remove(image, key);
        }
    }
}
