//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! What an [`Entry`] tells the rule that chooses the files to hook.

use super::{Entry, Sameness, SeenFile, pin_of};

impl SeenFile for Entry {
    fn has_digest(&self) -> bool {
        !self.sha256.is_empty()
    }

    fn has_the_bytes_of(&self, other: &Self) -> bool {
        self.has_digest() && self.sha256 == other.sha256
    }

    fn is_on_an_overlay(&self) -> bool {
        self.overlay
    }

    fn is_below_a_copy(&self) -> bool {
        self.pre_copy_up
    }

    fn stands(&self) -> bool {
        self.own_stands()
    }

    /// One that was given another identity is never known as this one again.
    fn is_known_as(&self, other: &Self) -> bool {
        self.has_the_bytes_of(other)
            && !self.has_another_identity(other)
            && (self.is_opened_like(other)
                || self.passes_for(other)
                || self.takes_second_reading(other)
                || self.sameness(other) == Sameness::Same)
    }

    /// Whether `newer` pins this very file after a rewrite. The file held open
    /// here cannot give its inode away, and both handles must show one state
    /// now. On an overlay a change makes another file of it. That nobody can say
    /// whether both are one file is no reason to refuse it: this only lets the
    /// file in again, and the scan after it proves what is hooked.
    fn was_rewritten_as(&self, newer: &Self) -> bool {
        let read = |entry: &Self| !entry.pre_copy_up && !entry.sha256.is_empty();
        let one_place = if self.overlay || newer.overlay {
            self.mapping == newer.mapping
        } else {
            self.sameness(newer) != Sameness::Different
        };
        read(self)
            && read(newer)
            && self.fd_dev == newer.fd_dev
            && self.sha256 != newer.sha256
            && one_place
            // The file may be written right now: read both a few times.
            && (0..3).any(|_| {
                matches!(
                    (pin_of(&self.file), pin_of(&newer.file)),
                    // One of the two bytes is not there any more.
                    (Ok(held), Ok(read)) if held == read
                        && (held != self.pin || held != newer.pin)
                )
            })
    }

    fn sameness(&self, other: &Self) -> Sameness {
        self.sameness(other)
    }

    fn kernel_tells_apart(&self, other: &Self) -> bool {
        self.sameness(other) == Sameness::Different
            && (self.is_told_apart_from(other) || self.a_hook_told_apart(other))
    }
}
