//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! A made-up world that finds faults of `inventory` in seconds, without root
//! and without a kernel.
//!
//! A course is made up: programs start, fork, become other programs, end and
//! leave their number to the next one, load a library and call it, while
//! p11scope looks at the programs, reads records and counters, and publishes.
//! The real loop, the real reader of the counters, the real owner of the rows
//! and the real report get what each of their questions would have been
//! answered at that moment. Then [`truth`] compares the report with what was.
//! A course with a fault is cut down to the few events it needs and printed
//! as text that can stand in a test.
//!
//! The world knows only what was, never what p11scope should do: no text of a
//! gap, no limit, no verdict stands here.
//!
//! - [`course`]: the events, as text and made up by chance.
//! - [`machine`]: the programs, the kernel's counters and records, the clock.
//! - [`watch`]: p11scope's own loop over that machine.
//! - [`truth`]: what a report must say of a course.
//! - [`search`]: many courses at once, and cutting down.
//!
//! The kernel side of p11scope is [`crate::attach::capture::world_lane`].

mod course;
mod machine;
mod search;
#[cfg(test)]
mod tests;
mod truth;
mod watch;

pub(crate) use machine::{ENDPOINTS, Moment, World};
