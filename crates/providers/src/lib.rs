//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Which library files get hooks: one rule for all commands. `profile`, `trace`
//! and `run` keep their files in one store, `inventory` keeps them in another.
//! Both collect what they hold, ask here, and carry out the answer. What is
//! known about two files comes in through [`SeenFile`].

#![cfg_attr(not(test), deny(clippy::disallowed_methods))]

mod changed;
mod choice;
pub mod guard;
mod refusal;
mod seen;
#[cfg(test)]
mod tests;

pub use self::changed::{FileAnswer, hooks_leave};
pub use self::choice::{FileChoice, FoundBy, Held, Hooks, LookFor, PassFacts, Relation, choose};
pub use self::refusal::{FileRefusal, SECOND_COPY_REASON};
pub use self::seen::SeenFile;
