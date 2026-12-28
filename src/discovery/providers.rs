//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Which library files get hooks: one rule for all commands. `profile`, `trace`
//! and `run` keep their files in `PinnedObjects`, `inventory` keeps them in
//! `InventoryAttachSet`. Both collect what they hold, ask here, and carry out the
//! answer.

mod choice;
mod refusal;
#[cfg(test)]
mod tests;

pub(crate) use self::choice::{FileChoice, Held, LookFor, PassFacts, Relation, choose};
pub(crate) use self::refusal::FileRefusal;
