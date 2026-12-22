//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Offline comparison of saved inventory evidence.

// parse_snapshot and reduced-limit entry points are retained reader test seams.
#[allow(dead_code)]
pub(crate) mod input;

mod compare;
mod model;

mod render;

#[cfg(test)]
mod render_tests;

#[cfg(test)]
mod nullable_pairs_tests;

use anyhow::{Context as _, Result};
use std::io::{self, Write};

use crate::cli::InventoryDiffArgs;
use crate::inventory::offline::{
    HeldInputs, Wording, finish_stdout, sanitize, write_fd_stdout, write_to,
};

const WORDING: Wording = Wording {
    inputs: "inventory",
    document: "JSON report",
};

/// Offline file comparison; stdout uses the existing nonblocking transport and
/// inactivity bound. No capture setup or target/process/provider lookup occurs.
pub fn run(args: &InventoryDiffArgs) -> Result<i32> {
    sanitize(run_inner(args, write_fd_stdout, || {}))
}

/// Injectable writers claim no fd transport bound. Production uses `run`.
pub fn run_with_writer(args: &InventoryDiffArgs, out: &mut dyn Write) -> Result<i32> {
    sanitize(run_inner(args, |bytes| write_to(out, bytes), || {}))
}

#[cfg(test)]
fn run_with_writer_before_commit(
    args: &InventoryDiffArgs,
    out: &mut dyn Write,
    before_commit: impl FnOnce(),
) -> Result<i32> {
    sanitize(run_inner(args, |bytes| write_to(out, bytes), before_commit))
}

fn run_inner(
    args: &InventoryDiffArgs,
    stdout: impl FnOnce(&[u8]) -> io::Result<()>,
    before_commit: impl FnOnce(),
) -> Result<i32> {
    let before = input::read_snapshot(&args.before).context("before snapshot")?;
    let after = input::read_snapshot(&args.after).context("after snapshot")?;
    let held = HeldInputs::new(
        WORDING,
        &[(&args.before, &before.source), (&args.after, &after.source)],
    )?;
    let report = compare::compare(&before.snapshot, &after.snapshot);
    if let Some(path) = &args.out {
        held.publish(path, &report, before_commit)?;
    }
    let mut bytes = Vec::new();
    if args.json {
        serde_json::to_writer(&mut bytes, &report).context("rendering JSON stdout")?;
        bytes.push(b'\n');
    } else if crate::cli::text_verbosity() == crate::cli::TextVerbosity::Verbose {
        render::render_text(&report, &mut bytes).context("rendering inventory diff")?;
    } else {
        render::render_concise(&report, &mut bytes).context("rendering inventory diff")?;
    }
    finish_stdout(stdout(&bytes), "writing inventory diff stdout")
}

#[cfg(test)]
mod input_tests;

#[cfg(test)]
mod compare_tests;
