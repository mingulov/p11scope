//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Offline CycloneDX CBOM export from saved inventory or profile evidence.

pub(crate) mod classify;
pub(crate) mod input;
mod render;

#[cfg(test)]
mod cbom_tests;

use anyhow::{Context as _, Result};
use std::io::{self, Write};

use crate::cli::InventoryCbomArgs;
use crate::inventory::offline::{
    HeldInputs, Wording, finish_stdout, sanitize, write_fd_stdout, write_to,
};

const WORDING: Wording = Wording {
    inputs: "CBOM",
    document: "CBOM JSON",
};

/// Offline file conversion; stdout uses the existing nonblocking transport
/// and inactivity bound. No capture setup or target/process/provider
/// lookup occurs.
pub fn run(args: &InventoryCbomArgs) -> Result<i32> {
    sanitize(run_inner(args, write_fd_stdout, || {}))
}

/// Injectable writers claim no fd transport bound. Production uses `run`.
pub fn run_with_writer(args: &InventoryCbomArgs, out: &mut dyn Write) -> Result<i32> {
    sanitize(run_inner(args, |bytes| write_to(out, bytes), || {}))
}

#[cfg(test)]
fn run_with_writer_before_commit(
    args: &InventoryCbomArgs,
    out: &mut dyn Write,
    before_commit: impl FnOnce(),
) -> Result<i32> {
    sanitize(run_inner(args, |bytes| write_to(out, bytes), before_commit))
}

fn run_inner(
    args: &InventoryCbomArgs,
    stdout: impl FnOnce(&[u8]) -> io::Result<()>,
    before_commit: impl FnOnce(),
) -> Result<i32> {
    let loaded = input::read_input(&args.input).context("CBOM input")?;
    let held = HeldInputs::new(WORDING, &[(&args.input, &loaded.source)])?;
    let document = render::render_json(&loaded.projection);
    if let Some(path) = &args.out {
        held.publish(path, &document, before_commit)?;
    }
    let mut bytes = Vec::new();
    if args.json {
        serde_json::to_writer(&mut bytes, &document).context("rendering CBOM stdout")?;
        bytes.push(b'\n');
    } else if crate::cli::text_verbosity() == crate::cli::TextVerbosity::Verbose {
        render::render_verbose(&loaded.projection, &mut bytes).context("rendering CBOM detail")?;
    } else {
        render::render_concise(&loaded.projection, &mut bytes).context("rendering CBOM summary")?;
    }
    finish_stdout(stdout(&bytes), "writing CBOM stdout")
}
