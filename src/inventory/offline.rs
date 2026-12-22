//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The command shell of the offline inventory commands (`diff` and `cbom`):
//! the stdout transport, the sanitized error, and the `-o` publication with
//! its refusal to replace an input.

use anyhow::{Context as _, Result, ensure};
use std::fs::File;
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path, PathBuf};

use crate::inventory_output::{FdStdout, FinalStdout, StdoutFailureReason};
use crate::output::AtomicFile;

/// How one command names its files in errors.
#[derive(Clone, Copy)]
pub(crate) struct Wording {
    /// Names the input paths and descriptors.
    pub(crate) inputs: &'static str,
    /// Names the `-o` document.
    pub(crate) document: &'static str,
}

/// Errors reach the operator with control characters escaped.
pub(crate) fn sanitize(result: Result<i32>) -> Result<i32> {
    result.map_err(|error| {
        anyhow::anyhow!("{}", crate::render::escape_controls(&format!("{error:#}")))
    })
}

/// The production stdout: the nonblocking transport on fd 1 and its
/// inactivity bound.
pub(crate) fn write_fd_stdout(bytes: &[u8]) -> io::Result<()> {
    let signals = || 0;
    let mut stdout = FdStdout::new(1, &signals);
    stdout.begin_finalization();
    stdout.write_document(bytes).map(|_| ()).map_err(|failure| {
        let message = format!(
            "stdout accepted {}/{} bytes",
            failure.accepted, failure.total
        );
        match failure.reason {
            StdoutFailureReason::Io(error) => {
                io::Error::new(error.kind(), format!("{message}: {error}"))
            }
            StdoutFailureReason::NoProgress => io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{message}: no progress before inactivity limit"),
            ),
            StdoutFailureReason::Cancelled => {
                io::Error::new(io::ErrorKind::Interrupted, format!("{message}: cancelled"))
            }
        }
    })
}

/// An injected writer; it claims no fd transport bound.
pub(crate) fn write_to(out: &mut dyn Write, bytes: &[u8]) -> io::Result<()> {
    out.write_all(bytes).and_then(|()| out.flush())
}

/// The command's exit code after its stdout write: a reader that closed the
/// pipe is not a failure.
pub(crate) fn finish_stdout(written: io::Result<()>, context: &'static str) -> Result<i32> {
    match written {
        Ok(()) => Ok(0),
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(0),
        Err(error) => Err(error).context(context),
    }
}

/// The inputs a command read, which its `-o` output must never replace:
/// their lexical paths and the descriptors they were read through.
pub(crate) struct HeldInputs<'a> {
    wording: Wording,
    paths: Vec<PathBuf>,
    sources: Vec<&'a File>,
}

impl<'a> HeldInputs<'a> {
    pub(crate) fn new(wording: Wording, inputs: &[(&Path, &'a File)]) -> Result<Self> {
        Ok(Self {
            wording,
            paths: inputs
                .iter()
                .map(|(path, _)| normalized_path(wording, path))
                .collect::<Result<_>>()?,
            sources: inputs.iter().map(|(_, source)| *source).collect(),
        })
    }

    /// Publishes `document` at `path` through an atomic replace, refusing a
    /// path that is one of the inputs.
    pub(crate) fn publish(
        &self,
        path: &Path,
        document: &impl serde::Serialize,
        before_commit: impl FnOnce(),
    ) -> Result<()> {
        self.check_output(path)?;
        let sink = AtomicFile::create(path).map_err(anyhow::Error::msg)?;
        self.write_output(path, document, sink, before_commit)
    }

    /// The `-o` write plus atomic commit, split from `publish` so the
    /// write-failure twins inject a hooked sink directly.
    pub(crate) fn write_output(
        &self,
        path: &Path,
        document: &impl serde::Serialize,
        mut sink: AtomicFile,
        before_commit: impl FnOnce(),
    ) -> Result<()> {
        let name = self.wording.document;
        let mut bytes =
            serde_json::to_vec(document).with_context(|| format!("rendering {name}"))?;
        bytes.push(b'\n');
        if let Err(error) = sink.write_document(&bytes) {
            let failure =
                sink.fail_write_with_recovery(&bytes, format!("writing {name} failed: {error}"));
            return Err(anyhow::Error::new(failure));
        }
        before_commit();
        // The descriptors are retained even if their original names are
        // replaced. AtomicFile independently enforces trusted ancestors
        // and final-name checks. The same-owner check/rename race stays
        // within its documented trusted-directory boundary; this is not
        // a path lock.
        self.check_output(path)?;
        sink.commit_with_outcome().map_err(anyhow::Error::new)?;
        Ok(())
    }

    fn check_output(&self, path: &Path) -> Result<()> {
        let normalized = normalized_path(self.wording, path)?;
        ensure!(
            !self.paths.contains(&normalized),
            "output {} is an input alias",
            path.display()
        );
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(error).with_context(|| format!("checking output {}", path.display()));
            }
        };
        for source in &self.sources {
            let held = source.metadata().with_context(|| {
                format!("checking retained {} input descriptor", self.wording.inputs)
            })?;
            ensure!(
                metadata.dev() != held.dev() || metadata.ino() != held.ino(),
                "output {} is an input alias",
                path.display()
            );
        }
        Ok(())
    }
}

/// The lexical absolute form of `path`: `.` and `..` resolved by name.
fn normalized_path(wording: Wording, path: &Path) -> Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .with_context(|| format!("resolving relative {} path", wording.inputs))?
            .join(path)
    };
    let mut result = PathBuf::from("/");
    for component in absolute.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => result.push(name),
            Component::ParentDir => {
                result.pop();
            }
            Component::Prefix(_) => anyhow::bail!("unsupported {} path prefix", wording.inputs),
        }
    }
    Ok(result)
}
