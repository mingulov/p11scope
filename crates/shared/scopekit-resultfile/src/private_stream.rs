//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/shared/scopekit-resultfile/src/lib.rs

use super::trusted_dir::validate_trusted_directory;
use super::*;

/// The trace `-o` sink between its fail-fast preflight and the start of the
/// capture (M-2). Opening it proves the path is usable before discovery and
/// attach, but a capture can still fail after that, so nothing a previous
/// run left at the name is changed until [`PrivateStream::begin`]: the
/// capture has attached and is about to write its first line.
///
/// A name that does not exist yet is not created at preflight: the stream
/// holds an unnamed private `O_TMPFILE` file and links it at the name in
/// `begin` (J-02sp#7), so a stream dropped before it began has no name to
/// unlink and a crash leaves nothing behind. Only on a filesystem without
/// `O_TMPFILE` is the file created at preflight; dropping such a stream
/// unbegun removes it only while it is still that file (the remaining
/// check-then-unlink window needs a writer the trusted-directory check
/// already admits). A file that existed is left byte-for-byte and
/// mode-for-mode as it was.
#[must_use = "a PrivateStream that never begins leaves the previous file untouched; call begin() once the capture starts"]
pub struct PrivateStream<N: Names> {
    pub(super) names: PhantomData<N>,
    pub(super) directory: std::fs::File,
    pub(super) file: Option<std::fs::File>,
    pub(super) final_name: CString,
    pub(super) final_path: PathBuf,
    pub(super) identity: FileIdentity,
    pub(super) origin: StreamOrigin,
    /// The handover decided at preflight from the retained
    /// directory: files this stream created are handed to it, and a
    /// pre-existing file the target owns is accepted like the
    /// caller's own. Never handed to a file the stream did not create.
    pub(super) handover_target: Option<(u32, u32)>,
}

/// How a trace sink's file reaches its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StreamOrigin {
    /// A regular file the caller owned was already at the name.
    Existing,
    /// An unnamed `O_TMPFILE` file, linked at the name by `begin`.
    Unnamed,
    /// Created at the name at preflight (no `O_TMPFILE` support).
    Created,
}

impl<N: Names> PrivateStream<N> {
    /// The `-o` path this stream writes, for recovery notes.
    pub fn final_path(&self) -> &Path {
        &self.final_path
    }

    /// The directory the stream was opened in, to rename within it later
    /// whatever has happened to its path since.
    pub fn held_directory(&self) -> std::io::Result<std::fs::File> {
        self.directory.try_clone()
    }

    /// The capture has started: make the file private (0600) and empty, and
    /// hand it to the writer.
    pub fn begin(mut self) -> Result<std::fs::File, String> {
        use std::os::unix::fs::PermissionsExt as _;
        if self.origin == StreamOrigin::Unnamed {
            self.link_unnamed()?;
        }
        let file = self
            .file
            .as_ref()
            .expect("an unbegun PrivateStream holds its file");
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|error| {
                format!(
                    "setting output {} private failed: {error}",
                    self.final_path.display()
                )
            })?;
        file.set_len(0).map_err(|error| {
            format!(
                "truncating output {} failed: {error}",
                self.final_path.display()
            )
        })?;
        Ok(self
            .file
            .take()
            .expect("an unbegun PrivateStream holds its file"))
    }

    /// Gives the unnamed file its name. A name that appeared since the
    /// preflight is opened instead, under the same checks as a file that
    /// existed then, and truncated by `begin` like one.
    pub(super) fn link_unnamed(&mut self) -> Result<(), String> {
        let file = self
            .file
            .as_ref()
            .expect("an unbegun PrivateStream holds its file");
        match linkat_unnamed(file, &self.directory, &self.final_name) {
            Ok(()) => {
                self.origin = StreamOrigin::Created;
                Ok(())
            }
            Err(error) if error.raw_os_error() == Some(libc::EEXIST) => {
                let (file, origin) = openat_stream(&self.directory, &self.final_name, false)
                    .map_err(|error| {
                        format!(
                            "opening output {} failed: {error}",
                            self.final_path.display()
                        )
                    })?;
                handover_stream_file(
                    &self.directory,
                    &self.final_name,
                    &file,
                    origin,
                    self.handover_target,
                    &self.final_path,
                )?;
                let identity = check_stream_file(
                    &file,
                    &self.final_path,
                    self.handover_target.map(|(uid, _)| uid),
                )?;
                self.file = Some(file);
                self.identity = identity;
                self.origin = origin;
                Ok(())
            }
            Err(error) => Err(format!(
                "creating output {} failed: {error}",
                self.final_path.display()
            )),
        }
    }
}

impl<N: Names> std::fmt::Debug for PrivateStream<N> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PrivateStream")
            .field("final_path", &self.final_path)
            .field("origin", &self.origin)
            .field("begun", &self.file.is_none())
            .finish_non_exhaustive()
    }
}

impl<N: Names> Drop for PrivateStream<N> {
    fn drop(&mut self) {
        let expected = self
            .handover_target
            .map(|(uid, _)| uid)
            .unwrap_or_else(|| unsafe { libc::geteuid() });
        if self.file.is_some()
            && self.origin == StreamOrigin::Created
            && metadata_at(&self.directory, &self.final_name).is_ok_and(|metadata| {
                metadata.is_file()
                    && metadata.identity == self.identity
                    && metadata.owner == expected
            })
        {
            let _ = unlinkat(&self.directory, &self.final_name);
        }
    }
}

/// Opens (creating if absent) a private regular file for an appended line
/// stream — trace `-o`, which streams lines as they arrive and so cannot be
/// published atomically like `AtomicFile`. The parent is retained without
/// following any path symlink, and O_NOFOLLOW protects the final component
/// too. O_NONBLOCK makes a planted FIFO fail instead of blocking, mode 0600.
/// An existing target must be a regular file owned by the caller (or, after
/// a sudo handover, by the invoker); it is only truncated and made private
/// by [`PrivateStream::begin`].
pub fn create_private_stream<N: Names>(path: &Path) -> Result<PrivateStream<N>, String> {
    create_private_stream_with::<N>(path, true)
}

/// [`create_private_stream`], with `O_TMPFILE` use selectable so tests
/// cover the fallback a filesystem without it takes.
pub(super) fn create_private_stream_with<N: Names>(
    path: &Path,
    unnamed: bool,
) -> Result<PrivateStream<N>, String> {
    if path.as_os_str().as_bytes().last() == Some(&b'/') {
        return Err(format!("output {} has no file name", path.display()));
    }
    let final_path = normalize_output_path(path.to_path_buf())?;
    let directory_path = final_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let directory = open_output_directory::<N>(directory_path)?;
    private_stream_at::<N>(directory, final_path, unnamed)
}

/// [`create_private_stream`] for the file name of `path` inside a directory
/// already held, whatever its path names by now. The directory is checked
/// again.
pub fn create_private_stream_in<N: Names>(
    directory: &std::fs::File,
    path: &Path,
) -> Result<PrivateStream<N>, String> {
    // A bare name has an empty parent; the refusal must still name a directory.
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    validate_trusted_directory::<N>(directory, parent).map_err(|error| error.to_string())?;
    let directory = directory.try_clone().map_err(|error| {
        format!(
            "holding the directory of {} failed: {error}",
            path.display()
        )
    })?;
    private_stream_at::<N>(directory, path.to_path_buf(), true)
}

fn private_stream_at<N: Names>(
    directory: std::fs::File,
    final_path: PathBuf,
    unnamed: bool,
) -> Result<PrivateStream<N>, String> {
    let final_name = final_path
        .file_name()
        .ok_or_else(|| format!("output {} has no file name", final_path.display()))?;
    let final_name = c_name(final_name, "output file name")?;
    let handover = handover_target_for(&directory, &final_path)?;
    let (file, origin) = openat_stream(&directory, &final_name, unnamed)
        .map_err(|error| format!("opening output {} failed: {error}", final_path.display()))?;
    handover_stream_file(
        &directory,
        &final_name,
        &file,
        origin,
        handover,
        &final_path,
    )?;
    let identity = check_stream_file(&file, &final_path, handover.map(|(uid, _)| uid))?;
    if origin == StreamOrigin::Unnamed {
        check_link_source::<N>(&unnamed_link_source(&file), identity, &final_path)?;
    }
    Ok(PrivateStream {
        names: PhantomData,
        directory,
        identity,
        file: Some(file),
        final_name,
        final_path,
        origin,
        handover_target: handover,
    })
}

/// Hands a stream file the sink itself created to the handover target.
///
/// Why at creation, while `AtomicFile` hands over at commit: a stream
/// has no commit point. It publishes incrementally to its final name —
/// truncated at `begin`, appended line by line, rotated mid-run — so
/// there is no later atomic rename to hand over at. Each rotation
/// creates a new file that must be handed over immediately (retention
/// eviction only accepts files the target owns), and the recipient
/// reads the growing file during the capture. The residual window is
/// accepted and narrow: only a file this sink created is ever handed
/// over — a pre-existing file is never handed over, only reused when
/// the target already owns it — and a handover refusal here aborts
/// before any line is written. On failure a file created at the name
/// is unlinked again while it is still ours; an unnamed file has no
/// name to clean up.
pub(super) fn handover_stream_file(
    directory: &std::fs::File,
    name: &CString,
    file: &std::fs::File,
    origin: StreamOrigin,
    target: Option<(u32, u32)>,
    final_path: &Path,
) -> Result<(), String> {
    if origin == StreamOrigin::Existing {
        return Ok(());
    }
    if let Err(error) = handover_new_file(file, target, final_path) {
        if origin == StreamOrigin::Created {
            let _ = unlinkat(directory, name);
        }
        return Err(error);
    }
    Ok(())
}

/// A trace sink must be a regular file the caller owns — or, after a
/// handover was decided for this directory, a regular file the
/// target owns, so a later run can append to a report an earlier
/// run handed over. Anything else is refused and left as it was.
pub(super) fn check_stream_file(
    file: &std::fs::File,
    final_path: &Path,
    handover_owner: Option<u32>,
) -> Result<FileIdentity, String> {
    let metadata = file
        .metadata()
        .map_err(|error| format!("checking output {} failed: {error}", final_path.display()))?;
    if !metadata.is_file() {
        return Err(format!(
            "output {} is not a regular file",
            final_path.display()
        ));
    }
    let owner = metadata.uid();
    if let Some(target) = handover_owner {
        // A handover is armed: reuse only the target's own file with no
        // aliases. Anything else — a root-owned file the flag would
        // truncate and hand away, or a hard-linked file whose truncation
        // would reach shared bytes — is refused. Zero links is the
        // sink's own unnamed create, not yet linked into place.
        if owner != target {
            return Err(format!(
                "output {} exists and is owned by uid {}, not the handover target uid {}; refusing to overwrite it",
                final_path.display(),
                owner,
                target
            ));
        }
        if metadata.nlink() > 1 {
            return Err(format!(
                "output {} exists with {} hard links; refusing to truncate it",
                final_path.display(),
                metadata.nlink()
            ));
        }
    } else if owner != unsafe { libc::geteuid() } {
        return Err(format!(
            "output {} exists and is owned by uid {}; refusing to overwrite it",
            final_path.display(),
            owner
        ));
    }
    Ok(FileIdentity::from_metadata(&metadata))
}
