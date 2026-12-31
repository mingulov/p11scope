//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! What the paths that were named before the capture lead to now.
//!
//! Programs load what a path names. When that is another file, nobody watches
//! it, whatever the old file still is. Two such paths can be one file, as in
//! two containers of one image, and then each has an answer of its own: the
//! file stays watched for the others.

use super::*;
use scopekit_heldfile::{HeldError, OpenKind};
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt as _;

/// Where a path that was named in advance leads.
#[derive(Debug, PartialEq, Eq)]
enum LeadsTo {
    TheFile,
    /// The container or the process that had the path ended: nobody can load
    /// anything through it, and nobody lost a call.
    Ended,
    /// Nowhere. With `unlinked` the file itself was removed or replaced before
    /// that, and programs may have loaded another one from there.
    Nothing {
        unlinked: bool,
    },
    AnotherFile,
    /// It may be the file and may be another one.
    Unknown(String),
}

/// What the looks at a named path saw while the capture ran. At its end the path
/// can be gone, and the file that was there first tells nothing about others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LedElsewhere {
    No,
    /// To other numbers on an overlay: a container that was started again shows
    /// the same file so.
    Perhaps,
    Yes,
}

impl LedElsewhere {
    fn why(self) -> Option<String> {
        let why = match self {
            Self::No => return None,
            Self::Perhaps => "it is gone, and before that it may have led to another file",
            Self::Yes => "it led to another file for some time",
        };
        Some(why.into())
    }
}

/// A named path that no longer leads to the watched file for certain, while
/// another path does or may.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LostPath {
    pub(crate) key: ObjectKey,
    pub(crate) path: String,
    /// Why nobody can tell; none when another file is there.
    pub(crate) unknown: Option<String>,
}

impl LostPath {
    pub(crate) fn row(&self) -> Skipped {
        let reason = match &self.unknown {
            None => "calls may be missing: this path was named in advance and leads to another \
                     file now; its watch stayed on the file that was there before"
                .to_string(),
            Some(why) => format!(
                "calls may be missing: this path was named in advance, and it is not known \
                 whether it still leads to the watched file ({why})"
            ),
        };
        Skipped {
            subject: self.path.clone(),
            reason,
        }
    }
}

/// What the named paths of one object say.
#[derive(Debug)]
pub(crate) struct NamedAnswer {
    /// The watch goes on while one of the paths leads to the file.
    pub(crate) file: Result<FileAnswer, String>,
    /// The paths that lead to another file, or may do so. For a changed object
    /// its own end says it all.
    pub(crate) lost: Vec<LostPath>,
}

impl PinnedObjects {
    /// The answer for a provider that was named by its path and is watched
    /// before its first use. Each path is looked at once: the kernel may have to
    /// be asked about it.
    pub(crate) fn named_provider_answer(
        &self,
        id: PinnedObjectId,
        inputs: &[PrearmPinnedInput],
    ) -> NamedAnswer {
        let mut answer = NamedAnswer {
            file: self.object_answer(id),
            lost: Vec::new(),
        };
        let Some(entry) = self.by_id.get(&id).filter(|entry| !entry.changed.get()) else {
            return answer;
        };
        let mut unknown_path = None;
        let mut is_named = false;
        let mut goes_on = false;
        for input in inputs {
            // A file that was found while the capture runs is not looked for at
            // a path: that path is one inside the program's container.
            let Some(opened_at) = &input.opened_at else {
                continue;
            };
            let raw = RawObjectInstance::prearm(input.key, input.path.clone());
            let Some(raw) = raw.filter(|raw| self.raw_to_id.get(raw) == Some(&id)) else {
                continue;
            };
            is_named = true;
            let before = input.led_elsewhere;
            let unknown = match leads_to(entry, &raw, opened_at) {
                LeadsTo::TheFile => {
                    goes_on = true;
                    if before != LedElsewhere::Yes {
                        continue;
                    }
                    before.why()
                }
                LeadsTo::Ended if before == LedElsewhere::No => {
                    goes_on = true;
                    continue;
                }
                LeadsTo::Ended => {
                    unknown_path = before.why().map(|why| format!("{}: {why}", input.path));
                    before.why()
                }
                LeadsTo::Nothing { unlinked: false } if before == LedElsewhere::No => continue,
                LeadsTo::Nothing { unlinked: false } => before.why(),
                LeadsTo::Nothing { unlinked: true } => {
                    Some("it is gone, and the file was removed or replaced there".to_string())
                }
                LeadsTo::AnotherFile => None,
                LeadsTo::Unknown(why) => {
                    unknown_path = Some(format!("{}: {why}", input.path));
                    Some(why)
                }
            };
            answer.lost.push(LostPath {
                key: input.key,
                path: input.path.clone(),
                unknown,
            });
        }
        if is_named && !goes_on && answer.file.is_ok() {
            answer.file = match unknown_path {
                Some(why) => Err(why),
                None => {
                    self.note_changed(entry);
                    answer.lost.clear();
                    Ok(FileAnswer::Changed)
                }
            };
        }
        if answer.lost.iter().any(|path| path.unknown.is_none()) {
            self.changed.set(true);
        }
        answer
    }
}

/// Remembers which of the operator's paths lead elsewhere now. One look at each
/// path; nothing is opened and the kernel is not asked.
pub(crate) fn look_at_named_paths(pins: &PinnedObjects, inputs: &mut [PrearmPinnedInput]) {
    for input in inputs {
        let Some(opened_at) = &input.opened_at else {
            continue;
        };
        let raw = RawObjectInstance::prearm(input.key, input.path.clone());
        let entry = raw.as_ref().and_then(|raw| pins.raw_to_id.get(raw));
        let (Some(raw), Some(entry)) = (raw, entry.and_then(|id| pins.by_id.get(id))) else {
            continue;
        };
        let named = entry.named(&raw);
        let (Ok(now), Ok(held)) = (
            scopekit_identity::file::reading::read_path(opened_at),
            scopekit_identity::file::reading::read_open_file(&named.file),
        ) else {
            continue;
        };
        if input.led_elsewhere == LedElsewhere::Yes || now.identity() == held.identity() {
            continue;
        }
        input.led_elsewhere = match is_another_file(entry, &named, &now) {
            true => LedElsewhere::Yes,
            false => LedElsewhere::Perhaps,
        };
    }
}

/// Whether a file with other numbers is another one for certain. On an overlay a
/// container that was started again shows the same file under a new device.
fn is_another_file(
    entry: &Entry,
    named: &Name,
    now: &scopekit_identity::file::reading::FileReading,
) -> bool {
    use scopekit_identity::file::reading::FileKind;
    let (_, size, _) = entry.pin.parts();
    let on_an_overlay = named.overlay || entry.names.needed_the_kernel();
    !on_an_overlay || now.kind() != FileKind::Regular || now.size() != size
}

fn leads_to(entry: &Entry, raw: &RawObjectInstance, opened_at: &Path) -> LeadsTo {
    let named = entry.named(raw);
    let cannot = |error: std::io::Error| match error.kind() {
        ErrorKind::NotFound | ErrorKind::NotADirectory => leads_nowhere(&named, opened_at),
        _ => LeadsTo::Unknown(error.to_string()),
    };
    let now = match scopekit_identity::file::reading::read_path(opened_at) {
        Ok(now) => now,
        Err(error) => return cannot(error),
    };
    let held = match scopekit_identity::file::reading::read_open_file(&named.file) {
        Ok(held) => held,
        Err(error) => return LeadsTo::Unknown(error.to_string()),
    };
    if now.identity() == held.identity() {
        // An overlay shows one number for the file and for its changed copy.
        return if named.overlay && !named.proof.stands(&named.file) {
            LeadsTo::AnotherFile
        } else {
            LeadsTo::TheFile
        };
    }
    if is_another_file(entry, &named, &now) {
        return LeadsTo::AnotherFile;
    }
    // Something else may stand there by now; a device is not opened.
    let opened = match scopekit_heldfile::open_regular(opened_at) {
        Ok(opened) => opened,
        Err(HeldError::Open(refusal)) if refusal.kind() == OpenKind::NotRegular => {
            return LeadsTo::AnotherFile;
        }
        Err(refusal) => {
            return match refusal.errno() {
                Some(errno) => cannot(std::io::Error::from_raw_os_error(errno)),
                None => LeadsTo::Unknown(refusal.reason().to_owned()),
            };
        }
    };
    match entry.is_file_for_kernel(&opened) {
        Ok(true) => LeadsTo::TheFile,
        Ok(false) => LeadsTo::AnotherFile,
        Err(why) => LeadsTo::Unknown(why),
    }
}

/// The path is gone. The file that was opened there still tells whether it was
/// another one before that: a container can be stopped after an update.
fn leads_nowhere(named: &Name, opened_at: &Path) -> LeadsTo {
    if named.overlay && !named.proof.stands(&named.file) {
        return LeadsTo::AnotherFile;
    }
    let shown = std::fs::read_link(format!("/proc/self/fd/{}", named.file.as_raw_fd()));
    if shown.is_ok_and(|path| {
        scopekit_procfs::maps::deleted_name(path.as_os_str().as_bytes()).is_some()
    }) {
        return LeadsTo::Nothing { unlinked: true };
    }
    if named.overlay || is_in_an_ended_process(opened_at) {
        return LeadsTo::Ended;
    }
    LeadsTo::Nothing { unlinked: false }
}

/// Whether `path` is below `/proc/PID/root` of a process that is gone.
fn is_in_an_ended_process(path: &Path) -> bool {
    let root: PathBuf = path.components().take(4).collect();
    let is_a_root = root.starts_with("/proc") && root.ends_with("root");
    is_a_root && std::fs::metadata(root).is_err_and(|error| error.kind() == ErrorKind::NotFound)
}
