//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! What tests let the kernel say about files, and files that tests make up.

use super::*;

/// What a test lets the kernel say about files with the same bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScriptedAnswer {
    OneFile,
    Apart,
    /// No answer for the files with this digest; the others are one file.
    Unavailable(&'static str),
    /// So many failures that are over a moment later, then they are one file.
    OneFileAfterFailures(usize),
}

pub(crate) fn let_kernel_say_for_test(answer: ScriptedAnswer) {
    with_seen(|seen| {
        *seen = Seen {
            script: Some(answer),
            ..Seen::default()
        }
    });
}

/// The kernel answers differently from now on; what it said is still known.
pub(crate) fn with_seen_script(answer: ScriptedAnswer) {
    with_seen(|seen| seen.script = Some(answer));
}

/// Files that tests make up count as unchanged for a script, but for those under
/// `key`.
pub(in crate::discovery::identity) fn let_files_count_as_changed_for_test(key: Option<ObjectKey>) {
    with_seen(|seen| seen.scripted_change = key);
}

pub(in crate::discovery::identity) fn kernel_questions_for_test() -> usize {
    with_seen(|seen| seen.questions)
}

pub(crate) fn let_files_be_on_an_overlay_for_test(pinned: &mut PinnedObjects) {
    for entry in pinned.by_id.values_mut() {
        entry.overlay = true;
        for name in entry.names.list().iter_mut() {
            name.overlay = true;
        }
    }
}

/// As if the files were opened just now and nobody had asked who they are.
pub(crate) fn let_files_be_new_for_test(pinned: &mut PinnedObjects) {
    for entry in pinned.by_id.values_mut() {
        entry.names = Names::default();
    }
}

/// Maps shows the files under `key`, `stat` under the number they have.
pub(crate) fn let_maps_show_for_test(pinned: &mut PinnedObjects, key: ObjectKey) {
    for entry in pinned.by_id.values_mut() {
        entry.probed_maps_key = Some(key);
    }
}

/// The open files can be asked for their metadata, not read.
pub(crate) fn let_files_be_unreadable_for_test(pinned: &mut PinnedObjects) {
    for entry in pinned.by_id.values_mut() {
        if let Ok(file) = std::fs::OpenOptions::new().write(true).open(&entry.path) {
            entry.file = TableHandle::for_test(Arc::new(file));
        }
    }
}

/// The object goes by the name that another container has for it. The container of
/// the name that it had is still there.
pub(crate) fn let_object_go_by_for_test(
    pinned: &mut PinnedObjects,
    id: PinnedObjectId,
    key: ObjectKey,
) {
    let entry = pinned.by_id.get_mut(&id).unwrap();
    entry.names.add(Name::of(entry));
    entry.raw.key = key;
    entry.probed_maps_key = None;
    entry.names.add(Name::of(entry));
    pinned.raw_to_id.insert(entry.raw.clone(), id);
}

/// Somebody changes the rights of the file at the next scripted failure.
pub(in crate::discovery::identity) fn let_file_be_touched_at_failure_for_test(path: &Path) {
    with_seen(|seen| seen.touched_at_failure = Some(path.into()));
}

pub(super) fn touch_for_test() {
    use std::os::unix::fs::PermissionsExt;
    if let Some(path) = with_seen(|seen| seen.touched_at_failure.take()) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}
