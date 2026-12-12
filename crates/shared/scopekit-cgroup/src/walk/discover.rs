//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Candidate discovery passes over the retained root.
//!
//! Port of the discovery section of `src/scope/inventory_cgroup.rs`.

use super::control::CollectionControl;
use super::limits::{CandidateQuota, CgroupWalkBudget};
use super::outcome::{
    CandidateBatch, CgroupIncomplete, CollectionOutcome, MemberLocator, checkpoint, incomplete,
};
use super::stream::{
    CHUNK, MemberStream, ReadContext, Record, locator, open_members, open_relative, validate,
};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

struct WalkFrame {
    directory: File,
    locator: MemberLocator,
    stream: Option<MemberStream>,
    members_done: bool,
    entries: [u8; CHUNK],
    available: usize,
    cursor: usize,
}

impl WalkFrame {
    fn new(directory: File, locator: MemberLocator) -> Self {
        Self {
            directory,
            locator,
            stream: None,
            members_done: false,
            entries: [0; CHUNK],
            available: 0,
            cursor: 0,
        }
    }
}

/// Per-run DFS scheduling state: depth-bounded directory descriptors and exactly
/// one active membership stream with fixed unread/parser storage. Cached records
/// remain candidates; a resumed batch can never establish complete absence.
#[derive(Default)]
pub struct CgroupWalkState {
    root: Option<(u64, u64)>,
    frames: Vec<WalkFrame>,
    path_bytes: usize,
}

impl CgroupWalkState {
    fn pop(&mut self) {
        if let Some(frame) = self.frames.pop() {
            self.path_bytes -= frame.locator.bytes();
        }
    }

    fn fd_count(&self) -> usize {
        self.frames.len()
            + self
                .frames
                .iter()
                .filter(|frame| frame.stream.is_some())
                .count()
    }
}

/// Selects scheduling hints within a slice of the SAME collection allowance.
/// Its result, including a fresh complete traversal, never authorizes admission.
pub fn next_candidates(
    root: &Arc<File>,
    state: &mut CgroupWalkState,
    budget: &mut CgroupWalkBudget,
    control: &CollectionControl,
    quota: CandidateQuota,
) -> CandidateBatch {
    let mut candidates = BTreeMap::new();
    let previous = budget.slice_end();
    let end = budget.used.units.saturating_add(quota.work_units);
    budget.set_slice_end(Some(previous.map_or(end, |old| old.min(end))));
    let outcome = walk_inner(
        root,
        state,
        budget,
        control,
        quota.candidates,
        &mut candidates,
    )
    .unwrap_or_else(|outcome| outcome);
    budget.set_slice_end(previous);
    budget.retained_fds = state.fd_count();
    CandidateBatch {
        candidates,
        outcome,
        work: budget.used,
    }
}

fn walk_inner(
    root: &File,
    state: &mut CgroupWalkState,
    budget: &mut CgroupWalkBudget,
    control: &CollectionControl,
    quota: usize,
    candidates: &mut BTreeMap<u32, MemberLocator>,
) -> Result<CollectionOutcome, CollectionOutcome> {
    checkpoint(control)?;
    let mut reason = None;
    budget.charge_work(control, 1)?;
    let metadata = root
        .metadata()
        .map_err(|_| incomplete(CgroupIncomplete::UnreadableDirectory))?;
    let key = (metadata.dev(), metadata.ino());
    if state.root.is_some_and(|original| original != key) {
        state.frames.clear();
        state.path_bytes = 0;
        reason = Some(CgroupIncomplete::ReplacedDirectory);
    }
    state.root = Some(key);
    let resumed = !state.frames.is_empty();
    budget.path(state.path_bytes)?;
    budget.fds(state.fd_count() + 1)?;
    if state.frames.is_empty() {
        budget.directory()?;
        let directory = open_relative(root, Path::new(""), budget, control, 1)?;
        let member = locator(&directory, PathBuf::new(), budget, control)?;
        state.frames.push(WalkFrame::new(directory, member));
    } else if !state.frames.last().expect("nonempty").members_done {
        budget.directory()?;
    }
    while !state.frames.is_empty() {
        checkpoint(control)?;
        if candidates.len() >= quota {
            return Err(incomplete(CgroupIncomplete::DiscoverySlice));
        }
        let live_fds = state.fd_count() + 1;
        let frame = state.frames.last_mut().expect("nonempty");
        if let Err(outcome) = validate(root, &frame.locator, budget, control, live_fds) {
            if outcome == incomplete(CgroupIncomplete::ReplacedDirectory) {
                reason.get_or_insert(CgroupIncomplete::ReplacedDirectory);
                state.pop();
                continue;
            }
            return Err(outcome);
        }
        if !frame.members_done {
            let stream_live = if frame.stream.is_none() {
                let (file, stamp) = match open_members(&frame.directory, budget, control, live_fds)
                {
                    Ok(opened) => opened,
                    Err(CollectionOutcome::Incomplete(
                        issue @ (CgroupIncomplete::UnreadableMembership
                        | CgroupIncomplete::UnsupportedMembership),
                    )) => {
                        reason.get_or_insert(issue);
                        frame.members_done = true;
                        continue;
                    }
                    Err(outcome) => return Err(outcome),
                };
                frame.stream = Some(MemberStream::new(file, stamp));
                live_fds + 1
            } else {
                live_fds
            };
            let stream = frame.stream.as_mut().expect("opened stream");
            let mut context = ReadContext {
                root,
                locator: &frame.locator,
                budget,
                control,
                live_fds: stream_live,
            };
            match stream.peek(&mut context) {
                Ok(Record::Pid(pid)) => {
                    if let std::collections::btree_map::Entry::Vacant(entry) = candidates.entry(pid)
                    {
                        if frame.locator.bytes()
                            > context
                                .budget
                                .limits
                                .path_bytes
                                .saturating_sub(state.path_bytes)
                        {
                            reason.get_or_insert(CgroupIncomplete::PathBytesLimit);
                            stream.accept();
                            continue;
                        }
                        context.budget.candidate(pid, control)?;
                        context.budget.path(frame.locator.bytes())?;
                        context.budget.charge_work(control, 1)?;
                        entry.insert(frame.locator.clone());
                    }
                    stream.accept();
                    continue;
                }
                Ok(Record::Malformed) => {
                    reason.get_or_insert(CgroupIncomplete::MalformedMembership);
                    stream.accept();
                    continue;
                }
                Ok(Record::Eof) => {
                    frame.stream = None;
                    frame.members_done = true;
                    continue;
                }
                Err(CollectionOutcome::Incomplete(
                    issue @ (CgroupIncomplete::UnreadableMembership
                    | CgroupIncomplete::UnsupportedMembership
                    | CgroupIncomplete::ChangedMembership),
                )) => {
                    reason.get_or_insert(issue);
                    frame.stream = None;
                    frame.members_done = true;
                    continue;
                }
                Err(CollectionOutcome::Incomplete(CgroupIncomplete::ReplacedDirectory)) => {
                    reason.get_or_insert(CgroupIncomplete::ReplacedDirectory);
                    state.pop();
                    continue;
                }
                Err(outcome) => return Err(outcome),
            }
        }
        budget.charge_work(control, 1)?;
        if frame.cursor == frame.available {
            // SAFETY: retained directory and bounded writable buffer are valid.
            let amount = unsafe {
                libc::syscall(
                    libc::SYS_getdents64,
                    frame.directory.as_raw_fd(),
                    frame.entries.as_mut_ptr(),
                    CHUNK,
                )
            };
            if amount > 0 {
                frame.available = amount as usize;
                frame.cursor = 0;
            }
            checkpoint(control)?;
            if amount < 0 {
                reason.get_or_insert(CgroupIncomplete::UnreadableDirectory);
                state.pop();
                continue;
            }
            match validate(root, &frame.locator, budget, control, live_fds) {
                Ok(()) => {}
                Err(CollectionOutcome::Incomplete(CgroupIncomplete::ReplacedDirectory)) => {
                    reason.get_or_insert(CgroupIncomplete::ReplacedDirectory);
                    state.pop();
                    continue;
                }
                Err(outcome) => return Err(outcome),
            }
            if amount == 0 {
                state.pop();
                continue;
            }
        }
        let record = &frame.entries[frame.cursor..frame.available];
        if record.len() < 20 {
            reason.get_or_insert(CgroupIncomplete::UnreadableDirectory);
            state.pop();
            continue;
        }
        let length = usize::from(u16::from_ne_bytes([record[16], record[17]]));
        if length < 20 || length > record.len() {
            reason.get_or_insert(CgroupIncomplete::UnreadableDirectory);
            state.pop();
            continue;
        }
        let inode = u64::from_ne_bytes(record[..8].try_into().expect("fixed inode"));
        let kind = record[18];
        let Some(end) = record[19..length].iter().position(|byte| *byte == 0) else {
            reason.get_or_insert(CgroupIncomplete::UnreadableDirectory);
            state.pop();
            continue;
        };
        let name = &record[19..19 + end];
        if name == b"." || name == b".." || name == b"cgroup.procs" || name.is_empty() {
            frame.cursor += length;
            continue;
        }
        let is_directory = if kind == libc::DT_UNKNOWN {
            budget.charge_work(control, 1)?;
            let name = CString::new(name)
                .map_err(|_| incomplete(CgroupIncomplete::UnreadableDirectory))?;
            let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
            // SAFETY: fstatat fills stat on success; the final symlink is not followed.
            if unsafe {
                libc::fstatat(
                    frame.directory.as_raw_fd(),
                    name.as_ptr(),
                    stat.as_mut_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                checkpoint(control)?;
                reason.get_or_insert(CgroupIncomplete::UnreadableDirectory);
                frame.cursor += length;
                continue;
            }
            // SAFETY: the successful fstatat initialized the structure.
            let mode = unsafe { stat.assume_init() }.st_mode & libc::S_IFMT;
            if mode == libc::S_IFLNK {
                reason.get_or_insert(CgroupIncomplete::UnreadableDirectory);
            }
            mode == libc::S_IFDIR
        } else {
            if kind == libc::DT_LNK {
                reason.get_or_insert(CgroupIncomplete::UnreadableDirectory);
            }
            kind == libc::DT_DIR
        };
        if !is_directory {
            frame.cursor += length;
            continue;
        }
        // Permanent barriers are skipped, not retried at the same entry forever.
        let parent_len = frame.locator.bytes();
        let path_len = parent_len + usize::from(parent_len != 0) + name.len();
        let barrier = if live_fds - 1 > budget.limits.depth {
            Some(CgroupIncomplete::DepthLimit)
        } else if path_len > budget.limits.path_bytes.saturating_sub(state.path_bytes) {
            Some(CgroupIncomplete::PathBytesLimit)
        } else if live_fds + 3 > budget.limits.open_fds {
            Some(CgroupIncomplete::FdLimit)
        } else {
            None
        };
        if let Some(issue) = barrier {
            reason.get_or_insert(issue);
            frame.cursor += length;
            continue;
        }
        budget.directory()?;
        budget.path(path_len)?;
        let path = frame
            .locator
            .relative()
            .join(std::ffi::OsStr::from_bytes(name));
        match open_relative(root, &path, budget, control, live_fds) {
            Ok(directory) => {
                let member = locator(&directory, path, budget, control)?;
                frame.cursor += length;
                if member.key() != (key.0, inode) {
                    reason.get_or_insert(CgroupIncomplete::ReplacedDirectory);
                    continue;
                }
                state.path_bytes += member.bytes();
                state.frames.push(WalkFrame::new(directory, member));
            }
            Err(CollectionOutcome::Incomplete(CgroupIncomplete::UnreadableDirectory)) => {
                reason.get_or_insert(CgroupIncomplete::UnreadableDirectory);
                frame.cursor += length;
            }
            Err(outcome) => return Err(outcome),
        }
    }
    checkpoint(control)?;
    Ok(reason.map_or(
        if resumed {
            incomplete(CgroupIncomplete::Continuation)
        } else {
            CollectionOutcome::Complete
        },
        incomplete,
    ))
}
