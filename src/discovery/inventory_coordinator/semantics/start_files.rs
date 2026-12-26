//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Which providers a lane start goes on without, because their files are not
//! proven to be the ones that were read. This is the only place that decides
//! it, so all mints of one start agree.

use super::*;
use crate::discovery::identity::{FileAnswer, PinnedContentKey};
use scopekit_identity::file::change::Pin;

/// What was asked for: an object of the scan or a manifest, by its position.
/// Never the content of a file: a snapshot on btrfs has the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Asked {
    Scanned(PinnedObjectId),
    Manifest(usize),
}

/// Why a library that was asked for is not in the lane that was started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotTracked {
    /// Its file has other bytes.
    Changed,
    /// Nobody could say in time whether it has.
    NotChecked,
    /// Reading it again failed.
    Unreadable,
    /// Its file is the proven one; the start could not use it otherwise.
    Unusable,
}

impl NotTracked {
    /// `None` for a proven file.
    fn by(answer: &Result<FileAnswer, String>) -> Option<Self> {
        match answer {
            Ok(FileAnswer::Proven) => None,
            Ok(FileAnswer::Changed) => Some(Self::Changed),
            Ok(FileAnswer::Reading) => Some(Self::NotChecked),
            Ok(FileAnswer::Unreadable) | Err(_) => Some(Self::Unreadable),
        }
    }

    /// Why one of `pins` stays out, as it is known at this moment.
    fn now(pins: &PinnedObjects, of: impl Fn(PinnedObjectId) -> bool) -> Self {
        let answers = pins.answers_until(crate::clock::now(), &|| true);
        let mut lost = answers
            .iter()
            .filter(|(id, _)| of(**id))
            .filter_map(|(_, answer)| Self::by(answer));
        let first = lost.next().unwrap_or(Self::Unusable);
        if lost.any(|one| one == Self::Changed) {
            return Self::Changed;
        }
        first
    }
}

/// The files that one try hooks, kept beside it.
pub(crate) struct StartFiles {
    pins: PinnedObjects,
    providers: BTreeSet<PinnedObjectId>,
    before: BTreeMap<PinnedObjectId, Option<Pin>>,
}

impl StartFiles {
    pub(crate) fn of(subset: &AttestedSubset) -> Self {
        Self {
            before: subset.pins().metadata_now(),
            pins: subset.pins().clone(),
            providers: subset.required().keys().copied().collect(),
        }
    }

    /// Whether any of them was touched since. That can refuse a try also when
    /// the bytes prove to be the same.
    pub(crate) fn touched(&self) -> bool {
        self.pins.metadata_now() != self.before
    }

    fn unproven(
        &self,
        until: std::time::Instant,
        stopped: &dyn Fn() -> bool,
    ) -> BTreeMap<PinnedObjectId, NotTracked> {
        self.pins
            .answers_until(until, stopped)
            .into_iter()
            .filter_map(|(id, answer)| Some((id, NotTracked::by(&answer)?)))
            .collect()
    }
}

/// One library that was asked for and is not in the lane.
pub(crate) struct LeftBehind {
    pub(crate) path: String,
    /// The inode of its file, where the scan found it.
    pub(crate) ino: Option<u64>,
    pub(crate) why: NotTracked,
}

/// The providers a scan start is restricted to, each with its path.
pub(crate) type ScanAdmission = BTreeMap<PinnedContentKey, String>;

impl SemanticInputs {
    /// Every provider is judged anew.
    pub(crate) fn begin_start(&mut self) {
        if let Some(retained) = self.retained.as_mut() {
            retained.left_out.clear();
        }
    }

    pub(crate) fn left_any_out(&self) -> bool {
        let retained = self.retained.as_ref();
        retained.is_some_and(|retained| !retained.left_out.is_empty())
    }

    /// Asks all files of one try side by side until `until`. A provider whose
    /// file is not proven by then stays out of every further mint of this
    /// start. `true` when there is a new one: each time there are fewer left.
    pub(crate) fn leave_unproven_out(
        &mut self,
        files: &StartFiles,
        scanned: bool,
        until: std::time::Instant,
        stopped: &dyn Fn() -> bool,
    ) -> bool {
        let unproven = files.unproven(until, stopped);
        let Some(retained) = self.retained.as_mut().filter(|_| !stopped()) else {
            return false;
        };
        let before = retained.left_out.len();
        if scanned {
            for (id, why) in unproven {
                retained.left_out.entry(Asked::Scanned(id)).or_insert(why);
            }
        } else {
            for (index, input) in retained.inputs.iter().enumerate() {
                let whys = input
                    .pins
                    .pinned()
                    .filter_map(|pin| unproven.get(&files.pins.id_for_path(pin.path)?));
                for why in whys {
                    let known = retained.left_out.entry(Asked::Manifest(index));
                    let known = known.or_insert(*why);
                    if *why == NotTracked::Changed {
                        *known = *why;
                    }
                }
            }
        }
        retained.left_out.len() > before
    }

    /// The libraries of the scan that were asked for and are not in `seated`.
    pub(crate) fn scanned_left_behind(
        &self,
        (modules, pins): &ScanSources,
        admission: Option<&ScanAdmission>,
        seated: &StartFiles,
    ) -> Vec<LeftBehind> {
        let left_out = self.retained.as_ref().map(|retained| &retained.left_out);
        let mut absent = admission.cloned().unwrap_or_default();
        let objects: BTreeSet<_> = modules.iter().map(|module| module.object).collect();
        let mut behind = Vec::new();
        for id in objects {
            let Some((key, file)) = pins.content_key(id).zip(pins.summary(id)) else {
                continue;
            };
            let known = left_out.and_then(|all| all.get(&Asked::Scanned(id)));
            let asked = known.is_some() || admission.is_some_and(|all| all.contains_key(&key));
            absent.remove(&key);
            if asked && !seated.providers.contains(&id) {
                behind.push(LeftBehind {
                    path: file.path.to_string(),
                    ino: Some(key.ino()),
                    why: known
                        .copied()
                        .unwrap_or_else(|| NotTracked::now(pins, |other| other == id)),
                });
            }
        }
        behind.extend(absent.into_iter().map(|(key, path)| LeftBehind {
            path,
            ino: Some(key.ino()),
            why: NotTracked::Unusable,
        }));
        behind
    }

    /// The libraries of the manifests that are not in `seated`. Without a lane
    /// only those whose files are the reason: the others share the lane's own.
    pub(crate) fn manifests_left_behind(&self, seated: Option<&StartFiles>) -> Vec<LeftBehind> {
        let Some(retained) = &self.retained else {
            return Vec::new();
        };
        let mut behind: BTreeMap<String, NotTracked> = BTreeMap::new();
        for (index, input) in retained.inputs.iter().enumerate() {
            let path = &input.manifest.module_path;
            let known = retained.left_out.get(&Asked::Manifest(index)).copied();
            let is_seated = seated.is_some_and(|files| {
                let id = files.pins.id_for_path(path);
                id.is_some_and(|id| files.providers.contains(&id))
            });
            if is_seated || seated.is_none() && known.is_none() {
                continue;
            }
            let why = known.unwrap_or_else(|| NotTracked::now(&input.pins, |_| true));
            behind.entry(path.clone()).or_insert(why);
        }
        if seated.is_some() {
            // A manifest that could not be read names no library.
            for path in &self.paths {
                if !retained.inputs.iter().any(|input| input.path == *path) {
                    behind.insert(path.display().to_string(), NotTracked::Unusable);
                }
            }
        }
        behind
            .into_iter()
            .map(|(path, why)| LeftBehind {
                path,
                ino: None,
                why,
            })
            .collect()
    }
}
