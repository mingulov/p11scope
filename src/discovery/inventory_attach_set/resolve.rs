//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_attach_set.rs

use super::*;

/// Why one module's growth was not added. `recorded` when its gap was
/// already pushed (a changed object records its own).
pub(super) struct Refusal {
    pub(super) cause: String,
    pub(super) recorded: bool,
    pub(super) kind: RefusalKind,
    pub(super) budget: Option<(&'static str, usize, usize)>,
}

/// The refusal class gap dedup keys on (defined in the model crate).
pub(super) use p11scope_model::AttachRefusalClass as RefusalKind;

/// How one plan object maps onto the retained objects this pass.
#[derive(Debug, Clone)]
pub(super) enum Resolution {
    Known(AttachObjectId),
    Fresh,
    /// Never extended; `recorded` when its gap was already pushed.
    Blocked {
        reason: String,
        recorded: bool,
    },
}

pub(super) const POLICY_MISMATCH: &str = "the inventory attach set absorbs only a plan lowered under its \
     own Inventory policy and endpoint budget; this module was not added";

pub(super) fn endpoint_noun(count: usize) -> &'static str {
    if count == 1 { "endpoint" } else { "endpoints" }
}

impl InventoryAttachSet {
    /// What the plan object `id` is to the retained ones.
    #[expect(
        clippy::disallowed_fields,
        reason = "a file is found by what a program has mapped"
    )]
    pub(super) fn resolve(
        &mut self,
        pins: &PinnedObjects,
        id: PinnedObjectId,
        gaps: &mut Vec<AttachGap>,
        prepared: Option<&PreparedProviderFacts>,
        notes: &mut DecisionLog,
    ) -> Resolution {
        let Some(summary) = pins.summary(id) else {
            return Resolution::Blocked {
                reason: format!(
                    "plan object {} is not pinned in this pass's aggregate",
                    id.0
                ),
                recorded: false,
            };
        };
        let Some(file) = module_key(pins, id) else {
            return Resolution::Blocked {
                reason: format!("{} carries no comparable digest", summary.path),
                recorded: false,
            };
        };
        let held = self.held_for(summary.key, &file, pins, id, prepared);
        let mut choice = choose(&held, PassFacts::default(), || false);
        // A file that changed after this pass opened it gets no hooks now. If the known
        // one ended for it, its hooks would leave and none come in their place, also
        // where a container only touched it. The next pass sees which file it is.
        if matches!(choice, FileChoice::NewBytes(_))
            && !matches!(
                pins.object_answer(id),
                Ok(FileAnswer::Proven | FileAnswer::Reading)
            )
        {
            choice = FileChoice::LookAgain(LookFor::Bytes);
        }
        match choice {
            FileChoice::Known(object) => {
                self.record_view(summary.key, object);
                return Resolution::Known(object);
            }
            FileChoice::NewBytes(object) => {
                self.end_old_bytes(object, gaps);
                self.drop_raw_member(&summary.key, object);
            }
            _ => {}
        }
        let (branch, refusal) = match choice {
            FileChoice::Known(_) | FileChoice::New => ("new", None),
            FileChoice::Beside(_) => ("copy-beside", None),
            FileChoice::NewBytes(_) => ("new-bytes", None),
            FileChoice::LookAgain(looked_for) => ("waits", Some(looked_for.meanwhile())),
            FileChoice::Refused(refusal) => ("refused", Some(refusal)),
        };
        let retained = held.iter().find(|it| it.counts());
        let retained = retained.map(|it| &self.objects[it.id.0 as usize]);
        notes.push(AttachDecisionNote {
            key: summary.key,
            path: summary.path.to_string(),
            branch,
            retained: retained.map(|it| it.borrowed_file_and_digest().1.to_string()),
            incoming: summary.sha256.to_string(),
            incoming_pre: summary.pre_copy_up,
        });
        match refusal {
            None => Resolution::Fresh,
            Some(refusal) => Resolution::Blocked {
                reason: format!("{}: {}", summary.path, refusal.text()),
                recorded: false,
            },
        }
    }

    /// The retained files that the pinned `id` can be, or be a copy of: those
    /// under `key` and those of its identity, and what `id` is to each.
    fn held_for(
        &mut self,
        key: ObjectKey,
        file: &AttachModuleKey,
        pins: &PinnedObjects,
        id: PinnedObjectId,
        prepared: Option<&PreparedProviderFacts>,
    ) -> Vec<Held<AttachObjectId>> {
        let held = |set: &Self, object: AttachObjectId, found_by| Held {
            id: object,
            relation: set.relation(object, pins, id, prepared),
            found_by,
            hooks: set.objects[object.0 as usize].hooks(),
        };
        let mut all = Vec::new();
        for object in self.by_raw.get(&key).cloned().unwrap_or_default() {
            #[expect(
                clippy::disallowed_methods,
                reason = "the number only finds candidates, and the owner compares the files"
            )]
            let has_the_key = self.objects[object.0 as usize].object_key() == key;
            let one = if has_the_key {
                held(self, object, FoundBy::Number)
            } else {
                held(self, object, FoundBy::OldNumber)
            };
            // The device of an overlay goes to the next container.
            if !has_the_key && !one.counts() {
                self.drop_raw_member(&key, object);
            }
            all.push(one);
        }
        // Each further comparison can be a question to the kernel.
        for object in self.by_file.get(file).into_iter().flatten() {
            if all.iter().any(Held::serves) {
                break;
            }
            if all.iter().all(|it| it.id != *object) {
                all.push(held(self, *object, FoundBy::Bytes));
            }
        }
        all
    }

    /// A pass can prove which retained file lies below a copy. Every file of the
    /// pass is compared with that knowledge. False when `work` ran out.
    #[expect(
        clippy::disallowed_fields,
        reason = "a file is found by what a program has mapped"
    )]
    pub(super) fn note_files_below(
        &mut self,
        pins: &PinnedObjects,
        mut work: impl FnMut(usize) -> bool,
    ) -> bool {
        for below in pins.pinned().filter(|it| it.pre_copy_up) {
            for object in self.by_raw.get(&below.key).into_iter().flatten() {
                if !work(10) {
                    return false;
                }
                let target = &mut self.objects[object.0 as usize];
                if !target.is_below_a_copy() && target.relation_to(pins, below.id) == Relation::Same
                {
                    target.note_below_a_copy();
                }
            }
        }
        true
    }

    /// The library file of `object` was written over, or was found changed before
    /// it became the same again. What its hooks
    /// counted stays, and the report says so once.
    fn end_old_bytes(&mut self, object: AttachObjectId, gaps: &mut Vec<AttachGap>) {
        let object = &self.objects[object.0 as usize];
        if object.has_ended() {
            return;
        }
        object.end();
        self.invalidate_count_memberships();
        gaps.push(AttachGap {
            subject: CHANGED_SUBJECT.into(),
            reason: CHANGED_REASON.into(),
            budget: None,
        });
    }

    /// No pass comes any more: ends the files that were found changed, or lost their
    /// hooks to a writer, since the last one.
    pub(crate) fn end_changed_files(&mut self) -> Vec<AttachGap> {
        let mut gaps = Vec::new();
        for number in 0..self.objects.len() {
            if self.objects[number].hooks() == Hooks::Stopped {
                self.end_old_bytes(AttachObjectId(number as u32), &mut gaps);
            }
        }
        gaps
    }

    /// Drops one member from a raw key's routing list, removing the key
    /// once no member names it.
    fn drop_raw_member(&mut self, key: &ObjectKey, object: AttachObjectId) {
        let Some(objects) = self.by_raw.get_mut(key) else {
            return;
        };
        let Some(at) = objects.iter().position(|member| *member == object) else {
            return;
        };
        objects.remove(at);
        if objects.is_empty() {
            self.by_raw.remove(key);
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "the number only finds candidates, and the owner compares the files"
        )]
        if self.objects[object.0 as usize].object_key() != *key {
            self.aliases = self.aliases.saturating_sub(1);
        }
    }

    /// What the pinned `id` is to the retained `object`.
    fn relation(
        &self,
        object: AttachObjectId,
        pins: &PinnedObjects,
        id: PinnedObjectId,
        prepared: Option<&PreparedProviderFacts>,
    ) -> Relation {
        prepared.map_or_else(
            || self.objects[object.0 as usize].relation_to(pins, id),
            |facts| facts.relation(object, id),
        )
    }

    /// Records that `object` was seen under `key`, so that a later change that
    /// only this key shows is one of the retained file. A key has at most two
    /// files: a third view is not recorded.
    fn record_view(&mut self, key: ObjectKey, object: AttachObjectId) {
        let members = self.by_raw.get(&key);
        if members.is_some_and(|it| it.contains(&object) || it.len() >= 2)
            || self.aliases >= self.limit()
        {
            return;
        }
        self.by_raw.entry(key).or_default().push(object);
        self.aliases += 1;
    }
}
