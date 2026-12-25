//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_attach_set.rs

use super::*;

pub(super) struct RetainedObject {
    pub(super) target: RetainedInventoryTarget,
    /// Sticky: once set, this object is never extended again.
    pub(super) changed: Option<String>,
}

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

/// What a pinned file is to a retained object of the same key that is not the
/// same any more.
enum NewBytes {
    Proven,
    /// One of the two is being read again.
    Unknown,
    OtherFile,
}

pub(super) const POLICY_MISMATCH: &str = "the inventory attach set absorbs only a plan lowered under its \
     own Inventory policy and endpoint budget; this module was not added";

pub(super) fn endpoint_noun(count: usize) -> &'static str {
    if count == 1 { "endpoint" } else { "endpoints" }
}

impl InventoryAttachSet {
    /// Maps one plan object onto the retained objects: by raw maps key
    /// first (an equal key with unequal identity is a changed object), then
    /// by content (the same file under another key or mount).
    pub(super) fn resolve(
        &mut self,
        pins: &PinnedObjects,
        id: PinnedObjectId,
        gaps: &mut Vec<AttachGap>,
        prepared: Option<&PreparedProviderFacts>,
        notes: &mut DecisionLog,
        pair_keys: &BTreeSet<ObjectKey>,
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
        if let Some(objects) = self.by_raw.get(&summary.key).cloned() {
            // A key names one object — or two for a witness-proven
            // copy-up pair. Route by proof among the live members: an
            // identity match wins first, so a proven companion never
            // shadows its retained side. Stale aliases drop per member,
            // exactly as before.
            let mut live = Vec::with_capacity(objects.len());
            for object in objects {
                let same_key = self.objects[object.0 as usize].target.object_key() == summary.key;
                if !same_key {
                    // The retained fd keeps the object's own raw key from
                    // naming another file, but not an alias key from another
                    // mount: an anonymous overlay device can be recycled once
                    // its container exits. Staleness is tested first, whether
                    // or not the object is already changed: a mismatch under
                    // an alias is the object only when the fd is still the
                    // same kernel file (a real in-place rewrite); otherwise
                    // the alias is stale and drops, and the pinned file is
                    // looked up by content like any unseen key.
                    let same = prepared.map_or_else(
                        || {
                            self.objects[object.0 as usize]
                                .target
                                .same_object_as(pins, id)
                        },
                        |facts| facts.relation(object, id).same_object,
                    );
                    let same_file = prepared.map_or_else(
                        || {
                            self.objects[object.0 as usize]
                                .target
                                .same_kernel_file_as(pins, id)
                        },
                        |facts| facts.relation(object, id).same_kernel_file,
                    );
                    if !same && !same_file {
                        self.drop_raw_member(&summary.key, object);
                        self.aliases = self.aliases.saturating_sub(1);
                        continue;
                    }
                }
                live.push(object);
            }
            if live.is_empty() {
                return self.resolve_by_content(pins, id, prepared, notes, pair_keys);
            }
            for &object in &live {
                let same = prepared.map_or_else(
                    || {
                        self.objects[object.0 as usize]
                            .target
                            .same_object_as(pins, id)
                    },
                    |facts| facts.relation(object, id).same_object,
                );
                if same {
                    if let Some(reason) = &self.objects[object.0 as usize].changed {
                        return Resolution::Blocked {
                            reason: reason.clone(),
                            recorded: true,
                        };
                    }
                    if pair_keys.contains(&summary.key)
                        || self.objects[object.0 as usize].target.pre_copy_up()
                    {
                        let matched = self.objects[object.0 as usize]
                            .target
                            .borrowed_file_and_digest()
                            .1
                            .to_string();
                        notes.push(AttachDecisionNote {
                            key: summary.key,
                            path: summary.path.to_string(),
                            branch: "known-by-identity",
                            retained: Some(matched),
                            incoming: summary.sha256.to_string(),
                            incoming_pre: summary.pre_copy_up,
                            direction: None,
                            endpoints: None,
                        });
                    }
                    return Resolution::Known(object);
                }
            }
            // No identity match among the members. Under a pair key,
            // the same file may still be retained under another key:
            // route it by content (single-member keys keep today's
            // flow exactly and never reach here).
            if live.len() > 1 {
                // Probe the content route without noting: a Known
                // result keeps its note, while a Fresh one is
                // discarded (the pair proof below decides) and notes
                // nothing.
                let mut probe = DecisionLog::default();
                if let Resolution::Known(object) =
                    self.resolve_by_content(pins, id, prepared, &mut probe, pair_keys)
                {
                    notes.append(probe);
                    return Resolution::Known(object);
                }
            }
            // Admit a companion only through this pass's proven copy-up
            // pair, which names both digests under the key. The fresh
            // proof stands on its own: a changed mark on a member
            // vetoes nothing here (the marked object itself is still
            // never extended). A pair key keeps at most two members:
            // the companion proof admits the second side, never a
            // third (a rewritten upper refuses below instead of
            // joining the pair).
            for &object in &live {
                let digest = self.objects[object.0 as usize]
                    .target
                    .borrowed_file_and_digest()
                    .1;
                if live.len() < 2
                    && let Some(direction) =
                        Self::copyup_pair_links(pins, summary.key, digest, summary.sha256)
                {
                    notes.push(AttachDecisionNote {
                        key: summary.key,
                        path: summary.path.to_string(),
                        branch: "copyup-pair-proof",
                        retained: Some(digest.to_string()),
                        incoming: summary.sha256.to_string(),
                        incoming_pre: summary.pre_copy_up,
                        direction: Some(direction),
                        endpoints: None,
                    });
                    return Resolution::Fresh;
                }
            }
            if live.len() == 1 {
                let member_pre = self.objects[live[0].0 as usize].target.pre_copy_up();
                if !member_pre && !summary.pre_copy_up {
                    match self.new_bytes_of(live[0], pins, id, gaps) {
                        NewBytes::Unknown => {
                            return Resolution::Blocked {
                                reason: "a library file is changing; it is hooked again once it \
                                         is read"
                                    .into(),
                                recorded: false,
                            };
                        }
                        NewBytes::Proven => {
                            self.drop_raw_member(&summary.key, live[0]);
                            return self.resolve_by_content(pins, id, prepared, notes, pair_keys);
                        }
                        NewBytes::OtherFile => {}
                    }
                }
                if let Some(reason) = &self.objects[live[0].0 as usize].changed {
                    return Resolution::Blocked {
                        reason: reason.clone(),
                        recorded: true,
                    };
                }
                if !member_pre && !summary.pre_copy_up {
                    let retained = &mut self.objects[live[0].0 as usize];
                    let reason = format!(
                        "the file with device {}:{}, inode {} changed identity since its endpoints \
                         were retained, and the attach set never extends a changed object",
                        summary.key.device.major, summary.key.device.minor, summary.key.inode
                    );
                    retained.changed = Some(reason.clone());
                    self.invalidate_count_memberships();
                    gaps.push(AttachGap {
                        subject: CHANGED_SUBJECT.into(),
                        reason: reason.clone(),
                        budget: None,
                    });
                    return Resolution::Blocked {
                        reason,
                        recorded: true,
                    };
                }
                // A proven side is never poisoned by an unproven
                // conflict: block the newcomer, keep the retained
                // object extendable for a later proven pass.
                let member = self.objects[live[0].0 as usize]
                    .target
                    .borrowed_file_and_digest()
                    .1
                    .to_string();
                notes.push(AttachDecisionNote {
                    key: summary.key,
                    path: summary.path.to_string(),
                    branch: "blocked-no-companion",
                    retained: Some(member),
                    incoming: summary.sha256.to_string(),
                    incoming_pre: summary.pre_copy_up,
                    direction: None,
                    endpoints: None,
                });
                return Resolution::Blocked {
                    reason: Self::no_companion_reason(summary.path),
                    recorded: false,
                };
            }
            // A key already naming a proven pair refuses further
            // identities without disturbing the pair.
            notes.push(AttachDecisionNote {
                key: summary.key,
                path: summary.path.to_string(),
                branch: "blocked-pair-full",
                retained: None,
                incoming: summary.sha256.to_string(),
                incoming_pre: summary.pre_copy_up,
                direction: None,
                endpoints: None,
            });
            return Resolution::Blocked {
                reason: format!(
                    "{}: this key already names a witness-proven copy-up pair; the divergent pin \
                     was not admitted",
                    summary.path
                ),
                recorded: false,
            };
        }
        self.resolve_by_content(pins, id, prepared, notes, pair_keys)
    }

    /// The library file `retained` was written over: is `id` the same file
    /// with its new bytes? Then it is hooked like a new file. The hooks in the
    /// old bytes stay with what they counted, and the report says so once.
    fn new_bytes_of(
        &mut self,
        retained: AttachObjectId,
        pins: &PinnedObjects,
        id: PinnedObjectId,
        gaps: &mut Vec<AttachGap>,
    ) -> NewBytes {
        let object = &mut self.objects[retained.0 as usize];
        if !object.target.readable_again() || !object.target.same_kernel_file_as(pins, id) {
            return NewBytes::OtherFile;
        }
        let until = *self
            .second_readings_until
            .get_or_insert_with(|| crate::clock::now() + crate::discovery::identity::SOON);
        match object.target.file_answer_until(until) {
            // The new bytes under `id` prove the change, too.
            Ok(FileAnswer::Changed | FileAnswer::Unreadable) => {}
            Ok(FileAnswer::Proven | FileAnswer::Reading) => return NewBytes::Unknown,
            Err(_) => return NewBytes::OtherFile,
        }
        if pins.object_unchanged(id) != Ok(true) {
            return NewBytes::Unknown;
        }
        if object.changed.is_none() {
            let reason = "the library file was changed while it was watched; its calls until then \
                          stay with the old file, and its new content is a new file from then on";
            object.changed = Some(reason.into());
            self.invalidate_count_memberships();
            gaps.push(AttachGap {
                subject: CHANGED_SUBJECT.into(),
                reason: reason.into(),
                budget: None,
            });
        }
        NewBytes::Proven
    }

    /// Drops one member from a raw key's routing list, removing the key
    /// once no member names it.
    fn drop_raw_member(&mut self, key: &ObjectKey, object: AttachObjectId) {
        if let Some(objects) = self.by_raw.get_mut(key) {
            objects.retain(|member| *member != object);
            if objects.is_empty() {
                self.by_raw.remove(key);
            }
        }
    }

    /// The deferred-companion refusal both the sequential
    /// single-member path and the joint arbitration below report: a
    /// proven side is present, but nothing proved its companion in
    /// this pass.
    pub(super) fn no_companion_reason(path: &str) -> String {
        format!(
            "{path}: the witness-proven pre-copy-up observation has no proven companion \
             in this pass; it was not admitted"
        )
    }

    /// Whether this pass's aggregate pairs `retained` with `incoming`
    /// under `key`: a pre-copy-up observation and a plain observation
    /// naming the two digests, with the direction saying which side
    /// carried the proof. The aggregate admits at most one pair per
    /// key, so the key scopes the proof.
    fn copyup_pair_links(
        pins: &PinnedObjects,
        key: ObjectKey,
        retained: &str,
        incoming: &str,
    ) -> Option<PairLinkDirection> {
        if retained == incoming {
            return None;
        }
        let (mut retained_pre, mut retained_plain, mut incoming_pre, mut incoming_plain) =
            (false, false, false, false);
        for summary in pins.pinned() {
            if summary.key != key {
                continue;
            }
            if summary.sha256 == retained {
                if summary.pre_copy_up {
                    retained_pre = true;
                } else {
                    retained_plain = true;
                }
            }
            if summary.sha256 == incoming {
                if summary.pre_copy_up {
                    incoming_pre = true;
                } else {
                    incoming_plain = true;
                }
            }
        }
        if retained_pre && incoming_plain {
            Some(PairLinkDirection::RetainedPre)
        } else if retained_plain && incoming_pre {
            Some(PairLinkDirection::RetainedPlain)
        } else {
            None
        }
    }

    /// The content fallback: the same file under another raw key or mount,
    /// proven by `same_object_as`, or a fresh object.
    fn resolve_by_content(
        &mut self,
        pins: &PinnedObjects,
        id: PinnedObjectId,
        prepared: Option<&PreparedProviderFacts>,
        notes: &mut DecisionLog,
        pair_keys: &BTreeSet<ObjectKey>,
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
        let Some(content) = pins.content_key(id) else {
            return Resolution::Blocked {
                reason: format!("{} carries no comparable digest", summary.path),
                recorded: false,
            };
        };
        let proven = self.by_content.get(&content).and_then(|candidates| {
            candidates.iter().copied().find(|object| {
                let retained = &self.objects[object.0 as usize];
                retained.changed.is_none()
                    && prepared.map_or_else(
                        || retained.target.same_object_as(pins, id),
                        |facts| facts.relation(*object, id).same_object,
                    )
            })
        });
        if let Some(object) = proven {
            // Record the proven view, so a later in-place change seen only
            // under this raw key reads as a changed object, never as a
            // fresh one on the same inode. A pair key keeps at most two
            // members, though: the proven routing stands, but a third
            // alias view is not recorded (the key stays watched through
            // the pair, and a changed file under it still refuses below).
            let members = self.by_raw.get(&summary.key).map_or(0, Vec::len);
            if members < 2 && self.aliases < self.limit() {
                self.by_raw.entry(summary.key).or_default().push(object);
                self.aliases += 1;
            }
            if pair_keys.contains(&summary.key)
                || self.objects[object.0 as usize].target.pre_copy_up()
            {
                let matched = self.objects[object.0 as usize]
                    .target
                    .borrowed_file_and_digest()
                    .1
                    .to_string();
                notes.push(AttachDecisionNote {
                    key: summary.key,
                    path: summary.path.to_string(),
                    branch: "known-by-content",
                    retained: Some(matched),
                    incoming: summary.sha256.to_string(),
                    incoming_pre: summary.pre_copy_up,
                    direction: None,
                    endpoints: None,
                });
            }
            return Resolution::Known(object);
        }
        notes.push(AttachDecisionNote {
            key: summary.key,
            path: summary.path.to_string(),
            branch: "fresh-by-content",
            retained: None,
            incoming: summary.sha256.to_string(),
            incoming_pre: summary.pre_copy_up,
            direction: None,
            endpoints: None,
        });
        Resolution::Fresh
    }
}
