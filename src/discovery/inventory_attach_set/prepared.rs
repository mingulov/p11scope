//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_attach_set.rs

use super::*;

/// A file the preparation could not keep: it changed, was deleted or cannot be
/// read. It is left out alone, and the commit refuses what needed it with
/// `reason`, as the pass without `--cgroup` does.
pub(super) struct LeftOut {
    file: std::sync::Arc<std::fs::File>,
    key: ObjectKey,
    file_key: Option<AttachModuleKey>,
    reason: String,
}

type PreparedInput = Result<RetainedInventoryTarget, LeftOut>;

/// The keys under which an input, kept or left out, can be a retained object.
#[expect(
    clippy::disallowed_methods,
    reason = "the number only finds candidates, and the owner compares the files"
)]
fn keys_of(input: &PreparedInput) -> (ObjectKey, Option<AttachModuleKey>) {
    match input {
        Ok(target) => (target.object_key(), Some(AttachModuleKey::of(target))),
        Err(left_out) => (left_out.key, left_out.file_key.clone()),
    }
}

pub(super) struct PreparedProviderFacts {
    inputs: BTreeMap<PinnedObjectId, PreparedInput>,
    existing: BTreeMap<(AttachObjectId, PinnedObjectId), Relation>,
    pub(super) incoming: BTreeMap<(PinnedObjectId, PinnedObjectId), Relation>,
    pub(super) origins: BTreeMap<AttachObjectId, PinnedObjectId>,
    base_objects: usize,
}

impl PreparedProviderFacts {
    /// Two files that share no key and no identity were not compared.
    pub(super) fn relation(&self, object: AttachObjectId, input: PinnedObjectId) -> Relation {
        let known = if (object.0 as usize) < self.base_objects {
            self.existing.get(&(object, input))
        } else {
            match self.origins.get(&object) {
                Some(origin) if *origin == input => Some(&Relation::Same),
                Some(origin) => self.incoming.get(&(*origin, input)),
                None => None,
            }
        };
        known.copied().unwrap_or(Relation::Other)
    }
    /// The kept file of `input`, or why it was left out.
    pub(super) fn share_input(
        &self,
        input: PinnedObjectId,
    ) -> Result<RetainedInventoryTarget, String> {
        match self.inputs.get(&input) {
            Some(Ok(target)) => Ok(target.share()),
            Some(Err(left_out)) => Err(left_out.reason.clone()),
            None => Err("cgroup provider input was not prepared".into()),
        }
    }
    /// Whether the preparation saw this very file of this very aggregate.
    #[expect(
        clippy::disallowed_fields,
        reason = "a file is found by what a program has mapped"
    )]
    fn contains_exact(&self, pins: &PinnedObjects, input: PinnedObjectId) -> bool {
        let Some(prepared) = self.inputs.get(&input) else {
            return false;
        };
        let held = match prepared {
            Ok(target) => target.borrowed_file_and_digest().0,
            Err(left_out) => left_out.file.clone(),
        };
        let (key, file) = keys_of(prepared);
        pins.file_for(input)
            .is_some_and(|file| std::sync::Arc::ptr_eq(&file, &held))
            && pins
                .summary(input)
                .is_some_and(|summary| summary.key == key)
            && module_key(pins, input) == file
    }
}

/// Exclusive attach-set custody prevents its resolution state changing between
/// read preparation and consumption. Every input retains the exact opened File.
/// The final allowed-PID lowering may consume a subset; it never reruns stat.
pub(crate) struct PreparedAbsorption<'a> {
    pub(super) set: &'a mut InventoryAttachSet,
    facts: PreparedProviderFacts,
}

impl PreparedAbsorption<'_> {
    pub(crate) fn absorb(
        mut self,
        plan: &AttachPlan,
        pins: &PinnedObjects,
        mut work: impl FnMut(usize) -> bool,
    ) -> Result<AbsorbOutcome, String> {
        if !work(
            plan.slots
                .len()
                .saturating_mul(8)
                .saturating_add(plan.modules.len().saturating_mul(8))
                .saturating_add(1),
        ) {
            return Err("cgroup provider commit allowance exhausted".into());
        }
        for input in plan
            .slots
            .iter()
            .filter(|slot| plan.is_active(slot.index))
            .map(|slot| slot.object)
            .chain(plan.modules.iter().map(|module| module.object))
        {
            if !work(2) || !self.facts.contains_exact(pins, input) {
                return Err(
                    "cgroup provider preparation no longer names the exact aggregate input".into(),
                );
            }
        }
        Ok(self.set.absorb_with(plan, pins, Some(&mut self.facts)))
    }
}

impl InventoryAttachSet {
    pub(crate) fn prepare_absorption(
        &mut self,
        pins: &PinnedObjects,
        mut work: impl FnMut(usize) -> bool,
    ) -> Result<PreparedAbsorption<'_>, String> {
        let mut facts = PreparedProviderFacts {
            inputs: BTreeMap::new(),
            existing: BTreeMap::new(),
            incoming: BTreeMap::new(),
            origins: BTreeMap::new(),
            base_objects: self.objects.len(),
        };
        for summary in pins.pinned() {
            let bytes = summary
                .path
                .len()
                .saturating_mul(2)
                .saturating_add(summary.sha256.len())
                .saturating_add(summary.build_id.map_or(0, str::len));
            if !work(bytes.div_ceil(16).saturating_add(8)) {
                return Err(
                    "cgroup provider preparation interrupted or allowance exhausted".into(),
                );
            }
            let target = pins.retain_inventory_target(summary.id);
            #[cfg(test)]
            provider_read_test::retention_returned();
            // One file that cannot be kept does not end the pass for the others.
            #[expect(
                clippy::disallowed_fields,
                reason = "a file is found by what a program has mapped"
            )]
            let target = match target {
                Ok(target) => Ok(target),
                Err(reason) => match pins.file_for(summary.id) {
                    Some(file) => Err(LeftOut {
                        file,
                        key: summary.key,
                        file_key: module_key(pins, summary.id),
                        reason,
                    }),
                    None => return Err(reason),
                },
            };
            if !work(1) {
                return Err("cgroup provider preparation interrupted after retention".into());
            }
            facts.inputs.insert(summary.id, target);
        }
        if !self.note_files_below(pins, &mut work) {
            return Err("cgroup provider resolution interrupted".into());
        }
        for (&input, prepared) in &facts.inputs {
            if !work(2) {
                return Err("cgroup provider resolution interrupted".into());
            }
            let mut candidates = BTreeSet::new();
            let (key, file) = keys_of(prepared);
            if let Some(objects) = self.by_raw.get(&key) {
                for object in objects {
                    if !work(1) {
                        return Err("cgroup provider resolution interrupted".into());
                    }
                    candidates.insert(*object);
                }
            }
            if let Some(objects) = file.and_then(|file| self.by_file.get(&file)) {
                for &object in objects {
                    if !work(1) {
                        return Err("cgroup provider resolution interrupted".into());
                    }
                    candidates.insert(object);
                }
            }
            for object in candidates {
                if !work(10) {
                    return Err("cgroup provider identity comparison interrupted".into());
                }
                let retained = &self.objects[object.0 as usize];
                let relation = retained.relation_to(pins, input);
                #[cfg(test)]
                provider_read_test::comparison_returned();
                facts.existing.insert((object, input), relation);
            }
        }
        // Only inputs with a common key can be one file: they are looked up,
        // not found by comparing every input with every other one.
        let mut same_key = BTreeMap::<ObjectKey, Vec<PinnedObjectId>>::new();
        let mut same_file = BTreeMap::<AttachModuleKey, Vec<PinnedObjectId>>::new();
        for (&input, prepared) in &facts.inputs {
            if !work(2) {
                return Err("cgroup provider input comparison interrupted".into());
            }
            let (key, file) = keys_of(prepared);
            same_key.entry(key).or_default().push(input);
            if let Some(file) = file {
                same_file.entry(file).or_default().push(input);
            }
        }
        for (&origin, target) in &facts.inputs {
            // Only a kept file becomes a retained object to compare with.
            let Ok(target) = target else {
                continue;
            };
            let mut candidates = BTreeSet::new();
            #[expect(
                clippy::disallowed_methods,
                reason = "the number only finds candidates, and the owner compares the files"
            )]
            for input in (same_key.get(&target.object_key()).into_iter())
                .chain(same_file.get(&AttachModuleKey::of(target)))
                .flatten()
            {
                if !work(1) {
                    return Err("cgroup provider input comparison interrupted".into());
                }
                if *input != origin {
                    candidates.insert(*input);
                }
            }
            for input in candidates {
                if !work(10) {
                    return Err("cgroup provider input comparison interrupted".into());
                }
                let relation = target.relation_to(pins, input);
                #[cfg(test)]
                provider_read_test::comparison_returned();
                facts.incoming.insert((origin, input), relation);
            }
        }
        if !work(1) {
            return Err("cgroup provider preparation interrupted before completion".into());
        }
        Ok(PreparedAbsorption { set: self, facts })
    }
}
