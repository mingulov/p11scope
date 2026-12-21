//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/events.rs

use super::*;

/// The most key-operation records one pass writes; the rest wait,
/// counted in `key_operation_events_deferred`.
pub(crate) const KEY_OPERATION_EVENTS_PER_PASS: usize = 4096;

/// What the stream last carried for one projection row: a 128-bit
/// keyed digest of the exact payload plus the generation that
/// carried it (the rotation backstop, like every other emitter)
/// and that record's line bytes (the combined dump's size bound).
#[derive(Debug, Clone, Copy)]
pub(super) struct KeyOperationDigest {
    pub(super) exact: (u64, u64),
    pub(super) generation: u64,
    pub(super) bytes: u64,
}

/// Per-pass key-operation emission accounting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct KeyOperationEmitted {
    pub emitted: usize,
    pub deferred: usize,
}

/// Bounded changed-row delivery for the H9 projection: `object_observed`
/// and `key_operations_observed` row events, each a cumulative row
/// snapshot at its publication revision. A row emits when its ROW
/// digest changed since the stream last carried it (the revision
/// rides in the event for ordering but never dirties the digest: a
/// revision bump alone re-emits nothing), or when its last record
/// aged out of retention (rotation backstop). Consumers key rows by
/// (bucket, row key) and replace by revision; rows never delete,
/// snapshots are never summed as deltas, and a row's event revision
/// is its last change (the pass marker's `object_revision` names the
/// current revision; unchanged rows persist client-side).
///
/// Memory: one digest per carried row key, bounded by the projection
/// row bounds. Retention-eviction accounting covers the new kinds
/// like the older ones: per-row line bytes bound the combined
/// dump, and `ended` discloses the exact unretained key rows (N11).
#[derive(Debug)]
pub(crate) struct KeyOperationEmitter {
    pub(super) digests: BTreeMap<String, KeyOperationDigest>,
    pub(super) per_pass: usize,
    pub(super) deferred_total: u64,
    pub(super) carried_bytes: u64,
    pub(super) largest_line: u64,
    pub(super) keys: (std::hash::RandomState, std::hash::RandomState),
}

impl Default for KeyOperationEmitter {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyOperationEmitter {
    pub(crate) fn new() -> Self {
        Self::with_cap(KEY_OPERATION_EVENTS_PER_PASS)
    }

    /// An emitter with its own shared per-pass record cap (tests).
    pub(crate) fn with_cap(per_pass: usize) -> Self {
        Self {
            digests: BTreeMap::new(),
            per_pass,
            deferred_total: 0,
            carried_bytes: 0,
            largest_line: 0,
            keys: (std::hash::RandomState::new(), std::hash::RandomState::new()),
        }
    }

    /// Rows holding a digest.
    #[cfg(test)]
    pub(crate) fn tracked(&self) -> usize {
        self.tracked_len()
    }

    /// Tracked rows (the combined retention dump's slack bound).
    pub(crate) fn tracked_len(&self) -> usize {
        self.digests.len()
    }

    /// One copy of every tracked row's last record, in bytes (the
    /// combined retention dump's size bound).
    pub(crate) fn carried_bytes(&self) -> u64 {
        self.carried_bytes
    }

    /// The largest key-operation record line written so far.
    pub(crate) fn largest_line(&self) -> u64 {
        self.largest_line
    }

    /// Rows deferred by the per-pass cap so far.
    #[cfg(test)]
    pub(crate) fn deferred_total(&self) -> u64 {
        self.deferred_total
    }

    /// The row digest: hashes the row only, never the revision or
    /// bucket (both are implied by the tracking key and travel in
    /// the event for ordering).
    pub(super) fn digest(&self, payload: &serde_json::Value) -> (u64, u64) {
        let bytes = payload["row"].to_string();
        (
            self.keys.0.hash_one(bytes.as_bytes()),
            self.keys.1.hash_one(bytes.as_bytes()),
        )
    }

    /// Whether the stream still carries this exact payload: same
    /// digest, and its generation retained on disk.
    pub(super) fn carried(&self, key: &str, exact: (u64, u64), writer: &EventWriter) -> bool {
        self.digests.get(key).is_some_and(|carried| {
            carried.exact == exact && carried.generation >= writer.oldest_generation()
        })
    }

    /// Write one row record and remember it.
    pub(super) fn write(
        &mut self,
        writer: &mut EventWriter,
        key: &str,
        kind: &str,
        payload: &serde_json::Value,
        at_ns: u64,
    ) -> Result<(), String> {
        let exact = self.digest(payload);
        let bytes = writer.append_sized(kind, payload.clone(), at_ns)?;
        self.largest_line = self.largest_line.max(bytes);
        self.carried_bytes = self.carried_bytes.saturating_add(bytes);
        if let Some(old) = self.digests.insert(
            key.to_string(),
            KeyOperationDigest {
                exact,
                generation: writer.generation(),
                bytes,
            },
        ) {
            self.carried_bytes = self.carried_bytes.saturating_sub(old.bytes);
        }
        Ok(())
    }

    /// Emit one pass of projection rows from the published
    /// publication (stale-aware): changed-or-unretained rows up to
    /// the per-pass cap, the rest deferred and counted. Tracking is
    /// bounded by the current publication: digests for absent rows
    /// evict after every pass.
    pub(crate) fn emit(
        &mut self,
        writer: &mut EventWriter,
        observations: &crate::key_operation_projection::ObjectObservations,
        at_ns: u64,
    ) -> Result<KeyOperationEmitted, String> {
        let mut emitted = 0usize;
        let mut deferred = 0usize;
        let events = projection_row_events(observations);
        let current: std::collections::BTreeSet<&str> =
            events.iter().map(|(key, _, _)| key.as_str()).collect();
        for (key, kind, payload) in &events {
            let exact = self.digest(payload);
            if self.carried(key, exact, writer) {
                continue;
            }
            if emitted >= self.per_pass {
                deferred = deferred.saturating_add(1);
                continue;
            }
            self.write(writer, key, kind, payload, at_ns)?;
            emitted = emitted.saturating_add(1);
        }
        self.evict_absent(&current);
        self.deferred_total = self.deferred_total.saturating_add(deferred as u64);
        Ok(KeyOperationEmitted { emitted, deferred })
    }

    /// One exact copy of every uncarried projection row, in
    /// publication order. The final retention sweep's key-operation
    /// third; the caller owns the retention reservation. Tracking
    /// stays bounded by the swept publication, like [`Self::emit`].
    pub(crate) fn sweep_exact(
        &mut self,
        writer: &mut EventWriter,
        observations: &crate::key_operation_projection::ObjectObservations,
        at_ns: u64,
    ) -> Result<usize, String> {
        let mut emitted = 0usize;
        let events = projection_row_events(observations);
        let current: std::collections::BTreeSet<&str> =
            events.iter().map(|(key, _, _)| key.as_str()).collect();
        for (key, kind, payload) in &events {
            let exact = self.digest(payload);
            if self.carried(key, exact, writer) {
                continue;
            }
            self.write(writer, key, kind, payload, at_ns)?;
            emitted = emitted.saturating_add(1);
        }
        self.evict_absent(&current);
        Ok(emitted)
    }

    /// One contiguous copy of every projection row, in publication
    /// order. The final retention dump's key-operation third; the
    /// caller already proved it fits.
    pub(crate) fn dump_all(
        &mut self,
        writer: &mut EventWriter,
        observations: &crate::key_operation_projection::ObjectObservations,
        at_ns: u64,
    ) -> Result<usize, String> {
        let mut emitted = 0;
        for (key, kind, payload) in &projection_row_events(observations) {
            self.write(writer, key, kind, payload, at_ns)?;
            emitted += 1;
        }
        Ok(emitted)
    }

    /// Projection rows whose last record will not be retained once
    /// one more line of `incoming` bytes is appended.
    pub(crate) fn unretained_after(
        &self,
        writer: &EventWriter,
        observations: &crate::key_operation_projection::ObjectObservations,
        incoming: u64,
    ) -> usize {
        let oldest = writer.oldest_generation_after(incoming);
        projection_row_keys(observations)
            .iter()
            .filter(|key| {
                self.digests
                    .get(*key)
                    .is_some_and(|digest| digest.generation < oldest)
            })
            .count()
    }

    /// Evict tracking for rows absent from the current publication,
    /// so digest memory stays bounded by live rows (never by churn
    /// history). Safe: absent rows never reappear under the same key
    /// (object ids are never reused; key-operation and unknown rows
    /// are retained, never dropped), so no evicted digest is ever
    /// needed again.
    pub(super) fn evict_absent(&mut self, current: &std::collections::BTreeSet<&str>) {
        let mut evicted_bytes = 0u64;
        self.digests.retain(|key, digest| {
            if current.contains(key.as_str()) {
                true
            } else {
                evicted_bytes = evicted_bytes.saturating_add(digest.bytes);
                false
            }
        });
        self.carried_bytes = self.carried_bytes.saturating_sub(evicted_bytes);
    }
}

/// One object row's stream key.
pub(super) fn object_event_key(object: u64) -> String {
    format!("o:{object}")
}

/// One proved-key row's stream key.
pub(super) fn known_event_key(row: &crate::key_operation_projection::KeyAggRow) -> String {
    format!(
        "k:{}:{}:{}:{}:{}",
        row.instance, row.object, row.category, row.role, row.metadata_at_use
    )
}

/// One unknown-key summary row's stream key.
pub(super) fn unknown_event_key(row: &crate::key_operation_projection::UnknownAggRow) -> String {
    format!("u:{}:{}", row.category, row.reason)
}

/// Every projection row's stream key, in publication order. The
/// retention backstop iterates keys without building payloads.
pub(super) fn projection_row_keys(
    observations: &crate::key_operation_projection::ObjectObservations,
) -> Vec<String> {
    let mut keys = Vec::new();
    for row in &observations.objects {
        keys.push(object_event_key(row.object));
    }
    for row in &observations.key_operations {
        keys.push(known_event_key(row));
    }
    for row in &observations.unknown_key_operations {
        keys.push(unknown_event_key(row));
    }
    keys
}

/// Every projection row as its stream event: replacement key, kind
/// and cumulative payload. Rows render through the single section
/// renderer, so JSON and JSONL agree by construction. Sessions ride
/// no stream kind (snapshot-only); session lifecycle reaches the
/// stream through `object_observed` rows' session attribution.
pub(super) fn projection_row_events(
    observations: &crate::key_operation_projection::ObjectObservations,
) -> Vec<(String, &'static str, serde_json::Value)> {
    use crate::key_operation_projection::{
        key_row_json, object_row_json, observations_version, unknown_row_json,
    };
    // The row's H9 section version, bound on-stream: consumers
    // dispatch role/creation vocabularies per event and refuse
    // unknown versions (absent means v1 for pre-6.07c streams).
    let version = observations_version(observations);
    let mut events = Vec::new();
    for row in &observations.objects {
        let payload = serde_json::json!({
            "revision": observations.revision,
            "version": version,
            "row": object_row_json(row, version),
        });
        events.push((object_event_key(row.object), "object_observed", payload));
    }
    for row in &observations.key_operations {
        let payload = serde_json::json!({
            "revision": observations.revision,
            "version": version,
            "bucket": "known",
            "row": key_row_json(row),
        });
        events.push((known_event_key(row), "key_operations_observed", payload));
    }
    for row in &observations.unknown_key_operations {
        let payload = serde_json::json!({
            "revision": observations.revision,
            "version": version,
            "bucket": "unknown",
            "row": unknown_row_json(row, version),
        });
        events.push((unknown_event_key(row), "key_operations_observed", payload));
    }
    events
}
