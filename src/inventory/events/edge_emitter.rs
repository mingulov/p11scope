//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/events.rs

use super::*;

/// The most `edge_observed` records one pass (or the native stop's
/// commit) writes; the rest wait, counted in `edge_events_deferred`.
pub(crate) const EDGE_EVENTS_PER_PASS: usize = 4096;

/// How often a count change that is not a class change may emit per
/// edge (C7 C4, D-C7-5): at most one record per edge per 10 s, with
/// the latest count. Class changes (including bucket jumps) still go
/// out at once; the final sweep stays exact.
pub(crate) const EDGE_COUNT_EMIT_INTERVAL_NS: u64 = 10_000_000_000;

/// Bytes the mid-run refresh condition reserves for the lines that end a
/// stream after a contiguous copy of every edge (the sweep itself uses the
/// measured `ended` size).
pub(crate) const DUMP_TAIL_RESERVE: u64 = 8192;

/// Slack added to the `ended` line's measured size when reserving its
/// room: its envelope plus digits that may still grow (counts, `seq`).
pub(crate) const ENDED_TAIL_SLACK: u64 = 256;

/// Per-edge slack on a dump's size estimate: a record's `seq` and `at_ns`
/// digits may grow between its last write and the dump.
pub(super) const DUMP_LINE_SLACK: u64 = 32;

pub(super) type EdgeKey = (CallerId, ModuleId);

/// The classes whose change makes an edge due mid-run: its entries
/// (count by power-of-two bucket, so a busy counter costs O(log calls)
/// records, plus saturation, in-flight and the observation label), its
/// full usage coverage, and the presence, capture and activity states.
/// Compact identity changes are checked separately from this edge class.
/// Activity is read from the presentation the stream is given, which must
/// be the classic whole-run-window one (the dashboard display's trailing
/// window is for frames only). Anything else (mapping instants,
/// semantics) reaches the stream with the next record or the exact sweep
/// before `ended`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct EdgeClass {
    pub(super) entries_bucket: u32,
    pub(super) entries_saturated: bool,
    pub(super) entries_in_flight: bool,
    pub(super) entries_observation: &'static str,
    pub(super) coverage: UseCoverage,
    pub(super) presence: Presence,
    pub(super) capture: Capture,
    pub(super) activity: Activity,
}

impl EdgeClass {
    pub(super) fn of(edge: &EdgeView) -> Self {
        Self {
            entries_bucket: edge.entry_count.checked_ilog2().map_or(0, |log| log + 1),
            entries_saturated: edge.entry_saturated,
            entries_in_flight: edge.entry_in_flight,
            entries_observation: edge.entry_observation,
            coverage: edge.coverage.clone(),
            presence: edge.presence,
            capture: edge.capture,
            activity: edge.activity,
        }
    }
}

/// What the stream last carried for one edge: its class and identity digest,
/// a 128-bit keyed
/// digest of the exact payload (the sweep's comparison), where and
/// how large that record is (the retention checks), and the count and
/// instant it carried (the 10 s count cadence: every record carries
/// the latest count, so every record resets it).
#[derive(Debug)]
pub(super) struct EdgeDigest {
    pub(super) class: EdgeClass,
    pub(super) identity: (u64, u64),
    pub(super) exact: (u64, u64),
    pub(super) generation: u64,
    pub(super) bytes: u64,
    pub(super) emitted_count: u64,
    pub(super) emitted_ns: u64,
}

/// One pass's edge output: records written and records still waiting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct EdgeEmission {
    pub emitted: usize,
    pub deferred: usize,
}

/// The final sweep's output: records written, and edges whose last record
/// is no longer retained on disk (0 unless retention could not hold them).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct EdgeSweep {
    pub emitted: usize,
    /// An upper bound, taken for a tail of the reserved size; the exact
    /// count for the real `ended` line is [`EdgeEmitter::settle_ended`]'s.
    pub unretained: usize,
    /// Whether the sweep wrote a contiguous copy of every edge.
    pub dumped: bool,
}

/// The single place `edge_observed` records are written (DR-C5-EDGE).
/// **Every emitter that appends edge records (the per-pass emitter, the
/// stop-time emitter, the final sweep before `ended`, the snapshot sync
/// emitter) must call [`EdgeEmitter`]; never append `edge_observed`
/// directly**, or the replayed stream diverges from the snapshot.
///
/// Per pass ([`EdgeEmitter::emit`]) an edge is due when it is new, when
/// its [`EdgeClass`] or compact identity differs from the last record, when
/// its count drifted past the last carried count and the 10 s count
/// cadence expired ([`EDGE_COUNT_EMIT_INTERVAL_NS`]), or when retention
/// evicted its last record while the edges' records fit the retention
/// ([`EdgeEmitter::fits`]). Due edges queue in arrival order; at most
/// `EDGE_EVENTS_PER_PASS` records go out per pass, each with the edge's
/// current payload, and the rest stay queued (FIFO, so a deferred edge
/// is never starved) and are counted as deferred.
///
/// The sweep ([`EdgeEmitter::sweep`]), made once before `ended` on every
/// clean termination, writes every edge whose exact payload differs from
/// its last record, or whose last record was evicted, uncapped (bounded by
/// the edge limit). If its own lines rotated a needed record out, it
/// writes one contiguous dump of every edge when that provably fits the
/// retention, and reports any edge still without a retained record. So the
/// last retained record per (caller, module) equals the snapshot's
/// `edges[]` entry plus its three derived states whenever the sweep reports
/// none unretained. A stream that was cut short has no `ended`; its last
/// records may lag the run's end.
///
/// Memory: one digest per edge, bounded by the registry's edge limit
/// (32,768 by default). An edge past that bound (unreachable while the
/// registry enforces the same limit) keeps no digest and is treated as
/// always changed: it over-emits, never under-emits.
#[derive(Debug)]
pub(crate) struct EdgeEmitter {
    pub(super) digests: HashMap<EdgeKey, EdgeDigest>,
    pub(super) queue: VecDeque<EdgeKey>,
    pub(super) queued: HashSet<EdgeKey>,
    pub(super) per_pass: usize,
    /// Sum of `bytes` over `digests`: the size of one copy of every
    /// tracked edge's last record.
    pub(super) carried_bytes: u64,
    /// The largest edge record line written so far.
    pub(super) largest_line: u64,
    pub(super) keys: (std::hash::RandomState, std::hash::RandomState),
}

impl Default for EdgeEmitter {
    fn default() -> Self {
        Self::new()
    }
}

impl EdgeEmitter {
    pub(crate) fn new() -> Self {
        Self::with_cap(EDGE_EVENTS_PER_PASS)
    }

    /// An emitter with its own per-pass record cap (tests).
    pub(crate) fn with_cap(per_pass: usize) -> Self {
        Self {
            digests: HashMap::new(),
            queue: VecDeque::new(),
            queued: HashSet::new(),
            per_pass,
            carried_bytes: 0,
            largest_line: 0,
            keys: (std::hash::RandomState::new(), std::hash::RandomState::new()),
        }
    }

    /// Edges holding a digest (at most the edge limit).
    #[cfg(test)]
    pub(crate) fn tracked(&self) -> usize {
        self.tracked_len()
    }

    /// Tracked edges (the combined retention dump's slack bound).
    pub(crate) fn tracked_len(&self) -> usize {
        self.digests.len()
    }

    /// One copy of every tracked edge's last record, in bytes (the
    /// combined retention dump's size bound).
    pub(crate) fn carried_bytes(&self) -> u64 {
        self.carried_bytes
    }

    /// Whether this edge has a written record: digests insert on
    /// write, so membership proves the stream carried it at least
    /// once. The departed fold only folds streamed edges, so a
    /// folded edge is never stream-silent.
    pub(crate) fn has_record(&self, caller: CallerId, module: ModuleId) -> bool {
        self.digests.contains_key(&(caller, module))
    }

    /// Whether the stream carries this edge's terminal payload: a
    /// record exists, no update waits in the FIFO, and the carried
    /// record's exact payload equals the current row. The departed
    /// fold gates on this, never on [`Self::has_record`] alone: a
    /// stale carried digest with a queued exit revision must keep
    /// its row until the queued revision lands.
    pub(crate) fn terminal_published(
        &self,
        caller: CallerId,
        module: ModuleId,
        edge: &EdgeView,
        identities: &IdentityIndex<'_>,
    ) -> bool {
        let key = (caller, module);
        !self.queued.contains(&key)
            && self
                .digests
                .get(&key)
                .is_some_and(|digest| digest.exact == self.digest(&edge_payload(edge, identities)))
    }

    /// Drop a folded edge's digest and queued keys: its rows left the
    /// snapshot, so no later emission may reference it and its bytes
    /// leave the retention bound. Queued keys drop silently (their
    /// emission would have skipped the missing row anyway).
    pub(crate) fn forget(&mut self, caller: CallerId, module: ModuleId) {
        if let Some(digest) = self.digests.remove(&(caller, module)) {
            self.carried_bytes = self.carried_bytes.saturating_sub(digest.bytes);
        }
        if self.queued.remove(&(caller, module)) {
            self.queue.retain(|key| *key != (caller, module));
        }
    }

    /// The largest edge record line written so far.
    pub(crate) fn largest_line(&self) -> u64 {
        self.largest_line
    }

    /// One contiguous copy of every edge, in `edges` order. The final
    /// retention dump's edge half; the caller already proved it fits.
    pub(crate) fn dump_all(
        &mut self,
        writer: &mut EventWriter,
        edges: &[EdgeView],
        identities: &IdentityIndex<'_>,
        limit: usize,
        at_ns: u64,
    ) -> Result<usize, String> {
        let mut emitted = 0;
        for edge in edges {
            self.write(writer, edge, edge_payload(edge, identities), limit, at_ns)?;
            emitted += 1;
        }
        Ok(emitted)
    }

    pub(super) fn digest(&self, payload: &serde_json::Value) -> (u64, u64) {
        let bytes = payload.to_string();
        (
            self.keys.0.hash_one(bytes.as_bytes()),
            self.keys.1.hash_one(bytes.as_bytes()),
        )
    }

    /// Whether one contiguous copy of every tracked edge's record, plus
    /// a tail of at most [`DUMP_TAIL_RESERVE`] bytes, is guaranteed to
    /// survive retention (the mid-run refresh condition).
    pub(super) fn fits(&self, writer: &EventWriter) -> bool {
        self.fits_with_tail(writer, DUMP_TAIL_RESERVE)
    }

    /// [`EdgeEmitter::fits`] for a known tail of `tail` bytes (the sweep's
    /// dump, followed by `reserve(tail)` and then only that tail).
    pub(super) fn fits_with_tail(&self, writer: &EventWriter, tail: u64) -> bool {
        let slack = DUMP_LINE_SLACK.saturating_mul(self.digests.len() as u64);
        let dump = self
            .carried_bytes
            .saturating_add(slack)
            .saturating_add(tail);
        dump <= writer.contiguous_capacity(self.largest_line.saturating_add(DUMP_LINE_SLACK))
    }

    /// Whether `key`'s last record is gone from disk.
    pub(super) fn evicted(&self, key: &EdgeKey, writer: &EventWriter) -> bool {
        self.evicted_before(key, writer.oldest_generation())
    }

    /// Whether `key`'s last record is older than generation `oldest`.
    pub(super) fn evicted_before(&self, key: &EdgeKey, oldest: u64) -> bool {
        self.digests
            .get(key)
            .is_some_and(|digest| digest.generation < oldest)
    }

    /// Whether the edge's count drifted past its last carried count and
    /// the 10 s cadence expired: due with the latest count. Counts only
    /// move up, so drift is one-sided; a record older than `at_ns`
    /// (scripted time running backwards) never qualifies.
    pub(super) fn count_due(digest: &EdgeDigest, edge: &EdgeView, at_ns: u64) -> bool {
        edge.entry_count != digest.emitted_count
            && at_ns.saturating_sub(digest.emitted_ns) >= EDGE_COUNT_EMIT_INTERVAL_NS
    }

    /// Write one record and remember it, within `limit`.
    pub(super) fn write(
        &mut self,
        writer: &mut EventWriter,
        edge: &EdgeView,
        payload: serde_json::Value,
        limit: usize,
        at_ns: u64,
    ) -> Result<(), String> {
        let exact = self.digest(&payload);
        let identity = self.digest(&payload["identity_context"]);
        let bytes = writer.append_sized("edge_observed", payload, at_ns)?;
        self.largest_line = self.largest_line.max(bytes);
        let key = (edge.caller, edge.module);
        if !self.digests.contains_key(&key) && self.digests.len() >= limit {
            return Ok(());
        }
        let digest = EdgeDigest {
            class: EdgeClass::of(edge),
            identity,
            exact,
            generation: writer.generation(),
            bytes,
            emitted_count: edge.entry_count,
            emitted_ns: at_ns,
        };
        self.carried_bytes = self.carried_bytes.saturating_add(bytes);
        if let Some(old) = self.digests.insert(key, digest) {
            self.carried_bytes = self.carried_bytes.saturating_sub(old.bytes);
        }
        Ok(())
    }

    /// One pass: queue every new, class/identity-changed, count-due or (while
    /// the records fit the retention) evicted edge, then write up to the
    /// per-pass cap from the queue's head. `edges` is the presentation's
    /// (sorted by (caller, module)); `limit` its edge limit.
    pub(crate) fn emit(
        &mut self,
        writer: &mut EventWriter,
        edges: &[EdgeView],
        identities: &IdentityIndex<'_>,
        limit: usize,
        at_ns: u64,
    ) -> Result<EdgeEmission, String> {
        let refresh = self.fits(writer);
        for edge in edges {
            let key = (edge.caller, edge.module);
            if self.queued.contains(&key) {
                continue;
            }
            let due = match self.digests.get(&key) {
                None => true,
                Some(digest) => {
                    digest.class != EdgeClass::of(edge)
                        || digest.identity != self.digest(&identities.edge_context(edge))
                        || (refresh && digest.generation < writer.oldest_generation())
                        || Self::count_due(digest, edge, at_ns)
                }
            };
            if due {
                self.queue.push_back(key);
                self.queued.insert(key);
            }
        }
        let mut emitted = 0;
        while emitted < self.per_pass {
            let Some(key) = self.queue.pop_front() else {
                break;
            };
            self.queued.remove(&key);
            let Ok(position) = edges.binary_search_by_key(&key, |edge| (edge.caller, edge.module))
            else {
                continue;
            };
            let edge = &edges[position];
            // A change that reverted while it waited is already carried,
            // unless its record has since been evicted.
            if self.digests.get(&key).is_some_and(|digest| {
                digest.class == EdgeClass::of(edge)
                    && edge.entry_count == digest.emitted_count
                    && digest.identity == self.digest(&identities.edge_context(edge))
            }) && !self.evicted(&key, writer)
            {
                continue;
            }
            self.write(writer, edge, edge_payload(edge, identities), limit, at_ns)?;
            emitted += 1;
        }
        Ok(EdgeEmission {
            emitted,
            deferred: self.queue.len(),
        })
    }

    /// The exact sweep before `ended`: every edge whose payload differs
    /// from its last record, or whose last record was evicted (or that was
    /// never carried), in `edges` order, uncapped. Room for the `tail`
    /// bytes still to come (the `ended` line) is then reserved, so a
    /// rotation that tail would cause happens here, before the count. If a
    /// needed record was rotated out, one contiguous dump of every edge
    /// follows when it, plus the tail, provably fits the retention. The
    /// returned
    /// `unretained` is final for a tail of at most `tail` bytes: it counts
    /// the edges whose last record will not be retained once that tail is
    /// written. Clears the deferred queue.
    pub(crate) fn sweep(
        &mut self,
        writer: &mut EventWriter,
        edges: &[EdgeView],
        identities: &IdentityIndex<'_>,
        limit: usize,
        at_ns: u64,
        tail: u64,
    ) -> Result<EdgeSweep, String> {
        self.queue.clear();
        self.queued.clear();
        let mut emitted = 0;
        for edge in edges {
            let key = (edge.caller, edge.module);
            let payload = edge_payload(edge, identities);
            let carried = self.digests.get(&key).is_some_and(|digest| {
                digest.exact == self.digest(&payload)
                    && digest.generation >= writer.oldest_generation()
            });
            if carried {
                continue;
            }
            self.write(writer, edge, payload, limit, at_ns)?;
            emitted += 1;
        }
        writer.reserve(tail)?;
        let dumped =
            self.unretained_after(writer, edges, tail) > 0 && self.fits_with_tail(writer, tail);
        if dumped {
            emitted += self.dump_all(writer, edges, identities, limit, at_ns)?;
            // No second reserve: the fit bound already holds the tail.
        }
        Ok(EdgeSweep {
            emitted,
            unretained: self.unretained_after(writer, edges, tail),
            dumped,
        })
    }

    /// Edges whose last record will not be retained once one more line of
    /// `incoming` bytes is appended.
    pub(crate) fn unretained_after(
        &self,
        writer: &EventWriter,
        edges: &[EdgeView],
        incoming: u64,
    ) -> usize {
        let oldest = writer.oldest_generation_after(incoming);
        edges
            .iter()
            .filter(|edge| self.evicted_before(&(edge.caller, edge.module), oldest))
            .count()
    }

    /// The exact `ended` payload and its `edges_unretained` (review R2-1).
    /// `ended(count)` builds the payload carrying `count`; the count is
    /// recomputed for that payload's exact line length until it is stable.
    /// Starting from the sweep's `estimate` (taken for the reserved tail,
    /// at least as long as any real `ended` line) the count can only fall,
    /// and a longer count never shortens the line, so this converges to a
    /// count that is exact for the line actually written. Production
    /// settles through [`settle_ended_combined`]; the edge-only form
    /// stays for the margin tests.
    #[cfg(test)]
    pub(crate) fn settle_ended(
        &self,
        writer: &EventWriter,
        edges: &[EdgeView],
        estimate: usize,
        at_ns: u64,
        ended: impl Fn(usize) -> serde_json::Value,
    ) -> (usize, serde_json::Value) {
        let mut count = estimate;
        for _ in 0..=edges.len() + 1 {
            let payload = writer.project_ended_payload(ended(count), at_ns);
            let exact =
                self.unretained_after(writer, edges, writer.line_len("ended", &payload, at_ns));
            if exact == count {
                return (count, payload);
            }
            count = exact;
        }
        unreachable!("the unretained count converges within edges + 1 steps")
    }
}
