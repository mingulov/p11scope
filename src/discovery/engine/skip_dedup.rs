//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

/// The single dedup key for object skips: the subject plus the reason
/// shape. Enrolled deferral families (see [`DeferralReason`]) key by
/// their shape, so repeated filings of one cause with varying counts
/// merge into one record — which keeps the newest filed count text,
/// never stripped. Every other reason keys by its exact text, so
/// per-object gaps stay distinct.
pub(crate) fn skipped_dedup_key(subject: &str, reason: &str) -> (String, String) {
    (
        subject.to_string(),
        DeferralReason::recognize(reason)
            .map_or_else(|| reason.to_string(), |shape| shape.template().to_string()),
    )
}

/// Records `skip` into `skips` under the dedup key, returning whether
/// anything changed. An exact hit changes nothing; an enrolled-shape
/// hit replaces the kept record's reason with the newest filed text,
/// so the row always carries the latest count and no later magnitude
/// is lost; a miss pushes. The exact hit comes first, so the common
/// case costs what the old exact `contains` cost.
pub(crate) fn object_skips_upsert(skips: &mut Vec<Skipped>, skip: Skipped) -> bool {
    if skips.contains(&skip) {
        return false;
    }
    let Some(shape) = DeferralReason::recognize(&skip.reason) else {
        skips.push(skip);
        return true;
    };
    object_skips_upsert_shape(skips, skip, shape)
}

/// The typed filing path: the incoming record's shape is the
/// [`DeferralReason`] the producer constructed, never text parsed at
/// the owner. A shape hit on a kept record replaces its reason with
/// the newest filed text; a miss pushes.
pub(crate) fn object_skips_upsert_deferral(
    skips: &mut Vec<Skipped>,
    skip: Skipped,
    shape: DeferralShape,
) -> bool {
    if skips.contains(&skip) {
        return false;
    }
    object_skips_upsert_shape(skips, skip, shape)
}

fn object_skips_upsert_shape(
    skips: &mut Vec<Skipped>,
    skip: Skipped,
    shape: DeferralShape,
) -> bool {
    let key = (skip.subject.clone(), shape.template().to_string());
    if let Some(kept) = skips
        .iter_mut()
        .find(|kept| skipped_dedup_key(&kept.subject, &kept.reason) == key)
    {
        kept.reason.clone_from(&skip.reason);
        return true;
    }
    skips.push(skip);
    true
}

/// Folds the counters' scan-gap rows into the published history
/// losses under their dedup keys, newest text winning: a shape hit
/// replaces the kept loss (never a second row, never a stale first
/// count), and a contradicted gap tombstones instead.
pub(crate) fn fold_counter_skips_into_losses(
    losses: &mut std::collections::BTreeMap<(String, String), Skipped>,
    tombstones: &mut std::collections::BTreeSet<(String, String)>,
    counters_skips: &[Skipped],
    modules: &[plan::ModuleSummary],
) {
    for skipped in counters_skips {
        let key = scan_gap_key(skipped);
        if scan_gap_this_capture_attached(modules, skipped) {
            tombstones.insert(key);
        } else if !tombstones.contains(&key) {
            losses.insert(key, skipped.clone());
        }
    }
}

impl Engine {
    /// Files one typed deferral reason: the owner renders the counts
    /// and upserts by shape, so no producer formats count-bearing
    /// text by hand any more.
    pub(super) fn mark_deferral(&mut self, subject: &str, reason: DeferralReason) {
        let shape = reason.shape();
        let skipped = reason.skipped(subject);
        attribution::note(&skipped);
        object_skips_upsert_deferral(&mut self.publish.counters.object_skips, skipped, shape);
        self.note_facts_mutated();
    }
}

/// Which tail a reconciliation sweep deferred under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReconTail {
    Plain,
    ClockUnavailable,
    QuantumExhausted,
}

/// Which selection form a scan-cap deferral took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScanCapForm {
    Initial,
    Live,
    Deferred,
}

/// The shape of one enrolled count-bearing deferral family: the
/// dedup discriminant. Distinct tails and forms are distinct shapes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeferralShape {
    NewcomerIsolation,
    ReconciliationPlain,
    ReconciliationClock,
    ReconciliationQuantum,
    MapsSweepUnavailable,
    ScanCapInitial,
    ScanCapLive,
    ScanCapDeferred,
    CoolingRotation,
    InvisibleMembers,
    ExploratoryEviction,
    TransportUnavailable,
}

impl DeferralShape {
    /// The count-free template this shape renders to, derived from
    /// the family's own render — there is no second hand-copied
    /// template list to drift from the producers.
    fn template(self) -> &'static str {
        shape_templates()
            .iter()
            .find(|(shape, _)| *shape == self)
            .map(|(_, template)| template.as_str())
            .expect("every shape has a canonical template")
    }
}

/// One enrolled count-bearing deferral reason as a typed value: the
/// family plus its counts. Every producer of a count-bearing
/// aggregate deferral constructs this value and the owner renders
/// it, so free-form count-bearing text cannot reach the dedup owner
/// for these families — a wording change at a producer is a change
/// to [`DeferralReason::render`] alone, and the round-trip test
/// (`recognize(render(v)) == Some(v.shape())` for every variant)
/// fails the moment render and recognition disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeferralReason {
    NewcomerIsolation {
        pending: usize,
        admitted: usize,
        limit: usize,
    },
    Reconciliation {
        read: usize,
        enumerated: usize,
        revalidated: u64,
        deferred: usize,
        tail: ReconTail,
    },
    MapsSweepUnavailable {
        unavailable: usize,
        attempted: usize,
    },
    ScanCap {
        total: usize,
        selected: usize,
        limit: usize,
        form: ScanCapForm,
    },
    CoolingRotation {
        cooling: usize,
    },
    InvisibleMembers {
        invisible: usize,
    },
    ExploratoryEviction {
        evicted: usize,
        limit: usize,
    },
    TransportUnavailable {
        records: usize,
        malformed: u64,
    },
}

impl DeferralReason {
    pub(crate) fn shape(self) -> DeferralShape {
        match self {
            Self::NewcomerIsolation { .. } => DeferralShape::NewcomerIsolation,
            Self::Reconciliation {
                tail: ReconTail::Plain,
                ..
            } => DeferralShape::ReconciliationPlain,
            Self::Reconciliation {
                tail: ReconTail::ClockUnavailable,
                ..
            } => DeferralShape::ReconciliationClock,
            Self::Reconciliation {
                tail: ReconTail::QuantumExhausted,
                ..
            } => DeferralShape::ReconciliationQuantum,
            Self::MapsSweepUnavailable { .. } => DeferralShape::MapsSweepUnavailable,
            Self::ScanCap {
                form: ScanCapForm::Initial,
                ..
            } => DeferralShape::ScanCapInitial,
            Self::ScanCap {
                form: ScanCapForm::Live,
                ..
            } => DeferralShape::ScanCapLive,
            Self::ScanCap {
                form: ScanCapForm::Deferred,
                ..
            } => DeferralShape::ScanCapDeferred,
            Self::CoolingRotation { .. } => DeferralShape::CoolingRotation,
            Self::InvisibleMembers { .. } => DeferralShape::InvisibleMembers,
            Self::ExploratoryEviction { .. } => DeferralShape::ExploratoryEviction,
            Self::TransportUnavailable { .. } => DeferralShape::TransportUnavailable,
        }
    }

    /// The exact published text for this filing, counts included.
    /// This is the only formatter for enrolled families.
    pub(crate) fn render(self) -> String {
        match self {
            Self::NewcomerIsolation {
                pending,
                admitted,
                limit,
            } => {
                let noun = if pending == 1 { "process" } else { "processes" };
                format!(
                    "{pending} new {noun} pending; tick admitted {admitted} for deep scanning (tick limit {limit})"
                )
            }
            Self::Reconciliation {
                read,
                enumerated,
                revalidated,
                deferred,
                tail,
            } => {
                let tail = match tail {
                    ReconTail::Plain => format!("{deferred} deferred to the next sweep"),
                    ReconTail::ClockUnavailable => {
                        format!("wall clock unavailable, {deferred} deferred to the next sweep")
                    }
                    ReconTail::QuantumExhausted => {
                        format!(
                            "wall-time quantum exhausted, {deferred} deferred to the next sweep"
                        )
                    }
                };
                format!(
                    "reconciliation sweep covered {read} of {enumerated} observed processes and revalidated {revalidated} retained generations; {tail}"
                )
            }
            Self::MapsSweepUnavailable {
                unavailable,
                attempted,
            } => format!(
                "maps snapshots unavailable for {unavailable} of {attempted} attempted processes; provider presence remains unknown"
            ),
            Self::ScanCap {
                total,
                selected,
                limit,
                form,
            } => match form {
                ScanCapForm::Initial => format!(
                    "{total} processes in scope; discovery selected {selected} for deep scanning by provider rarity (limit {limit}); unselected processes may contain undiscovered providers"
                ),
                ScanCapForm::Live => {
                    let noun = if selected == 1 {
                        "new candidate"
                    } else {
                        "new candidates"
                    };
                    format!(
                        "{total} processes in scope; live discovery selected {selected} {noun} for deep scanning by provider rarity (limit {limit})"
                    )
                }
                ScanCapForm::Deferred => format!(
                    "{total} processes in scope; live discovery deferred {selected} unscanned processes to the periodic reconciliation sweep (limit {limit})"
                ),
            },
            Self::CoolingRotation { cooling } => {
                let (noun, verb) = if cooling == 1 {
                    ("process", "is")
                } else {
                    ("processes", "are")
                };
                format!("{cooling} unscanned {noun} {verb} cooling down after exploratory rotation")
            }
            Self::InvisibleMembers { invisible } => {
                let members = if invisible == 1 {
                    "1 member is".to_string()
                } else {
                    format!("{invisible} members are")
                };
                format!(
                    "{members} listed as 0 in cgroup.procs: outside this observer's PID namespace, so none of them was scanned; a provider only they map is never discovered"
                )
            }
            Self::ExploratoryEviction { evicted, limit } => {
                let noun = if evicted == 1 { "view" } else { "views" };
                format!(
                    "exploratory rotation evicted {evicted} provider-free process {noun} to reach unscanned processes (limit {limit})"
                )
            }
            Self::TransportUnavailable { records, malformed } => format!(
                "discovery transport unavailable: dequeue failed after {records} records ({malformed} malformed); prefix applied"
            ),
        }
    }

    /// The stored skip for this filing: subject plus rendered text.
    pub(crate) fn skipped(self, subject: &str) -> Skipped {
        Skipped {
            subject: subject.to_string(),
            reason: self.render(),
        }
    }

    /// The shape of already-rendered text, for rows that reach the
    /// owner through stored `Skipped` values (plan and losses
    /// merges). Recognition folds digit runs and the families'
    /// singular/plural pairs, then matches the templates derived
    /// from [`DeferralReason::render`] itself.
    pub(crate) fn recognize(reason: &str) -> Option<DeferralShape> {
        let folded = fold_reason(reason);
        shape_templates()
            .iter()
            .find(|(_, template)| *template == folded)
            .map(|(shape, _)| *shape)
    }
}

/// The canonical count-free template per shape, built once from
/// canonical renders of every variant.
fn shape_templates() -> &'static Vec<(DeferralShape, String)> {
    static TEMPLATES: std::sync::OnceLock<Vec<(DeferralShape, String)>> =
        std::sync::OnceLock::new();
    TEMPLATES.get_or_init(|| {
        use DeferralReason as R;
        let canonical = [
            R::NewcomerIsolation {
                pending: 2,
                admitted: 2,
                limit: 2,
            },
            R::Reconciliation {
                read: 2,
                enumerated: 2,
                revalidated: 2,
                deferred: 2,
                tail: ReconTail::Plain,
            },
            R::Reconciliation {
                read: 2,
                enumerated: 2,
                revalidated: 2,
                deferred: 2,
                tail: ReconTail::ClockUnavailable,
            },
            R::Reconciliation {
                read: 2,
                enumerated: 2,
                revalidated: 2,
                deferred: 2,
                tail: ReconTail::QuantumExhausted,
            },
            R::MapsSweepUnavailable {
                unavailable: 2,
                attempted: 2,
            },
            R::ScanCap {
                total: 2,
                selected: 2,
                limit: 2,
                form: ScanCapForm::Initial,
            },
            R::ScanCap {
                total: 2,
                selected: 2,
                limit: 2,
                form: ScanCapForm::Live,
            },
            R::ScanCap {
                total: 2,
                selected: 2,
                limit: 2,
                form: ScanCapForm::Deferred,
            },
            R::CoolingRotation { cooling: 2 },
            R::InvisibleMembers { invisible: 2 },
            R::ExploratoryEviction {
                evicted: 2,
                limit: 2,
            },
            R::TransportUnavailable {
                records: 2,
                malformed: 2,
            },
        ];
        canonical
            .into_iter()
            .map(|reason| (reason.shape(), fold_reason(&reason.render())))
            .collect()
    })
}

/// Fold a rendered reason to its count-free form: digit runs to `#`,
/// then the families' singular/plural pairs together.
fn fold_reason(reason: &str) -> String {
    digit_normalize(reason)
        .replace("processes", "process")
        .replace("candidates", "candidate")
        .replace("process are", "process is")
        .replace("process views", "process view")
        .replace("members are", "member is")
}

/// Fold every run of ASCII digits to a single `#`.
fn digit_normalize(reason: &str) -> String {
    let mut out = String::with_capacity(reason.len());
    let mut in_digits = false;
    for ch in reason.chars() {
        if ch.is_ascii_digit() {
            if !in_digits {
                out.push('#');
                in_digits = true;
            }
        } else {
            in_digits = false;
            out.push(ch);
        }
    }
    out
}
