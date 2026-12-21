//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/render/json.rs

use super::*;

/// Profile sections built on demand (everything except the evidence
/// envelope, which the caller holds). An enum, not strings, so a typo
/// in the order table is a compile error, never a seal-time panic (a
/// panic skips the rescue, which only runs on `Err`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(in crate::render) enum ProfileSection {
    Capture,
    Cgroups,
    Functions,
    Lane,
    LayerTotals,
    Logins,
    Mechanisms,
    Schema,
    Sessions,
    Templates,
}

impl ProfileSection {
    pub(in crate::render) fn as_str(self) -> &'static str {
        match self {
            Self::Capture => "capture",
            Self::Cgroups => "cgroups",
            Self::Functions => "functions",
            Self::Lane => "lane",
            Self::LayerTotals => "layer_totals",
            Self::Logins => "logins",
            Self::Mechanisms => "mechanisms",
            Self::Schema => "schema",
            Self::Sessions => "sessions",
            Self::Templates => "templates",
        }
    }
}

/// One profile top-level key: a built section or the held envelope.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(in crate::render) enum ProfileKey {
    Section(ProfileSection),
    Evidence,
}

impl ProfileKey {
    pub(in crate::render) fn as_str(self) -> &'static str {
        match self {
            Self::Evidence => "evidence",
            Self::Section(section) => section.as_str(),
        }
    }
}

/// B2: top-level keys in sorted order for the profile lane. The
/// streamer emits in this order; `to_value` collects into a sorted map
/// (no `preserve_order`), so bytes match. Evidence rides third of
/// eleven, not last.
pub(in crate::render) const PROFILE_KEYS_SORTED: &[ProfileKey] = &[
    ProfileKey::Section(ProfileSection::Capture),
    ProfileKey::Section(ProfileSection::Cgroups),
    ProfileKey::Evidence,
    ProfileKey::Section(ProfileSection::Functions),
    ProfileKey::Section(ProfileSection::Lane),
    ProfileKey::Section(ProfileSection::LayerTotals),
    ProfileKey::Section(ProfileSection::Logins),
    ProfileKey::Section(ProfileSection::Mechanisms),
    ProfileKey::Section(ProfileSection::Schema),
    ProfileKey::Section(ProfileSection::Sessions),
    ProfileKey::Section(ProfileSection::Templates),
];

/// Metrics sections built on demand, like the profile enum above.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(in crate::render) enum MetricsSection {
    Capture,
    Functions,
    Lane,
    LayerTotals,
    Schema,
}

impl MetricsSection {
    pub(in crate::render) fn as_str(self) -> &'static str {
        match self {
            Self::Capture => "capture",
            Self::Functions => "functions",
            Self::Lane => "lane",
            Self::LayerTotals => "layer_totals",
            Self::Schema => "schema",
        }
    }
}

/// One metrics top-level key: a built section or the held envelope.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(in crate::render) enum MetricsKey {
    Section(MetricsSection),
    Evidence,
}

impl MetricsKey {
    pub(in crate::render) fn as_str(self) -> &'static str {
        match self {
            Self::Evidence => "evidence",
            Self::Section(section) => section.as_str(),
        }
    }
}

/// B2: top-level keys in sorted order for the metrics lane.
pub(in crate::render) const METRICS_KEYS_SORTED: &[MetricsKey] = &[
    MetricsKey::Section(MetricsSection::Capture),
    MetricsKey::Evidence,
    MetricsKey::Section(MetricsSection::Functions),
    MetricsKey::Section(MetricsSection::Lane),
    MetricsKey::Section(MetricsSection::LayerTotals),
    MetricsKey::Section(MetricsSection::Schema),
];

/// B2: one profile section's value, built on demand. The caller holds
/// the evidence envelope and passes it separately; this builds every
/// other top-level key. Shared by the streamer (healthy and rescue —
/// one struct with an optional delivery mark) so the two can never
/// drift. Exhaustive over the section enum: no unknown key can panic.
pub(in crate::render) fn profile_section_value(
    key: ProfileSection,
    reports: &[crate::metrics::SlotReport],
    ev: &Evidence,
    state: &crate::semantics::State,
    capture: &CaptureMeta,
    forwarding: &std::collections::BTreeSet<ModuleId>,
    count_internal: bool,
) -> serde_json::Value {
    match key {
        ProfileSection::Capture => capture_section_value(ev, capture, "profile"),
        ProfileSection::Cgroups => {
            serde_json::to_value(cgroups_out(state)).expect("cgroups serialize")
        }
        ProfileSection::Functions => serde_json::to_value(functions_out(
            reports,
            &ev.discovery.modules,
            forwarding,
            count_internal,
        ))
        .expect("functions serialize"),
        ProfileSection::Lane => serde_json::Value::String("profile".to_string()),
        ProfileSection::LayerTotals => {
            layer_totals_json(reports, forwarding, &ev.discovery.modules, count_internal)
        }
        ProfileSection::Logins => {
            serde_json::to_value(profile_logins_out(state)).expect("logins serialize")
        }
        ProfileSection::Mechanisms => {
            serde_json::to_value(profile_mechanisms_out(state, ev, capture.policy))
                .expect("mechanisms serialize")
        }
        ProfileSection::Schema => {
            serde_json::Value::String("p11scope/observed-profile/v3".to_string())
        }
        ProfileSection::Sessions => {
            serde_json::to_value(profile_sessions_out(state)).expect("sessions serialize")
        }
        ProfileSection::Templates => profile_templates_value(state, capture.policy),
    }
}

/// B2: one metrics section's value, like the profile helper above.
pub(in crate::render) fn metrics_section_value(
    key: MetricsSection,
    reports: &[crate::metrics::SlotReport],
    ev: &Evidence,
    capture: &CaptureMeta,
    forwarding: &std::collections::BTreeSet<ModuleId>,
    count_internal: bool,
) -> serde_json::Value {
    match key {
        MetricsSection::Capture => capture_section_value(ev, capture, "metrics"),
        MetricsSection::Functions => serde_json::to_value(functions_out(
            reports,
            &ev.discovery.modules,
            forwarding,
            count_internal,
        ))
        .expect("functions serialize"),
        MetricsSection::Lane => serde_json::Value::String("metrics".to_string()),
        MetricsSection::LayerTotals => {
            layer_totals_json(reports, forwarding, &ev.discovery.modules, count_internal)
        }
        MetricsSection::Schema => {
            serde_json::Value::String("p11scope/observed-profile/v3-metrics".to_string())
        }
    }
}

/// B2: a profile report that serializes section by section, building
/// one section's value at a time. Only the evidence envelope is
/// materialized up front; every other section builds on demand inside
/// `Serialize`, so the peak is one large section plus the envelope. One
/// struct for both sinks: the healthy file pass leaves `delivery` as
/// `None`, while the stdout rescue carries `Some` mark, emitted in its
/// sorted position (third, between `cgroups` and `evidence`). R5 is
/// measured here, not rebuilt, and only when `measure` is set: each
/// built section updates `largest_section` via `json_value_bytes` as
/// it serializes (a `Cell`, not a lock; the seal is single-threaded),
/// so diagnostics never pay a second section build or a second cgroup
/// walk, and the default path pays no walk at all.
pub(crate) struct StreamedProfileReport<'a> {
    pub(in crate::render) reports: &'a [crate::metrics::SlotReport],
    pub(in crate::render) ev: &'a Evidence,
    pub(in crate::render) evidence: &'a serde_json::Value,
    pub(in crate::render) state: &'a crate::semantics::State,
    pub(in crate::render) capture: &'a CaptureMeta<'a>,
    pub(in crate::render) delivery: Option<serde_json::Value>,
    pub(in crate::render) measure: bool,
    pub(in crate::render) count_internal: bool,
    pub(in crate::render) largest_section: std::cell::Cell<u64>,
}

impl<'a> StreamedProfileReport<'a> {
    #[allow(clippy::too_many_arguments)] // Streamer seam: the internal flag joins the report inputs.
    pub(crate) fn new(
        reports: &'a [crate::metrics::SlotReport],
        ev: &'a Evidence,
        evidence: &'a serde_json::Value,
        state: &'a crate::semantics::State,
        capture: &'a CaptureMeta<'a>,
        delivery: Option<serde_json::Value>,
        measure: bool,
        count_internal: bool,
    ) -> Self {
        Self {
            reports,
            ev,
            evidence,
            state,
            capture,
            delivery,
            measure,
            count_internal,
            largest_section: std::cell::Cell::new(0),
        }
    }

    /// The largest non-evidence section seen while serializing, in
    /// `json_value_bytes` units for R5. Zero until serialized with
    /// measuring on; stays zero when `measure` is false.
    pub(crate) fn largest_section_bytes(&self) -> u64 {
        self.largest_section.get()
    }
}

impl serde::Serialize for StreamedProfileReport<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let forwarding = forwarding_module_ids(self.ev, self.reports);
        let len = PROFILE_KEYS_SORTED.len() + usize::from(self.delivery.is_some());
        let mut map = serializer.serialize_map(Some(len))?;
        let mut delivery_emitted = false;
        for key in PROFILE_KEYS_SORTED {
            if !delivery_emitted
                && let Some(delivery) = self.delivery.as_ref()
                && key.as_str() > "delivery"
            {
                map.serialize_entry("delivery", delivery)?;
                delivery_emitted = true;
            }
            match key {
                ProfileKey::Evidence => {
                    map.serialize_entry("evidence", self.evidence)?;
                }
                ProfileKey::Section(section) => {
                    let value = profile_section_value(
                        *section,
                        self.reports,
                        self.ev,
                        self.state,
                        self.capture,
                        &forwarding,
                        self.count_internal,
                    );
                    if self.measure {
                        let bytes = crate::memory_counters::json_value_bytes(&value);
                        self.largest_section
                            .set(self.largest_section.get().max(bytes));
                    }
                    map.serialize_entry(section.as_str(), &value)?;
                }
            }
        }
        if !delivery_emitted && let Some(delivery) = self.delivery.as_ref() {
            map.serialize_entry("delivery", delivery)?;
        }
        map.end()
    }
}

/// B2: a metrics report that serializes section by section, like the
/// profile streamer above. `delivery` sorts second here, between
/// `capture` and `evidence`. The section walk for R5 runs only when
/// `measure` is set, like the profile streamer.
pub(crate) struct StreamedMetricsReport<'a> {
    pub(in crate::render) reports: &'a [crate::metrics::SlotReport],
    pub(in crate::render) ev: &'a Evidence,
    pub(in crate::render) evidence: &'a serde_json::Value,
    pub(in crate::render) capture: &'a CaptureMeta<'a>,
    pub(in crate::render) delivery: Option<serde_json::Value>,
    pub(in crate::render) measure: bool,
    pub(in crate::render) count_internal: bool,
    pub(in crate::render) largest_section: std::cell::Cell<u64>,
}

impl<'a> StreamedMetricsReport<'a> {
    pub(crate) fn new(
        reports: &'a [crate::metrics::SlotReport],
        ev: &'a Evidence,
        evidence: &'a serde_json::Value,
        capture: &'a CaptureMeta<'a>,
        delivery: Option<serde_json::Value>,
        measure: bool,
        count_internal: bool,
    ) -> Self {
        Self {
            reports,
            ev,
            evidence,
            capture,
            delivery,
            measure,
            count_internal,
            largest_section: std::cell::Cell::new(0),
        }
    }

    /// The largest non-evidence section seen while serializing, like the
    /// profile getter above: zero unless serialized with measuring on.
    pub(crate) fn largest_section_bytes(&self) -> u64 {
        self.largest_section.get()
    }
}

impl serde::Serialize for StreamedMetricsReport<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let forwarding = forwarding_module_ids(self.ev, self.reports);
        let len = METRICS_KEYS_SORTED.len() + usize::from(self.delivery.is_some());
        let mut map = serializer.serialize_map(Some(len))?;
        let mut delivery_emitted = false;
        for key in METRICS_KEYS_SORTED {
            if !delivery_emitted
                && let Some(delivery) = self.delivery.as_ref()
                && key.as_str() > "delivery"
            {
                map.serialize_entry("delivery", delivery)?;
                delivery_emitted = true;
            }
            match key {
                MetricsKey::Evidence => {
                    map.serialize_entry("evidence", self.evidence)?;
                }
                MetricsKey::Section(section) => {
                    let value = metrics_section_value(
                        *section,
                        self.reports,
                        self.ev,
                        self.capture,
                        &forwarding,
                        self.count_internal,
                    );
                    if self.measure {
                        let bytes = crate::memory_counters::json_value_bytes(&value);
                        self.largest_section
                            .set(self.largest_section.get().max(bytes));
                    }
                    map.serialize_entry(section.as_str(), &value)?;
                }
            }
        }
        if !delivery_emitted && let Some(delivery) = self.delivery.as_ref() {
            map.serialize_entry("delivery", delivery)?;
        }
        map.end()
    }
}
