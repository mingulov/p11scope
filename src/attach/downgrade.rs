//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs

use super::*;

/// What one [`Session::replace_targets`] call attached: the replacements
/// that completed, whether their cleanup detach failed, and any group
/// rebuilds that cleanup triggered.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReplacementOutcome {
    /// (slot, attach timestamp) for every replacement fully attached.
    pub completed: Vec<(u32, Option<u64>)>,
    /// A partial replacement detach failed once; the caller blocks additions.
    pub failed_detach: bool,
    /// Group rebuilds the replacement's cleanup detaches triggered.
    pub rebuild: DetachOutcome,
}

/// Outcome of one [`Session::downgrade_in_place`] batch: slots now
/// count-only through their live links, and slots that refused with
/// their reason and must take today's detach+replace path instead.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[must_use]
pub struct InPlaceDowngradeOutcome {
    /// Slots whose switch flipped 0->1 with no detach and no new link.
    pub downgraded: Vec<u32>,
    /// (slot, reason) for every slot that keeps today's path.
    pub refused: Vec<(u32, InPlaceDowngradeRefusal)>,
}

/// Why one slot refused an in-place downgrade and keeps today's
/// detach+replace path with its named physical gap. Packet 2 matches
/// on the variant — write vs read-back failure especially — never on
/// message text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InPlaceDowngradeRefusal {
    /// The slot names no retained static target.
    NoRetainedTarget,
    /// The replacement descriptor by number.
    NewDescriptorNotCountOnly(u32),
    /// The replacement descriptor is 0 but its semantics are not
    /// count-only, so userspace metadata would disagree with BPF.
    NewSemanticsNotCountOnly,
    /// The retained descriptor is already count-only.
    OldDescriptorAlreadyCountOnly,
    /// The replacement names a different attach key than the live link.
    AttachKeyChanged,
    /// The slot has no live link.
    NoLiveLink,
    /// Unsafe-decoder builds take today's path.
    UnsafeDecoderBuild,
    /// The slot has no live entry link.
    NoLiveEntryLink,
    /// The live entry link names another program.
    LiveEntryProgramMismatch {
        /// The program the slot's links must carry.
        expected: &'static str,
    },
    /// The narrowed slot resolves another entry program.
    ResolvedEntryProgramMismatch {
        /// The program the narrowed slot resolves.
        resolved: &'static str,
        /// The program the slot's links carry.
        expected: &'static str,
    },
    /// The session never armed count-only narrowing at load, so its
    /// BPF entries never read the switch: narrowing would silently
    /// disagree with userspace metadata.
    SwitchNotArmed,
    /// The session embeds no `SLOT_COUNT_ONLY` map.
    NoSwitchMap,
    /// The switch map has an unexpected shape.
    SwitchMapShape(String),
    /// The switch cell cannot be read before the write.
    SwitchRead(String),
    /// The switch cell is already set: narrowing-only, no rewrite.
    SwitchAlreadySet,
    /// The narrowing write failed.
    SwitchWrite(String),
    /// The switch cell cannot be read back after the write.
    SwitchReadBack(String),
    /// The switch cell read back a value other than set.
    SwitchReadBackMismatch(u32),
}

impl std::fmt::Display for InPlaceDowngradeRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoRetainedTarget => write!(f, "has no retained static target"),
            Self::NewDescriptorNotCountOnly(descriptor) => {
                write!(f, "new descriptor {descriptor} is not count-only")
            }
            Self::NewSemanticsNotCountOnly => write!(f, "new semantics are not count-only"),
            Self::OldDescriptorAlreadyCountOnly => {
                write!(f, "old descriptor is already count-only")
            }
            Self::AttachKeyChanged => write!(f, "attach key changed under the live link"),
            Self::NoLiveLink => write!(f, "has no live link"),
            Self::UnsafeDecoderBuild => write!(f, "unsafe-decoder build takes today's path"),
            Self::NoLiveEntryLink => write!(f, "has no live entry link"),
            Self::LiveEntryProgramMismatch { expected } => {
                write!(f, "live entry program is not {expected}")
            }
            Self::ResolvedEntryProgramMismatch { resolved, expected } => {
                write!(f, "count-only entry program is {resolved}, not {expected}")
            }
            Self::SwitchNotArmed => write!(f, "session never armed count-only narrowing"),
            Self::NoSwitchMap => write!(f, "session has no SLOT_COUNT_ONLY map"),
            Self::SwitchMapShape(error) => {
                write!(f, "switch map has an unexpected shape: {error}")
            }
            Self::SwitchRead(error) => {
                write!(f, "cannot read its count-only switch: {error}")
            }
            Self::SwitchAlreadySet => write!(f, "count-only switch already set"),
            Self::SwitchWrite(error) => {
                write!(f, "cannot write its count-only switch: {error}")
            }
            Self::SwitchReadBack(error) => {
                write!(f, "cannot read back its count-only switch: {error}")
            }
            Self::SwitchReadBackMismatch(read) => {
                write!(f, "count-only switch read back {read}, not set")
            }
        }
    }
}

impl InPlaceDowngradeRefusal {
    /// Refusals that may leave a set `SLOT_COUNT_ONLY` cell under the
    /// unchanged semantic retained entry: an observed set cell, or a
    /// commit whose write landed but whose read-back failed or
    /// disagreed. A disputed slot reads switched for attested
    /// revalidation even when its retained entry is identical to the
    /// plan slot, so the receipt refuses it instead of attesting
    /// semantic capture the narrowed BPF slot no longer performs.
    pub(super) fn disputes_attestation(&self) -> bool {
        matches!(
            self,
            Self::SwitchAlreadySet | Self::SwitchReadBack(_) | Self::SwitchReadBackMismatch(_)
        )
    }
}
