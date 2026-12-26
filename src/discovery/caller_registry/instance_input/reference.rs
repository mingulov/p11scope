//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/instance_input.rs

use super::*;
pub(crate) fn key(
    domain: NativeDomainId,
    image: ImageIdentity,
    router: InstanceId,
    module: ModuleKey,
) -> InstanceKey {
    InstanceKey {
        domain,
        image,
        router,
        module,
    }
}
pub(crate) fn position(domain: NativeDomainId, ordinal: u64) -> SemanticPosition {
    assert!(ordinal > 0);
    SemanticPosition { domain, ordinal }
}
pub(crate) fn registration(
    key: InstanceKey,
    caller: CallerId,
    observed_ns: u64,
    boundary: Option<SemanticPosition>,
) -> AdmittedInstance {
    AdmittedInstance {
        key,
        caller,
        observed_ns,
        boundary,
    }
}
pub(crate) fn call(
    key: InstanceKey,
    caller: CallerId,
    position: SemanticPosition,
    facts: SemanticCall,
    historical: Option<InstanceReason>,
) -> AdmittedInstanceCall {
    AdmittedInstanceCall {
        key,
        caller,
        position,
        facts,
        permission: historical.map_or(
            ReductionPermission::CurrentContinuity,
            ReductionPermission::HistoricalOnly,
        ),
        journal_invocation: None,
        object: None,
        joint_resource: None,
        lost_beginning: false,
        collected_origin: None,
        plain_s1: None,
        details_lost: None,
    }
}
pub(crate) enum Scope {
    Domain(NativeDomainId),
    Image(NativeDomainId, ImageIdentity),
    Module(NativeDomainId, ImageIdentity, ModuleKey),
    Exact(InstanceKey),
}
fn scope(value: Scope) -> InstanceScope {
    match value {
        Scope::Domain(d) => InstanceScope::Domain(d),
        Scope::Image(d, i) => InstanceScope::Image(d, i),
        Scope::Module(d, i, m) => InstanceScope::Module(d, i, m),
        Scope::Exact(k) => InstanceScope::Exact(k),
    }
}
pub(crate) fn loss(
    value: Scope,
    position: SemanticPosition,
    reason: InstanceReason,
) -> InstanceSemanticLoss {
    InstanceSemanticLoss {
        scope: scope(value),
        position: Some(position),
        reason,
    }
}
pub(crate) enum Retirement {
    Domain(NativeDomainId),
    Image(NativeDomainId, ImageIdentity),
    Exact(InstanceKey),
    Task(NativeDomainId, u64),
}
pub(crate) fn exhausted_domain(domain: NativeDomainId) -> InstanceSemanticLoss {
    InstanceSemanticLoss {
        scope: InstanceScope::Domain(domain),
        position: None,
        reason: InstanceReason::AuthorityExhausted,
    }
}
pub(crate) fn negative_payload_debug(
    domain: NativeDomainId,
    image: ImageIdentity,
) -> (usize, bool, String) {
    let record = NegativeRecord {
        domain,
        cookie: image.task_cookie,
        exec: image.exec_id,
        router: 0,
        module: ModuleId(0),
        barrier: 0,
        reasons: 0,
        kind: NegativeKind::Image,
        retirement: None,
        authority_exhausted: false,
    };
    (
        std::mem::size_of::<NegativeRecord>(),
        std::mem::needs_drop::<NegativeRecord>(),
        format!("{record:?}"),
    )
}
pub(crate) fn retirement(
    value: Retirement,
    position: SemanticPosition,
    reason: InstanceReason,
) -> InstanceRetirement {
    InstanceRetirement {
        scope: match value {
            Retirement::Domain(d) => RetirementScope::Domain(d),
            Retirement::Image(d, i) => RetirementScope::Image(d, i),
            Retirement::Exact(k) => RetirementScope::Exact(k),
            Retirement::Task(d, c) => RetirementScope::Task(d, c),
        },
        position,
        reason,
    }
}
