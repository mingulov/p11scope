    use super::*;
    use crate::attach::BackendSelection;
    use crate::attach::Scope;
    use crate::attach::capture::{
        CaptureHealth, CapturePhase, CookieQuery, DiscoveryBatch, DomainCookie, ExecCoverage,
        ExtendReceipt, ScopeCustody, WitnessBatch, WitnessRow,
    };
    use crate::discovery::caller_registry::{
        AdmissionState, CallerId, ImageAuthority, ModuleInfo, ModuleKey, OsProcessSource,
        RegistryLimits, now_ns,
    };
    use crate::discovery::engine::inventory_coordinator::{InventoryCoordinator, NativeBatch};
    use crate::discovery::hooks::HookRegistry;
    use crate::discovery::inventory_attach_set::{AttachObjectId, EndpointId};
    use crate::discovery::native_binding::NativeIdentity;
    use crate::inventory_semantics::{
        AttestedSemanticLane, LaneDrainOutcome, LaneTestIo, RefreshReceiptStash, SemanticBatch,
        SemanticRefusal, effective_refresh_custody, merge_stash_into_report, stash_refresh_report,
        tick_collected_with_stash_merge,
    };
    use std::collections::HashMap;
