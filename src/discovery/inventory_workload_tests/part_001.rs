use crate::discovery::caller_registry::{
    AdmissionState, CallerEvent, CallerId, DEFAULT_MAX_CALLERS, DEFAULT_MAX_EDGES,
    DEFAULT_MAX_MODULES, ImageAuthority, ModuleInfo, ModuleKey, OsProcessSource, RegistryLimits,
};
use crate::discovery::engine::inventory::{ImageCheck, ImageGuard, UnavailableImageGuard};
use crate::discovery::engine::inventory_coordinator::{InventoryCoordinator, InventoryScope, JoinRefusalPose};
use crate::discovery::sweep_attribution::AttributionLoss;
use crate::discovery::hooks::HookRegistry;
use crate::discovery::native_binding::BoundImage;
use crate::fixture_guard::DieWithParent as _;
use p11scope_ebpf_common::ImageIdentity;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
