use crate::discovery::engine::inventory_coordinator::semantics::{
    SemanticInputs, SemanticRefreshAttempt, engine_for_test, prepare_attested_subset,
};
use crate::discovery::identity::{PinnedObjectId, PinnedObjects, ReconciledModule};
use crate::discovery::scan::{ScannedEntry, ScannedModule, ScannedTable};
use crate::fixture_guard::DieWithParent as _;
use crate::inventory_semantics::{
    AttestedSubset, LaneDrainOutcome, SemanticCaptureStatus, SemanticCaptureSummary,
    SemanticRefusal, SemanticStopIo, SemanticStopQuiescence,
};
use p11scope_manifest::identity::{inspect_file, mapping_file_key};
use scopekit_heldfile::open_object;
use p11scope_manifest::manifest::*;
