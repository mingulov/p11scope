use crate::semantics_objects::journal::joint_driver::{
    IngestedRaw, RawJointQuantum, RawQuantumRefusal,
};
use crate::semantics_objects::journal::tests::{
    ENTRY_NS, KeepupRng, begin_bytes_shaped, end_bytes, end_bytes_absent, end_bytes_getattr,
    function_id,
};
use crate::semantics_objects::journal::{
    AttestationRefusal, H3DispositionEvidence, JournalDomainProof, SessionDrainGrant,
};
use p11scope_ebpf_common::object_journal::{JournalRecord, decode_journal_record};
use p11scope_ebpf_common::object_wire::{OBJECT_ACTION_ACCESS, publish_object_descriptors};
