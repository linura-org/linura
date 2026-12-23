//! Immutable private mechanism preimages, not Control authority state. Reserve
//! and fsync before a native write; any uncertainty preserves the record and
//! refuses redelivery. Nothing in this module dispatches or authorizes effects.
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::path::Component;
use std::sync::Arc;

use linura_linux_session::{
    NativeDisplayCompletionPreparation, NativeDisplayCurrentCommitPreparation,
    NativeDisplayFinalRetirementPreparation, NativeDisplayFinalizationReservation,
    NativeDisplayOrdinaryCompletionPreparation, NativeDisplayOrdinaryCurrentPreparation,
    NativeDisplayOrdinaryFinalPreparation, NativeDisplayOrdinaryPowerPreparation,
    NativeDisplayOrdinaryReleasePreparation, NativeDisplayOrdinaryReleasedRecord,
    NativeDisplayOrdinaryRootPreparation, NativeDisplayOrdinarySuccessorPreparation,
    NativeDisplayPowerRetirementPreparation, NativeDisplayRecoveryCheckpoint,
    NativeDisplayReleasedCurrentRecord, NativeDisplayRestorationReservation,
    NativeDisplayRetirementPreparation, NativeDisplayRootRetirementPreparation,
    NativeDisplaySuccessorPreparation, NativeKeptAdoptionCheckpoint,
};
use linura_provider_sdk::ComponentDigest;
use rustix::fs::{self, FileType, FlockOperation, Mode, OFlags};
use sha2::{Digest, Sha256};

const DIRECTORY: &str = "/var/lib/linura/display-recovery";
const MAGIC: &[u8] = b"LNRJ:1\n";
const RESTORATION_MAGIC: &[u8] = b"LNRR:1\n";
const FINALIZATION_MAGIC: &[u8] = b"LNRT:1\n";
const QUIESCENCE_MAGIC: &[u8] = b"LNRQ:1\n";
const RETIREMENT_PREPARATION_MAGIC: &[u8] = b"LNRP:1\n";
const ROOT_RETIRED_HELD_MAGIC: &[u8] = b"LNRH:1\n";
const NATIVE_RELEASE_RESERVED_MAGIC: &[u8] = b"LNRN:1\n";
// Distinct irreversible before-effect marker. It is NEVER a release receipt,
// a completed framebuffer, a Root admission permit or Control terminal commit.
const NATIVE_RELEASE_SPENT_MAGIC: &[u8] = b"LNRX:1\n";
const COMPLETION_PREPARED_MAGIC: &[u8] = b"LNCP:1\n";
const COMPLETION_SPENT_MAGIC: &[u8] = b"LNCS:1\n";
const CURRENT_COMMIT_PREPARED_MAGIC: &[u8] = b"LNCQ:1\n";
const CURRENT_COMMIT_SPENT_MAGIC: &[u8] = b"LNCC:1\n";
const FINAL_RETIREMENT_PREPARED_MAGIC: &[u8] = b"LNCT:1\n";
const FINAL_RETIREMENT_SPENT_MAGIC: &[u8] = b"LNCE:1\n";
const RELEASED_CURRENT_MAGIC: &[u8] = b"LNCZ:1\n";
const ROOT_POWER_PREPARED_MAGIC: &[u8] = b"LNFP:1\n";
const POWER_PREPARED_MAGIC: &[u8] = b"LNPP:1\n";
const POWER_SPENT_MAGIC: &[u8] = b"LNPS:1\n";
const ORDINARY_COMPLETION_PREPARED_MAGIC: &[u8] = b"LNOQ:1\n";
const ORDINARY_FINAL_PREPARED_MAGIC: &[u8] = b"LNOJ:1\n";
const ORDINARY_FINAL_SPENT_MAGIC: &[u8] = b"LNOK:1\n";
const ORDINARY_RELEASED_MAGIC: &[u8] = b"LNOL:1\n";
const ORDINARY_CURRENT_PREPARED_MAGIC: &[u8] = b"LNOH:1\n";
const ORDINARY_CURRENT_SPENT_MAGIC: &[u8] = b"LNOI:1\n";
const ORDINARY_ROOT_PREPARED_MAGIC: &[u8] = b"LNOF:1\n";
const ORDINARY_POWER_PREPARED_MAGIC: &[u8] = b"LNOY:1\n";
const ORDINARY_POWER_SPENT_MAGIC: &[u8] = b"LNOZ:1\n";
const ORDINARY_COMPLETION_SPENT_MAGIC: &[u8] = b"LNOC:1\n";
const ORDINARY_RELEASE_PREPARED_MAGIC: &[u8] = b"LNOP:1\n";
// Authenticated native spend only. This is not physical-release evidence.
const ORDINARY_RELEASE_SPENT_MAGIC: &[u8] = b"LNOS:1\n";
const ORDINARY_SUCCESSOR_PREPARED_MAGIC: &[u8] = b"LNOM:1\n";
const ORDINARY_SUCCESSOR_SPENT_MAGIC: &[u8] = b"LNON:1\n";
const SUCCESSOR_PREPARED_MAGIC: &[u8] = b"LNST:1\n";
const SUCCESSOR_SPENT_MAGIC: &[u8] = b"LNSX:1\n";
const KEPT_ADOPTION_RESERVED_MAGIC: &[u8] = b"LNKR:1\n";
const KEPT_ADOPTION_SPENT_MAGIC: &[u8] = b"LNKS:1\n";
const KEPT_ADOPTION_FINISHED_MAGIC: &[u8] = b"LNKF:1\n";
const MAX_PAYLOAD: usize = 384 * 1024;
const MAX_RECORDS: usize = 256;
const HEADER: usize = MAGIC.len() + 32 + 8;

mod supersession;

#[derive(Clone, Copy, Eq, PartialEq)]
enum Kind {
    Original,
    KeptAdoptionReserved,
    KeptAdoptionSpent,
    KeptAdoptionFinished,
    OrdinaryFinalPrepared,
    OrdinaryFinalSpent,
    OrdinaryReleased,
    OrdinaryCurrentPrepared,
    OrdinaryCurrentSpent,
    OrdinaryRootPrepared,
    OrdinaryPowerPrepared,
    OrdinaryPowerSpent,
    OrdinaryCompletionPrepared,
    OrdinaryCompletionSpent,
    OrdinaryReleasePrepared,
    OrdinaryReleaseSpent,
    OrdinarySuccessorPrepared,
    OrdinarySuccessorSpent,
    SuccessorPrepared,
    SuccessorSpent,
    Restoration,
    Finalization,
    Quiescence,
    RetirementPreparation,
    RootRetiredHeld,
    NativeReleaseReserved,
    NativeReleaseSpent,
    CompletionPrepared,
    CompletionSpent,
    PowerPrepared,
    PowerSpent,
    RootPowerPrepared,
    CurrentCommitPrepared,
    CurrentCommitSpent,
    FinalRetirementPrepared,
    FinalRetirementSpent,
    ReleasedCurrent,
}
impl Kind {
    fn prefix(self) -> &'static str {
        match self {
            Self::Original => "attempt-",
            Self::KeptAdoptionReserved => "kept-adoption-reserved-",
            Self::KeptAdoptionSpent => "kept-adoption-spent-",
            Self::KeptAdoptionFinished => "kept-adoption-finished-",
            Self::OrdinaryFinalPrepared => "ordinary-final-prepared-",
            Self::OrdinaryFinalSpent => "ordinary-final-spent-",
            Self::OrdinaryReleased => "ordinary-released-",
            Self::OrdinaryCurrentPrepared => "ordinary-current-prepared-",
            Self::OrdinaryCurrentSpent => "ordinary-current-spent-",
            Self::OrdinaryRootPrepared => "ordinary-root-prepared-",
            Self::OrdinaryPowerPrepared => "ordinary-power-prepared-",
            Self::OrdinaryPowerSpent => "ordinary-power-spent-",
            Self::OrdinaryCompletionPrepared => "ordinary-completion-prepared-",
            Self::OrdinaryCompletionSpent => "ordinary-completion-spent-",
            Self::OrdinaryReleasePrepared => "ordinary-release-prepared-",
            Self::OrdinaryReleaseSpent => "ordinary-release-spent-",
            Self::OrdinarySuccessorPrepared => "ordinary-successor-prepared-",
            Self::OrdinarySuccessorSpent => "ordinary-successor-spent-",
            Self::SuccessorPrepared => "successor-prepared-",
            Self::SuccessorSpent => "successor-spent-",
            Self::Restoration => "restoration-",
            Self::Finalization => "finalization-",
            Self::Quiescence => "quiescence-",
            Self::RetirementPreparation => "retirement-",
            Self::RootRetiredHeld => "root-retired-held-",
            Self::NativeReleaseReserved => "native-release-reserved-",
            Self::NativeReleaseSpent => "native-release-spent-",
            Self::CompletionPrepared => "completion-prepared-",
            Self::CompletionSpent => "completion-spent-",
            Self::CurrentCommitPrepared => "current-commit-prepared-",
            Self::CurrentCommitSpent => "current-commit-spent-",
            Self::FinalRetirementPrepared => "final-retirement-prepared-",
            Self::FinalRetirementSpent => "final-retirement-spent-",
            Self::ReleasedCurrent => "released-current-",
            Self::RootPowerPrepared => "root-power-prepared-",
            Self::PowerPrepared => "power-prepared-",
            Self::PowerSpent => "power-spent-",
        }
    }
    fn magic(self) -> &'static [u8] {
        match self {
            Self::Original => MAGIC,
            Self::KeptAdoptionReserved => KEPT_ADOPTION_RESERVED_MAGIC,
            Self::KeptAdoptionSpent => KEPT_ADOPTION_SPENT_MAGIC,
            Self::KeptAdoptionFinished => KEPT_ADOPTION_FINISHED_MAGIC,
            Self::OrdinaryFinalPrepared => ORDINARY_FINAL_PREPARED_MAGIC,
            Self::OrdinaryFinalSpent => ORDINARY_FINAL_SPENT_MAGIC,
            Self::OrdinaryReleased => ORDINARY_RELEASED_MAGIC,
            Self::OrdinaryCurrentPrepared => ORDINARY_CURRENT_PREPARED_MAGIC,
            Self::OrdinaryCurrentSpent => ORDINARY_CURRENT_SPENT_MAGIC,
            Self::OrdinaryRootPrepared => ORDINARY_ROOT_PREPARED_MAGIC,
            Self::OrdinaryPowerPrepared => ORDINARY_POWER_PREPARED_MAGIC,
            Self::OrdinaryPowerSpent => ORDINARY_POWER_SPENT_MAGIC,
            Self::OrdinaryCompletionPrepared => ORDINARY_COMPLETION_PREPARED_MAGIC,
            Self::OrdinaryCompletionSpent => ORDINARY_COMPLETION_SPENT_MAGIC,
            Self::OrdinaryReleasePrepared => ORDINARY_RELEASE_PREPARED_MAGIC,
            Self::OrdinaryReleaseSpent => ORDINARY_RELEASE_SPENT_MAGIC,
            Self::OrdinarySuccessorPrepared => ORDINARY_SUCCESSOR_PREPARED_MAGIC,
            Self::OrdinarySuccessorSpent => ORDINARY_SUCCESSOR_SPENT_MAGIC,
            Self::SuccessorPrepared => SUCCESSOR_PREPARED_MAGIC,
            Self::SuccessorSpent => SUCCESSOR_SPENT_MAGIC,
            Self::Restoration => RESTORATION_MAGIC,
            Self::Finalization => FINALIZATION_MAGIC,
            Self::Quiescence => QUIESCENCE_MAGIC,
            Self::RetirementPreparation => RETIREMENT_PREPARATION_MAGIC,
            Self::RootRetiredHeld => ROOT_RETIRED_HELD_MAGIC,
            Self::NativeReleaseReserved => NATIVE_RELEASE_RESERVED_MAGIC,
            Self::NativeReleaseSpent => NATIVE_RELEASE_SPENT_MAGIC,
            Self::CompletionPrepared => COMPLETION_PREPARED_MAGIC,
            Self::CompletionSpent => COMPLETION_SPENT_MAGIC,
            Self::CurrentCommitPrepared => CURRENT_COMMIT_PREPARED_MAGIC,
            Self::CurrentCommitSpent => CURRENT_COMMIT_SPENT_MAGIC,
            Self::FinalRetirementPrepared => FINAL_RETIREMENT_PREPARED_MAGIC,
            Self::FinalRetirementSpent => FINAL_RETIREMENT_SPENT_MAGIC,
            Self::ReleasedCurrent => RELEASED_CURRENT_MAGIC,
            Self::RootPowerPrepared => ROOT_POWER_PREPARED_MAGIC,
            Self::PowerPrepared => POWER_PREPARED_MAGIC,
            Self::PowerSpent => POWER_SPENT_MAGIC,
        }
    }
    fn dispatch(self, payload: &[u8]) -> Result<ComponentDigest, String> {
        TerminalLineage::default().observe(self, payload)
    }
    fn name(self, dispatch: &ComponentDigest) -> String {
        format!("{}{}.checkpoint", self.prefix(), dispatch.to_hex())
    }
}

// Within one locked traversal only. A second marker can share parsing
// exactly when it has the same codec and every payload byte agrees. Each
// file still passes its own metadata, envelope, dispatch and phase checks.
type DecodedRecords<T> = BTreeMap<Vec<u8>, (String, Arc<T>)>;

fn decode_once<T>(
    records: &mut DecodedRecords<T>,
    bytes: &[u8],
    decode: impl FnOnce(&[u8]) -> Result<(String, T), String>,
) -> Result<(String, Arc<T>), String> {
    if let Some(record) = records.get(bytes) {
        return Ok(record.clone());
    }
    let (scope, value) = decode(bytes)?;
    let result = (scope, Arc::new(value));
    records.insert(bytes.to_vec(), result.clone());
    Ok(result)
}

/// An immutable, bounded, directory-wide lineage check. A marker for one
/// recovery scope cannot be silently ignored while another scope is queried
/// or reserved. All bytes are read under the existing directory flock; this
/// structure grants neither current native authority nor permission to retire.
#[derive(Default)]
struct TerminalLineage {
    kept_adoption_reserved: BTreeMap<String, NativeKeptAdoptionCheckpoint>,
    kept_adoption_spent: BTreeMap<String, NativeKeptAdoptionCheckpoint>,
    kept_adoption_finished: BTreeMap<String, NativeKeptAdoptionCheckpoint>,
    ordinary_successor_prepared: BTreeMap<String, NativeDisplayOrdinarySuccessorPreparation>,
    ordinary_successor_spent: BTreeMap<String, NativeDisplayOrdinarySuccessorPreparation>,
    ordinary_final_prepared: BTreeMap<String, NativeDisplayOrdinaryFinalPreparation>,
    ordinary_final_spent: BTreeMap<String, NativeDisplayOrdinaryFinalPreparation>,
    ordinary_released: BTreeMap<String, NativeDisplayOrdinaryReleasedRecord>,
    ordinary_current_prepared: BTreeMap<String, NativeDisplayOrdinaryCurrentPreparation>,
    ordinary_current_spent: BTreeMap<String, NativeDisplayOrdinaryCurrentPreparation>,
    ordinary_root_prepared: BTreeMap<String, NativeDisplayOrdinaryRootPreparation>,
    ordinary_power_prepared: BTreeMap<String, NativeDisplayOrdinaryPowerPreparation>,
    ordinary_power_spent: BTreeMap<String, NativeDisplayOrdinaryPowerPreparation>,
    originals: BTreeMap<String, Vec<u8>>,
    ordinary_completion_prepared: BTreeMap<String, NativeDisplayOrdinaryCompletionPreparation>,
    ordinary_completion_spent: BTreeMap<String, NativeDisplayOrdinaryCompletionPreparation>,
    ordinary_releases: BTreeMap<String, NativeDisplayOrdinaryReleasePreparation>,
    ordinary_spent: BTreeMap<String, NativeDisplayOrdinaryReleasePreparation>,
    successor_prepared: BTreeMap<String, NativeDisplaySuccessorPreparation>,
    successor_spent: BTreeMap<String, NativeDisplaySuccessorPreparation>,
    restorations: BTreeMap<String, NativeDisplayRestorationReservation>,
    terminals: BTreeMap<String, Arc<NativeDisplayFinalizationReservation>>,
    quiescences: BTreeMap<String, Arc<NativeDisplayFinalizationReservation>>,
    distinct_terminals: DecodedRecords<NativeDisplayFinalizationReservation>,
    distinct_retirements: DecodedRecords<NativeDisplayRetirementPreparation>,
    distinct_completions: DecodedRecords<NativeDisplayCompletionPreparation>,
    preparations: BTreeMap<String, Arc<NativeDisplayRetirementPreparation>>,
    root_held: BTreeMap<String, Arc<NativeDisplayRetirementPreparation>>,
    release_reservations: BTreeMap<String, Arc<NativeDisplayRetirementPreparation>>,
    release_spent: BTreeMap<String, Arc<NativeDisplayRetirementPreparation>>,
    completion_prepared: BTreeMap<String, Arc<NativeDisplayCompletionPreparation>>,
    completion_spent: BTreeMap<String, Arc<NativeDisplayCompletionPreparation>>,
    final_retirement_prepared: BTreeMap<String, NativeDisplayFinalRetirementPreparation>,
    final_retirement_spent: BTreeMap<String, NativeDisplayFinalRetirementPreparation>,
    released_current: BTreeMap<String, NativeDisplayReleasedCurrentRecord>,
    current_commit_prepared: BTreeMap<String, NativeDisplayCurrentCommitPreparation>,
    current_commit_spent: BTreeMap<String, NativeDisplayCurrentCommitPreparation>,
    root_power_prepared: BTreeMap<String, NativeDisplayRootRetirementPreparation>,
    power_prepared: BTreeMap<String, NativeDisplayPowerRetirementPreparation>,
    power_spent: BTreeMap<String, NativeDisplayPowerRetirementPreparation>,
}

impl TerminalLineage {
    // The filename and lineage must agree with the same typed payload. A
    // history scan owns its tentative lineage and discards it on any error.
    fn observe(&mut self, kind: Kind, bytes: &[u8]) -> Result<ComponentDigest, String> {
        match kind {
            Kind::KeptAdoptionReserved | Kind::KeptAdoptionSpent | Kind::KeptAdoptionFinished => {
                let record = NativeKeptAdoptionCheckpoint::decode(bytes)?;
                let bound = record.binding().dispatch_digest;
                let key = record
                    .material()?
                    .release()
                    .lineage()
                    .original_dispatch
                    .to_owned();
                let records = match kind {
                    Kind::KeptAdoptionReserved => &mut self.kept_adoption_reserved,
                    Kind::KeptAdoptionSpent => &mut self.kept_adoption_spent,
                    Kind::KeptAdoptionFinished => &mut self.kept_adoption_finished,
                    _ => return Err(unavailable()),
                };
                if records.insert(key, record).is_some() {
                    return Err(unavailable());
                }
                Ok(bound)
            }
            Kind::OrdinarySuccessorPrepared | Kind::OrdinarySuccessorSpent => {
                let record = NativeDisplayOrdinarySuccessorPreparation::decode(bytes)?;
                let bound = record.binding().dispatch_digest;
                let key = record
                    .parent()
                    .parent()
                    .frames()
                    .scope()
                    .original_dispatch()
                    .to_owned();
                let table = if kind == Kind::OrdinarySuccessorPrepared {
                    &mut self.ordinary_successor_prepared
                } else {
                    &mut self.ordinary_successor_spent
                };
                if table.insert(key, record).is_some() {
                    return Err(unavailable());
                }
                Ok(bound)
            }
            Kind::SuccessorPrepared | Kind::SuccessorSpent => {
                let record = NativeDisplaySuccessorPreparation::decode(bytes)?;
                let bound = record.binding().dispatch_digest;
                let key = record
                    .parent()
                    .parent()
                    .frames()
                    .scope()
                    .resource_id()
                    .map_err(|_| unavailable())?
                    .as_str()
                    .to_owned();
                let table = if kind == Kind::SuccessorPrepared {
                    &mut self.successor_prepared
                } else {
                    &mut self.successor_spent
                };
                if table.insert(key, record).is_some() {
                    return Err(unavailable());
                }
                Ok(bound)
            }
            Kind::OrdinaryFinalPrepared | Kind::OrdinaryFinalSpent => {
                let record = NativeDisplayOrdinaryFinalPreparation::decode(bytes)?;
                let bound = record
                    .parent()
                    .parent()
                    .parent()
                    .parent()
                    .parent()
                    .binding()
                    .dispatch_digest;
                let key = record.frames().scope().original_dispatch().to_owned();
                let table = if kind == Kind::OrdinaryFinalPrepared {
                    &mut self.ordinary_final_prepared
                } else {
                    &mut self.ordinary_final_spent
                };
                if table.insert(key, record).is_some() {
                    return Err(unavailable());
                }
                Ok(bound)
            }
            Kind::OrdinaryReleased => {
                let record = NativeDisplayOrdinaryReleasedRecord::decode(bytes)?;
                let bound = record
                    .parent()
                    .parent()
                    .parent()
                    .parent()
                    .parent()
                    .parent()
                    .binding()
                    .dispatch_digest;
                let key = record
                    .parent()
                    .frames()
                    .scope()
                    .original_dispatch()
                    .to_owned();
                if self.ordinary_released.insert(key, record).is_some() {
                    return Err(unavailable());
                }
                Ok(bound)
            }
            Kind::OrdinaryCurrentPrepared | Kind::OrdinaryCurrentSpent => {
                let record = NativeDisplayOrdinaryCurrentPreparation::decode(bytes)?;
                let bound = record
                    .parent()
                    .parent()
                    .parent()
                    .parent()
                    .binding()
                    .dispatch_digest;
                let key = record.frames().scope().original_dispatch().to_owned();
                let table = if kind == Kind::OrdinaryCurrentPrepared {
                    &mut self.ordinary_current_prepared
                } else {
                    &mut self.ordinary_current_spent
                };
                if table.insert(key, record).is_some() {
                    return Err(unavailable());
                }
                Ok(bound)
            }
            Kind::OrdinaryRootPrepared => {
                let record = NativeDisplayOrdinaryRootPreparation::decode(bytes)?;
                let bound = record.parent().parent().parent().binding().dispatch_digest;
                if self
                    .ordinary_root_prepared
                    .insert(record.frames().scope().original_dispatch().into(), record)
                    .is_some()
                {
                    return Err(unavailable());
                }
                Ok(bound)
            }
            Kind::OrdinaryPowerPrepared | Kind::OrdinaryPowerSpent => {
                let record = NativeDisplayOrdinaryPowerPreparation::decode(bytes)?;
                let bound = record.parent().parent().binding().dispatch_digest;
                let key = record.frames().scope().original_dispatch().to_owned();
                let table = if kind == Kind::OrdinaryPowerPrepared {
                    &mut self.ordinary_power_prepared
                } else {
                    &mut self.ordinary_power_spent
                };
                if table.insert(key, record).is_some() {
                    return Err(unavailable());
                }
                Ok(bound)
            }
            Kind::OrdinaryCompletionPrepared | Kind::OrdinaryCompletionSpent => {
                let record = NativeDisplayOrdinaryCompletionPreparation::decode(bytes)?;
                let bound = record.parent().binding().dispatch_digest;
                let key = record
                    .parent()
                    .decoded_material()?
                    .lineage()
                    .original_dispatch
                    .to_owned();
                let table = if kind == Kind::OrdinaryCompletionPrepared {
                    &mut self.ordinary_completion_prepared
                } else {
                    &mut self.ordinary_completion_spent
                };
                if table.insert(key, record).is_some() {
                    return Err(unavailable());
                }
                Ok(bound)
            }
            Kind::OrdinaryReleasePrepared | Kind::OrdinaryReleaseSpent => {
                let record = NativeDisplayOrdinaryReleasePreparation::decode(bytes)?;
                let bound = record.binding().dispatch_digest;
                let dispatch = record
                    .decoded_material()?
                    .lineage()
                    .original_dispatch
                    .to_owned();
                let records = if kind == Kind::OrdinaryReleasePrepared {
                    &mut self.ordinary_releases
                } else {
                    &mut self.ordinary_spent
                };
                if records.insert(dispatch, record).is_some() {
                    return Err(unavailable());
                }
                Ok(bound)
            }
            Kind::FinalRetirementPrepared | Kind::FinalRetirementSpent => {
                let record = NativeDisplayFinalRetirementPreparation::decode(bytes)?;
                let bound = record
                    .parent()
                    .parent()
                    .parent()
                    .parent()
                    .parent()
                    .terminal()
                    .binding()
                    .dispatch_digest;
                let scope = record
                    .frames()
                    .scope()
                    .resource_id()
                    .map_err(|_| unavailable())?
                    .as_str()
                    .to_owned();
                let table = if kind == Kind::FinalRetirementPrepared {
                    &mut self.final_retirement_prepared
                } else {
                    &mut self.final_retirement_spent
                };
                if table.insert(scope, record).is_some() {
                    return Err(unavailable());
                }
                Ok(bound)
            }
            Kind::ReleasedCurrent => {
                let record = NativeDisplayReleasedCurrentRecord::decode(bytes)?;
                let bound = record
                    .parent()
                    .parent()
                    .parent()
                    .parent()
                    .parent()
                    .parent()
                    .terminal()
                    .binding()
                    .dispatch_digest;
                let scope = record
                    .parent()
                    .frames()
                    .scope()
                    .resource_id()
                    .map_err(|_| unavailable())?
                    .as_str()
                    .to_owned();
                if self.released_current.insert(scope, record).is_some() {
                    return Err(unavailable());
                }
                Ok(bound)
            }
            Kind::CurrentCommitPrepared | Kind::CurrentCommitSpent => {
                let record = NativeDisplayCurrentCommitPreparation::decode(bytes)?;
                let bound = record
                    .parent()
                    .parent()
                    .parent()
                    .parent()
                    .terminal()
                    .binding()
                    .dispatch_digest;
                let scope = record
                    .frames()
                    .scope()
                    .resource_id()
                    .map_err(|_| unavailable())?
                    .as_str()
                    .to_owned();
                let table = if kind == Kind::CurrentCommitPrepared {
                    &mut self.current_commit_prepared
                } else {
                    &mut self.current_commit_spent
                };
                if table.insert(scope, record).is_some() {
                    return Err(unavailable());
                }
                Ok(bound)
            }
            Kind::RootPowerPrepared => {
                let record = NativeDisplayRootRetirementPreparation::decode(bytes)?;
                let bound = record
                    .parent()
                    .parent()
                    .parent()
                    .terminal()
                    .binding()
                    .dispatch_digest;
                let scope = record
                    .frames()
                    .scope()
                    .resource_id()
                    .map_err(|_| unavailable())?
                    .as_str()
                    .to_owned();
                if self.root_power_prepared.insert(scope, record).is_some() {
                    return Err(unavailable());
                }
                Ok(bound)
            }
            Kind::PowerPrepared | Kind::PowerSpent => {
                let record = NativeDisplayPowerRetirementPreparation::decode(bytes)?;
                let bound = record
                    .parent()
                    .parent()
                    .terminal()
                    .binding()
                    .dispatch_digest;
                let scope = record
                    .parent()
                    .frames()
                    .scope()
                    .resource_id()
                    .map_err(|_| unavailable())?
                    .as_str()
                    .to_owned();
                let table = if kind == Kind::PowerPrepared {
                    &mut self.power_prepared
                } else {
                    &mut self.power_spent
                };
                if table.insert(scope, record).is_some() {
                    return Err(unavailable());
                }
                Ok(bound)
            }
            Kind::CompletionPrepared | Kind::CompletionSpent => {
                let (scope, record) =
                    decode_once(&mut self.distinct_completions, bytes, |bytes| {
                        let record = NativeDisplayCompletionPreparation::decode(bytes)?;
                        let key = record
                            .frames()
                            .scope()
                            .resource_id()
                            .map_err(|_| unavailable())?;
                        Ok((key.as_str().to_owned(), record))
                    })?;
                let bound = record.parent().terminal().binding().dispatch_digest;
                let table = if kind == Kind::CompletionPrepared {
                    &mut self.completion_prepared
                } else {
                    &mut self.completion_spent
                };
                if table.insert(scope, record).is_some() {
                    return Err(unavailable());
                }
                Ok(bound)
            }
            Kind::Original => {
                let bound = NativeDisplayRecoveryCheckpoint::stored_dispatch(bytes)?;
                let dispatch = bound.to_hex();
                if self.originals.insert(dispatch, bytes.to_vec()).is_some() {
                    return Err(unavailable());
                }
                Ok(bound)
            }
            Kind::Restoration => {
                let record = NativeDisplayRestorationReservation::decode(bytes)?;
                let bound = record.binding().dispatch_digest;
                let scope = record
                    .decoded_material()?
                    .recovery_scope()
                    .map_err(|_| unavailable())?
                    .resource_id()
                    .map_err(|_| unavailable())?
                    .as_str()
                    .to_owned();
                if self.restorations.insert(scope, record).is_some() {
                    return Err(unavailable());
                }
                Ok(bound)
            }
            Kind::RetirementPreparation
            | Kind::RootRetiredHeld
            | Kind::NativeReleaseReserved
            | Kind::NativeReleaseSpent => {
                let (scope, record) =
                    decode_once(&mut self.distinct_retirements, bytes, |bytes| {
                        let record = NativeDisplayRetirementPreparation::decode(bytes)?;
                        let key = record
                            .terminal()
                            .decoded_material()?
                            .recovery_scope()
                            .map_err(|_| unavailable())?
                            .resource_id()
                            .map_err(|_| unavailable())?;
                        Ok((key.as_str().to_owned(), record))
                    })?;
                let bound = record.terminal().binding().dispatch_digest;
                let table = match kind {
                    Kind::RetirementPreparation => &mut self.preparations,
                    Kind::RootRetiredHeld => &mut self.root_held,
                    Kind::NativeReleaseReserved => &mut self.release_reservations,
                    Kind::NativeReleaseSpent => &mut self.release_spent,
                    _ => return Err(unavailable()),
                };
                if table.insert(scope, record).is_some() {
                    return Err(unavailable());
                }
                Ok(bound)
            }
            Kind::Finalization | Kind::Quiescence => {
                let (scope, record) = decode_once(&mut self.distinct_terminals, bytes, |bytes| {
                    let record = NativeDisplayFinalizationReservation::decode(bytes)?;
                    let key = record
                        .decoded_material()?
                        .recovery_scope()
                        .map_err(|_| unavailable())?
                        .resource_id()
                        .map_err(|_| unavailable())?;
                    Ok((key.as_str().to_owned(), record))
                })?;
                let bound = record.binding().dispatch_digest;
                let table = if kind == Kind::Finalization {
                    &mut self.terminals
                } else {
                    &mut self.quiescences
                };
                if table.insert(scope, record).is_some() {
                    return Err(unavailable());
                }
                Ok(bound)
            }
        }
    }

    fn verify(&self) -> Result<(), String> {
        for (key, record) in &self.ordinary_final_prepared {
            if self
                .ordinary_current_spent
                .get(key)
                .is_none_or(|p| p.canonical_bytes() != record.parent().canonical_bytes())
            {
                return Err(unavailable());
            }
        }
        for (key, record) in &self.ordinary_final_spent {
            if self
                .ordinary_final_prepared
                .get(key)
                .is_none_or(|p| p.canonical_bytes() != record.canonical_bytes())
            {
                return Err(unavailable());
            }
        }
        for (key, record) in &self.ordinary_released {
            if self
                .ordinary_final_spent
                .get(key)
                .is_none_or(|p| p.canonical_bytes() != record.parent().canonical_bytes())
            {
                return Err(unavailable());
            }
        }
        for (key, record) in &self.ordinary_current_prepared {
            let parent = self
                .ordinary_root_prepared
                .get(key)
                .ok_or_else(unavailable)?;
            if record.parent().canonical_bytes() != parent.canonical_bytes() {
                return Err(unavailable());
            }
        }
        for (key, record) in &self.ordinary_current_spent {
            let parent = self
                .ordinary_current_prepared
                .get(key)
                .ok_or_else(unavailable)?;
            if record.canonical_bytes() != parent.canonical_bytes() {
                return Err(unavailable());
            }
        }
        for (dispatch, record) in &self.ordinary_root_prepared {
            let parent = self
                .ordinary_power_spent
                .get(dispatch)
                .ok_or_else(unavailable)?;
            if record.parent().canonical_bytes() != parent.canonical_bytes() {
                return Err(unavailable());
            }
        }
        for (dispatch, record) in &self.ordinary_power_prepared {
            let parent = self
                .ordinary_completion_spent
                .get(dispatch)
                .ok_or_else(unavailable)?;
            if record.parent().canonical_bytes() != parent.canonical_bytes() {
                return Err(unavailable());
            }
        }
        for (dispatch, record) in &self.ordinary_power_spent {
            let prepared = self
                .ordinary_power_prepared
                .get(dispatch)
                .ok_or_else(unavailable)?;
            if record.canonical_bytes() != prepared.canonical_bytes() {
                return Err(unavailable());
            }
        }
        for (dispatch, record) in &self.ordinary_completion_prepared {
            let parent = self.ordinary_spent.get(dispatch).ok_or_else(unavailable)?;
            if record.parent().canonical_bytes() != parent.canonical_bytes() {
                return Err(unavailable());
            }
            record.validate_original(self.originals.get(dispatch).ok_or_else(unavailable)?)?;
        }
        for (dispatch, record) in &self.ordinary_completion_spent {
            let prepared = self
                .ordinary_completion_prepared
                .get(dispatch)
                .ok_or_else(unavailable)?;
            if record.canonical_bytes() != prepared.canonical_bytes() {
                return Err(unavailable());
            }
        }
        for (dispatch, spent) in &self.ordinary_spent {
            let prepared = self
                .ordinary_releases
                .get(dispatch)
                .ok_or_else(unavailable)?;
            if spent.canonical_bytes() != prepared.canonical_bytes() {
                return Err(unavailable());
            }
        }
        for (dispatch, record) in &self.ordinary_releases {
            record.validate_original(self.originals.get(dispatch).ok_or_else(unavailable)?)?;
        }
        // Restoration itself owns a reference to its complete original
        // checkpoint. Check it directory-wide, including when another scope is
        // queried, so missing/shared ancestry cannot disappear behind a later
        // valid terminal record. Historical bytes still grant no live authority.
        for record in self.restorations.values() {
            let material = record.decoded_material()?;
            record.validate_original(
                self.originals
                    .get(material.original_dispatch())
                    .ok_or_else(unavailable)?,
            )?;
        }
        // Every retained finalization must have the exact actual restoration
        // transaction and bound material, even when it is for another scope.
        for (scope, record) in &self.terminals {
            let parent = self.restorations.get(scope).ok_or_else(unavailable)?;
            record.validate_restoration(parent)?;
        }
        // A durable native marker without its complete immutable terminal is
        // orphan history, never success or a reason to permit another writer.
        for (scope, record) in &self.quiescences {
            let terminal = self.terminals.get(scope).ok_or_else(unavailable)?;
            if record.canonical_bytes() != terminal.canonical_bytes() {
                return Err(unavailable());
            }
        }
        for (scope, record) in &self.preparations {
            let terminal = self.terminals.get(scope).ok_or_else(unavailable)?;
            let quiesced = self.quiescences.get(scope).ok_or_else(unavailable)?;
            if record.terminal().canonical_bytes() != terminal.canonical_bytes()
                || record.terminal().canonical_bytes() != quiesced.canonical_bytes()
            {
                return Err(unavailable());
            }
        }
        for (scope, record) in &self.root_held {
            let preparation = self.preparations.get(scope).ok_or_else(unavailable)?;
            if record.canonical_bytes() != preparation.canonical_bytes() {
                return Err(unavailable());
            }
        }
        // Neither the reservation nor the later spent-before-effect marker
        // proves a physical release. Missing or substituted ancestry poisons
        // the entire Root checkpoint set, including unrelated scopes.
        for (scope, record) in &self.release_reservations {
            let held = self.root_held.get(scope).ok_or_else(unavailable)?;
            if record.canonical_bytes() != held.canonical_bytes() {
                return Err(unavailable());
            }
        }
        for (scope, record) in &self.release_spent {
            let parent = self
                .release_reservations
                .get(scope)
                .ok_or_else(unavailable)?;
            if record.canonical_bytes() != parent.canonical_bytes() {
                return Err(unavailable());
            }
        }
        for (scope, record) in &self.completion_prepared {
            let spent = self.release_spent.get(scope).ok_or_else(unavailable)?;
            if record.parent().canonical_bytes() != spent.canonical_bytes() {
                return Err(unavailable());
            }
            record.validate_restoration(self.restorations.get(scope).ok_or_else(unavailable)?)?;
        }
        for (scope, record) in &self.completion_spent {
            let prepared = self
                .completion_prepared
                .get(scope)
                .ok_or_else(unavailable)?;
            if record.canonical_bytes() != prepared.canonical_bytes() {
                return Err(unavailable());
            }
        }
        for (scope, record) in &self.power_prepared {
            let parent = self.completion_spent.get(scope).ok_or_else(unavailable)?;
            if record.parent().canonical_bytes() != parent.canonical_bytes() {
                return Err(unavailable());
            }
        }
        for (scope, record) in &self.power_spent {
            let parent = self.power_prepared.get(scope).ok_or_else(unavailable)?;
            if record.canonical_bytes() != parent.canonical_bytes() {
                return Err(unavailable());
            }
        }
        for (scope, record) in &self.root_power_prepared {
            let parent = self.power_spent.get(scope).ok_or_else(unavailable)?;
            if record.parent().canonical_bytes() != parent.canonical_bytes() {
                return Err(unavailable());
            }
        }
        for (scope, record) in &self.current_commit_prepared {
            let parent = self
                .root_power_prepared
                .get(scope)
                .ok_or_else(unavailable)?;
            if record.parent().canonical_bytes() != parent.canonical_bytes() {
                return Err(unavailable());
            }
        }
        for (scope, record) in &self.current_commit_spent {
            let parent = self
                .current_commit_prepared
                .get(scope)
                .ok_or_else(unavailable)?;
            if record.canonical_bytes() != parent.canonical_bytes() {
                return Err(unavailable());
            }
        }
        for (scope, record) in &self.final_retirement_prepared {
            let parent = self
                .current_commit_spent
                .get(scope)
                .ok_or_else(unavailable)?;
            if record.parent().canonical_bytes() != parent.canonical_bytes() {
                return Err(unavailable());
            }
        }
        for (scope, record) in &self.final_retirement_spent {
            let prepared = self
                .final_retirement_prepared
                .get(scope)
                .ok_or_else(unavailable)?;
            if record.canonical_bytes() != prepared.canonical_bytes() {
                return Err(unavailable());
            }
        }
        for (scope, record) in &self.released_current {
            let spent = self
                .final_retirement_spent
                .get(scope)
                .ok_or_else(unavailable)?;
            if record.parent().canonical_bytes() != spent.canonical_bytes() {
                return Err(unavailable());
            }
        }
        let mut targets = std::collections::BTreeSet::new();
        for (scope, record) in &self.kept_adoption_reserved {
            let parent = self.ordinary_released.get(scope).ok_or_else(unavailable)?;
            let committed = parent.parent().parent();
            let release = parent.parent().parent().parent().parent().parent().parent();
            let material = record.material()?;
            if material.release_text() != release.material()
                || material.lineage().release_dispatch != release.binding().dispatch_digest.to_hex()
                || material.lineage().release_binding != committed.control_binding().to_hex()
                || material.lineage().release_generation != committed.control_generation()
                || material.lineage().release_state_version != committed.control_version()
                || self.ordinary_successor_prepared.contains_key(scope)
                || self
                    .originals
                    .contains_key(&record.binding().dispatch_digest.to_hex())
                || !targets.insert(record.binding().dispatch_digest.to_hex())
            {
                return Err(unavailable());
            }
        }
        for (scope, record) in &self.kept_adoption_spent {
            let reserved = self
                .kept_adoption_reserved
                .get(scope)
                .ok_or_else(unavailable)?;
            if reserved.canonical_bytes() != record.canonical_bytes() {
                return Err(unavailable());
            }
        }
        for (scope, record) in &self.kept_adoption_finished {
            let spent = self
                .kept_adoption_spent
                .get(scope)
                .ok_or_else(unavailable)?;
            if spent.canonical_bytes() != record.canonical_bytes() {
                return Err(unavailable());
            }
        }
        for (scope, record) in &self.ordinary_successor_prepared {
            let parent = self.ordinary_released.get(scope).ok_or_else(unavailable)?;
            if record.parent().canonical_bytes() != parent.canonical_bytes()
                || !targets.insert(record.binding().dispatch_digest.to_hex())
            {
                return Err(unavailable());
            }
            record.validate_checkpoint(
                self.originals
                    .get(&record.binding().dispatch_digest.to_hex())
                    .ok_or_else(unavailable)?,
            )?;
        }
        for (scope, record) in &self.ordinary_successor_spent {
            let prepared = self
                .ordinary_successor_prepared
                .get(scope)
                .ok_or_else(unavailable)?;
            if record.canonical_bytes() != prepared.canonical_bytes() {
                return Err(unavailable());
            }
        }
        for (scope, record) in &self.successor_prepared {
            let parent = self.released_current.get(scope).ok_or_else(unavailable)?;
            if record.parent().canonical_bytes() != parent.canonical_bytes()
                || !targets.insert(record.binding().dispatch_digest.to_hex())
            {
                return Err(unavailable());
            }
            record.validate_checkpoint(
                self.originals
                    .get(&record.binding().dispatch_digest.to_hex())
                    .ok_or_else(unavailable)?,
            )?;
        }
        for (scope, record) in &self.successor_spent {
            let prepared = self.successor_prepared.get(scope).ok_or_else(unavailable)?;
            if record.canonical_bytes() != prepared.canonical_bytes() {
                return Err(unavailable());
            }
        }
        // Only now are every released parent, fresh child checkpoint and
        // distinct spent marker validated. A prepared transfer alone cannot
        // relax competing ownership, and historical ancestry is not a grant.
        self.verify_supersession_ownership()
    }
}

fn named_kind(name: &[u8]) -> Result<(Kind, ComponentDigest), String> {
    for kind in [
        Kind::Original,
        Kind::KeptAdoptionReserved,
        Kind::KeptAdoptionSpent,
        Kind::KeptAdoptionFinished,
        Kind::OrdinaryFinalPrepared,
        Kind::OrdinaryFinalSpent,
        Kind::OrdinaryReleased,
        Kind::OrdinaryCurrentPrepared,
        Kind::OrdinaryCurrentSpent,
        Kind::OrdinaryRootPrepared,
        Kind::OrdinaryPowerPrepared,
        Kind::OrdinaryPowerSpent,
        Kind::OrdinaryCompletionPrepared,
        Kind::OrdinaryCompletionSpent,
        Kind::OrdinaryReleasePrepared,
        Kind::OrdinaryReleaseSpent,
        Kind::OrdinarySuccessorPrepared,
        Kind::OrdinarySuccessorSpent,
        Kind::SuccessorPrepared,
        Kind::SuccessorSpent,
        Kind::Restoration,
        Kind::Finalization,
        Kind::Quiescence,
        Kind::RetirementPreparation,
        Kind::RootRetiredHeld,
        Kind::NativeReleaseReserved,
        Kind::NativeReleaseSpent,
        Kind::CompletionPrepared,
        Kind::CompletionSpent,
        Kind::CurrentCommitPrepared,
        Kind::CurrentCommitSpent,
        Kind::FinalRetirementPrepared,
        Kind::FinalRetirementSpent,
        Kind::ReleasedCurrent,
        Kind::RootPowerPrepared,
        Kind::PowerPrepared,
        Kind::PowerSpent,
    ] {
        let prefix = kind.prefix().as_bytes();
        if name.len() == prefix.len() + 64 + 11
            && name.starts_with(prefix)
            && name.ends_with(b".checkpoint")
        {
            let hex = std::str::from_utf8(&name[prefix.len()..prefix.len() + 64])
                .map_err(|_| unavailable())?;
            let dispatch = ComponentDigest::parse_hex(hex).map_err(|_| unavailable())?;
            if dispatch.to_hex() == hex {
                return Ok((kind, dispatch));
            }
        }
    }
    Err(unavailable())
}

fn unavailable() -> String {
    "private native display checkpoint unavailable; no dispatch or retry".into()
}
fn directory(fd: &OwnedFd, uid: u32, final_directory: bool) -> Result<(), String> {
    let stat = fs::fstat(fd).map_err(|_| unavailable())?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory
        || stat.st_uid != uid
        || stat.st_mode & 0o022 != 0
        || final_directory && stat.st_mode & 0o7777 != 0o700
    {
        return Err(unavailable());
    }
    Ok(())
}
fn open() -> Result<OwnedFd, String> {
    open_root_directory(DIRECTORY)
}

fn open_root_directory(path: &str) -> Result<OwnedFd, String> {
    if !rustix::process::geteuid().is_root() {
        return Err(unavailable());
    }
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let mut fd = fs::open("/", flags, Mode::empty()).map_err(|_| unavailable())?;
    directory(&fd, 0, false)?;
    let parts: Vec<_> = std::path::Path::new(path).components().collect();
    for (i, part) in parts.iter().enumerate().skip(1) {
        let Component::Normal(part) = part else {
            return Err(unavailable());
        };
        fd = fs::openat(&fd, *part, flags, Mode::empty()).map_err(|_| unavailable())?;
        directory(&fd, 0, i == parts.len() - 1)?;
    }
    Ok(fd)
}
fn record_metadata(stat: &fs::Stat, uid: u32) -> Result<(), String> {
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || stat.st_uid != uid
        || stat.st_mode & 0o7777 != 0o600
        || stat.st_nlink != 1
        || stat.st_size <= HEADER as i64
        || stat.st_size > (MAX_PAYLOAD + HEADER) as i64
    {
        return Err(unavailable());
    }
    Ok(())
}
fn check_record(fd: OwnedFd, uid: u32, dispatch: &ComponentDigest) -> Result<Vec<u8>, String> {
    check_kind_record(
        fd,
        uid,
        dispatch,
        Kind::Original,
        &mut TerminalLineage::default(),
    )
}
fn check_kind_record(
    fd: OwnedFd,
    uid: u32,
    dispatch: &ComponentDigest,
    kind: Kind,
    lineage: &mut TerminalLineage,
) -> Result<Vec<u8>, String> {
    let stat = fs::fstat(&fd).map_err(|_| unavailable())?;
    record_metadata(&stat, uid)?;
    let mut bytes = Vec::new();
    File::from(fd)
        .take((MAX_PAYLOAD + HEADER + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| unavailable())?;
    if bytes.len() != stat.st_size as usize || !bytes.starts_with(kind.magic()) {
        return Err(unavailable());
    }
    let start = MAGIC.len();
    let payload_len = u64::from_be_bytes(
        bytes[start + 32..HEADER]
            .try_into()
            .map_err(|_| unavailable())?,
    );
    if payload_len != (bytes.len() - HEADER) as u64
        || &bytes[start..start + 32] != Sha256::digest(&bytes[HEADER..]).as_slice()
        || lineage.observe(kind, &bytes[HEADER..])? != *dispatch
    {
        return Err(unavailable());
    }
    Ok(bytes.split_off(HEADER))
}

fn read_named_record(
    fd: &OwnedFd,
    uid: u32,
    name: &std::ffi::CStr,
    lineage: &mut TerminalLineage,
) -> Result<(Kind, ComponentDigest, Vec<u8>), String> {
    let (kind, dispatch) = named_kind(name.to_bytes())?;
    let before = fs::statat(fd, name, fs::AtFlags::SYMLINK_NOFOLLOW).map_err(|_| unavailable())?;
    record_metadata(&before, uid)?;
    let record = fs::openat(
        fd,
        name,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|_| unavailable())?;
    let after = fs::fstat(&record).map_err(|_| unavailable())?;
    if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino) {
        return Err(unavailable());
    }
    Ok((
        kind,
        dispatch,
        check_kind_record(record, uid, &dispatch, kind, lineage)?,
    ))
}

fn visit_checkpoint_history_at(
    fd: &OwnedFd,
    uid: u32,
    visit: impl FnMut(&std::ffi::CStr, Kind, ComponentDigest, &[u8]) -> Result<(), String>,
) -> Result<(TerminalLineage, usize), String> {
    // Callers hold the active-directory lock, so a compound archive publish
    // and sweep cannot make a record disappear across this read.
    visit_checkpoint_history_with_archives(fd, uid, archive::root_archived_members(fd, uid)?, visit)
}

fn visit_checkpoint_history_with_archives(
    fd: &OwnedFd,
    uid: u32,
    mut archived: BTreeMap<String, Vec<u8>>,
    mut visit: impl FnMut(&std::ffi::CStr, Kind, ComponentDigest, &[u8]) -> Result<(), String>,
) -> Result<(TerminalLineage, usize), String> {
    let mut lineage = TerminalLineage::default();
    let mut live_count = 0;
    for entry in fs::Dir::read_from(fd).map_err(|_| unavailable())? {
        let entry = entry.map_err(|_| unavailable())?;
        let name = entry.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        live_count += 1;
        if live_count > MAX_RECORDS {
            return Err(unavailable());
        }
        let (kind, dispatch, bytes) = read_named_record(fd, uid, name, &mut lineage)?;
        let key = name.to_str().map_err(|_| unavailable())?;
        if archived
            .remove(key)
            .is_some_and(|retained| retained != bytes)
        {
            return Err(unavailable());
        }
        visit(name, kind, dispatch, &bytes)?;
    }
    for (name, bytes) in archived {
        let name = std::ffi::CString::new(name).map_err(|_| unavailable())?;
        let (kind, dispatch) = named_kind(name.to_bytes())?;
        if lineage.observe(kind, &bytes)? != dispatch {
            return Err(unavailable());
        }
        visit(&name, kind, dispatch, &bytes)?;
    }
    Ok((lineage, live_count))
}

fn read_verified_history_at(fd: &OwnedFd, uid: u32) -> Result<TerminalLineage, String> {
    let (lineage, _) = visit_checkpoint_history_at(fd, uid, |_, _, _, _| Ok(()))?;
    lineage.verify()?;
    Ok(lineage)
}

fn load_at(fd: &OwnedFd, uid: u32, dispatch: &ComponentDigest) -> Result<Vec<u8>, String> {
    directory(fd, uid, true)?;
    fs::flock(fd, FlockOperation::NonBlockingLockShared).map_err(|_| unavailable())?;
    let result = (|| {
        let name = format!("attempt-{}.checkpoint", dispatch.to_hex());
        let before = fs::statat(fd, name.as_str(), fs::AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|_| unavailable())?;
        record_metadata(&before, uid)?;
        let record = fs::openat(
            fd,
            name.as_str(),
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|_| unavailable())?;
        let after = fs::fstat(&record).map_err(|_| unavailable())?;
        if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino) {
            return Err(unavailable());
        }
        check_record(record, uid, dispatch)
    })();
    let unlocked = fs::flock(fd, FlockOperation::Unlock).map_err(|_| unavailable());
    match (result, unlocked) {
        (Ok(payload), Ok(())) => Ok(payload),
        _ => Err(unavailable()),
    }
}

pub(super) fn validate(
    dispatch: &ComponentDigest,
    original_payload_digest: &ComponentDigest,
) -> Result<(), String> {
    read_original(dispatch, original_payload_digest).map(|_| ())
}

pub(super) fn read_original(
    dispatch: &ComponentDigest,
    original_payload_digest: &ComponentDigest,
) -> Result<Vec<u8>, String> {
    let payload = load_at(&open()?, 0, dispatch)?;
    if ComponentDigest::from_bytes(Sha256::digest(&payload).into()) != *original_payload_digest {
        return Err(unavailable());
    }
    NativeDisplayRecoveryCheckpoint::validate_stored(&payload, dispatch)?;
    Ok(payload)
}
fn reserve_at(
    fd: &OwnedFd,
    uid: u32,
    dispatch: &ComponentDigest,
    payload: &[u8],
) -> Result<(), String> {
    reserve_kind_at(fd, uid, dispatch, payload, Kind::Original)
}
fn reserve_kind_at(
    fd: &OwnedFd,
    uid: u32,
    dispatch: &ComponentDigest,
    payload: &[u8],
    kind: Kind,
) -> Result<(), String> {
    reserve_kind_checked_at(fd, uid, dispatch, payload, kind, || true)
}

fn reserve_kind_checked_at(
    fd: &OwnedFd,
    uid: u32,
    dispatch: &ComponentDigest,
    payload: &[u8],
    kind: Kind,
    clocks_current: impl FnOnce() -> bool,
) -> Result<(), String> {
    directory(fd, uid, true)?;
    if payload.is_empty() || payload.len() > MAX_PAYLOAD || kind.dispatch(payload)? != *dispatch {
        return Err(unavailable());
    }
    // One directory lock serializes quota/integrity checks and exclusive
    // publication across threads/processes. It stays held through both fsyncs.
    fs::flock(fd, FlockOperation::NonBlockingLockExclusive).map_err(|_| unavailable())?;
    let result = (|| {
        let retirement = if matches!(
            kind,
            Kind::RetirementPreparation
                | Kind::RootRetiredHeld
                | Kind::NativeReleaseReserved
                | Kind::NativeReleaseSpent
        ) {
            Some(NativeDisplayRetirementPreparation::decode(payload)?)
        } else {
            None
        };
        let standalone = if matches!(kind, Kind::Finalization | Kind::Quiescence) {
            Some(NativeDisplayFinalizationReservation::decode(payload)?)
        } else {
            None
        };
        // Immutable candidate fields do not change between directory entries.
        // The retirement decoder already validated its exact nested terminal.
        let terminal = standalone
            .as_ref()
            .or_else(|| retirement.as_ref().map(|r| r.terminal()));
        let material = terminal
            .map(|record| record.decoded_material())
            .transpose()?;
        let terminal_bytes = terminal.map(|record| record.canonical_bytes());
        let mut parent_seen = false;
        let mut terminal_seen = false;
        let mut quiescence_seen = false;
        let mut preparation_seen = false;
        let mut root_held_seen = false;
        let mut release_reserved_seen = false;
        let history = visit_checkpoint_history_at(fd, uid, |_, old_kind, _, previous| {
            if let (Some(terminal), Some(material)) = (terminal, &material) {
                if old_kind == Kind::Restoration {
                    let retained = NativeDisplayRestorationReservation::decode(previous)?;
                    if retained
                        .decoded_material()?
                        .recovery_scope()
                        .map_err(|error| error.to_string())?
                        == material
                            .recovery_scope()
                            .map_err(|error| error.to_string())?
                    {
                        if parent_seen {
                            return Err(unavailable());
                        }
                        terminal.validate_restoration(&retained)?;
                        parent_seen = true;
                    }
                }
                if old_kind == Kind::Finalization {
                    let old = NativeDisplayFinalizationReservation::decode(previous)?;
                    let old = old.decoded_material()?;
                    if matches!(
                        kind,
                        Kind::Quiescence
                            | Kind::RetirementPreparation
                            | Kind::RootRetiredHeld
                            | Kind::NativeReleaseReserved
                            | Kind::NativeReleaseSpent
                    ) && Some(previous) == terminal_bytes.as_deref()
                    {
                        if terminal_seen {
                            return Err(unavailable());
                        }
                        terminal_seen = true; // Only the same immutable LNRT parent.
                    } else if material.restoration_dispatch() == old.restoration_dispatch() {
                        return Err(unavailable());
                    }
                }
            }
            if matches!(
                kind,
                Kind::RetirementPreparation
                    | Kind::RootRetiredHeld
                    | Kind::NativeReleaseReserved
                    | Kind::NativeReleaseSpent
            ) && old_kind == Kind::Quiescence
                && Some(previous) == terminal_bytes.as_deref()
            {
                if quiescence_seen {
                    return Err(unavailable());
                }
                quiescence_seen = true;
            }
            if matches!(
                kind,
                Kind::RootRetiredHeld | Kind::NativeReleaseReserved | Kind::NativeReleaseSpent
            ) && old_kind == Kind::RetirementPreparation
                && previous == payload
            {
                if preparation_seen {
                    return Err(unavailable());
                }
                preparation_seen = true;
            }
            if matches!(kind, Kind::NativeReleaseReserved | Kind::NativeReleaseSpent)
                && old_kind == Kind::RootRetiredHeld
                && previous == payload
            {
                if root_held_seen {
                    return Err(unavailable());
                }
                root_held_seen = true;
            }
            if kind == Kind::NativeReleaseSpent
                && old_kind == Kind::NativeReleaseReserved
                && previous == payload
            {
                if release_reserved_seen {
                    return Err(unavailable());
                }
                release_reserved_seen = true;
            }
            if kind == Kind::Finalization && old_kind == Kind::Quiescence {
                let old = NativeDisplayFinalizationReservation::decode(previous)?;
                let old = old.decoded_material()?;
                let current = material.as_ref().ok_or_else(unavailable)?;
                if old.restoration_dispatch() == current.restoration_dispatch() {
                    return Err(unavailable()); // Orphan marker cannot be superseded.
                }
            }
            if kind == Kind::Restoration && old_kind == Kind::Restoration {
                let new = NativeDisplayRestorationReservation::decode(payload)?;
                let old = NativeDisplayRestorationReservation::decode(previous)?;
                let new = new.decoded_material()?;
                let old = old.decoded_material()?;
                if new.original_dispatch() == old.original_dispatch() {
                    // No concurrent attempt or retry can supersede an unresolved
                    // original or competing seat ownership. Qualified
                    // supersession requires qualified old-attempt retirement proof.
                    return Err(unavailable());
                }
            }
            Ok(())
        })?;
        let (mut lineage, count) = history;
        if count >= MAX_RECORDS {
            return Err(unavailable());
        }
        // Validate the prospective complete lineage under the SAME exclusive
        // publication lock. New completion records cannot be published as
        // orphan markers, and an existing exact entry never permits replay.
        if lineage.observe(kind, payload)? != *dispatch {
            return Err(unavailable());
        }
        lineage.verify()?;
        if terminal.is_some()
            && (!parent_seen
                || matches!(
                    kind,
                    Kind::Quiescence
                        | Kind::RetirementPreparation
                        | Kind::RootRetiredHeld
                        | Kind::NativeReleaseReserved
                        | Kind::NativeReleaseSpent
                ) && !terminal_seen
                || matches!(
                    kind,
                    Kind::RetirementPreparation
                        | Kind::RootRetiredHeld
                        | Kind::NativeReleaseReserved
                        | Kind::NativeReleaseSpent
                ) && !quiescence_seen
                || matches!(
                    kind,
                    Kind::RootRetiredHeld | Kind::NativeReleaseReserved | Kind::NativeReleaseSpent
                ) && !preparation_seen
                || matches!(kind, Kind::NativeReleaseReserved | Kind::NativeReleaseSpent)
                    && !root_held_seen
                || kind == Kind::NativeReleaseSpent && !release_reserved_seen)
        {
            return Err(unavailable());
        }
        let name = kind.name(dispatch);
        // The locked integrity scan itself consumes time. Original spend
        // workers must still be inside both clocks at exclusive creation.
        if !clocks_current() {
            return Err(unavailable());
        }
        let record = fs::openat(
            fd,
            name.as_str(),
            OFlags::WRONLY
                | OFlags::CREATE
                | OFlags::EXCL
                | OFlags::CLOEXEC
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|_| unavailable())?;
        let mut record = File::from(record);
        // Exclusive creation reserves the attempt first. Any partial write or
        // sync failure leaves an invalid reservation, never an absent attempt.
        record.write_all(kind.magic()).map_err(|_| unavailable())?;
        record
            .write_all(&Sha256::digest(payload))
            .map_err(|_| unavailable())?;
        record
            .write_all(&(payload.len() as u64).to_be_bytes())
            .map_err(|_| unavailable())?;
        record.write_all(payload).map_err(|_| unavailable())?;
        record.sync_all().map_err(|_| unavailable())?;
        fs::fsync(fd).map_err(|_| unavailable())?;
        Ok(())
    })();
    let unlocked = fs::flock(fd, FlockOperation::Unlock).map_err(|_| unavailable());
    result.and(unlocked)
}

pub(super) fn reserve_stored(dispatch: &ComponentDigest, payload: &[u8]) -> Result<(), String> {
    NativeDisplayRecoveryCheckpoint::validate_stored(payload, dispatch)?;
    reserve_at(&open()?, 0, dispatch, payload)
}

/// Immutable separate ordinary-release preparation. Publication validates the
/// complete original parent and all competing ownership under the same flock.
/// No grant, physical handoff, fence retirement or completion occurs here.
pub(super) fn reserve_ordinary_release(
    record: &NativeDisplayOrdinaryReleasePreparation,
) -> Result<(), String> {
    reserve_kind_at(
        &open()?,
        0,
        &record.binding().dispatch_digest,
        &record.canonical_bytes(),
        Kind::OrdinaryReleasePrepared,
    )
}

pub(super) fn read_ordinary_release(
    record: &NativeDisplayOrdinaryReleasePreparation,
) -> Result<Vec<u8>, String> {
    read_ordinary_release_at(&open()?, 0, record)
}

pub(super) fn spend_ordinary_release(
    record: &NativeDisplayOrdinaryReleasePreparation,
) -> Result<(), String> {
    reserve_kind_at(
        &open()?,
        0,
        &record.binding().dispatch_digest,
        &record.canonical_bytes(),
        Kind::OrdinaryReleaseSpent,
    )
}

// A single read may consume several records from the same directory-wide
// verification. Never retain this view across a live probe, write or reply.
fn read_ordinary_history_at<T>(
    fd: &OwnedFd,
    uid: u32,
    select: impl FnOnce(&mut TerminalLineage) -> Result<T, String>,
) -> Result<T, String> {
    directory(fd, uid, false)?;
    fs::flock(fd, FlockOperation::NonBlockingLockShared).map_err(|_| unavailable())?;
    let result = (|| {
        let mut lineage = read_verified_history_at(fd, uid)?;
        select(&mut lineage)
    })();
    fs::flock(fd, FlockOperation::Unlock).map_err(|_| unavailable())?;
    result
}

pub(super) struct OrdinaryGrants {
    pub(super) release: Option<(NativeDisplayOrdinaryReleasePreparation, bool)>,
    pub(super) completion: Option<(NativeDisplayOrdinaryCompletionPreparation, bool)>,
}

pub(super) fn read_ordinary_grants(
    scope: &linura_core::DisplayOrdinaryReleaseScope,
) -> Result<OrdinaryGrants, String> {
    read_ordinary_grants_at(&open()?, 0, scope)
}

fn read_ordinary_grants_at(
    fd: &OwnedFd,
    uid: u32,
    scope: &linura_core::DisplayOrdinaryReleaseScope,
) -> Result<OrdinaryGrants, String> {
    read_ordinary_history_at(fd, uid, |lineage| {
        let key = scope.original_dispatch();
        let release = lineage.ordinary_releases.remove(key);
        let completion = lineage.ordinary_completion_prepared.remove(key);
        for record in release.iter().chain(completion.iter().map(|r| r.parent())) {
            if record
                .decoded_material()?
                .release_scope()
                .map_err(|_| unavailable())?
                != *scope
            {
                return Err(unavailable());
            }
        }
        Ok(OrdinaryGrants {
            release: release.map(|r| (r, lineage.ordinary_spent.contains_key(key))),
            completion: completion
                .map(|r| (r, lineage.ordinary_completion_spent.contains_key(key))),
        })
    })
}

pub(super) struct OrdinaryRetirement {
    pub(super) root: Option<NativeDisplayOrdinaryRootPreparation>,
    pub(super) final_preparation: Option<(NativeDisplayOrdinaryFinalPreparation, bool)>,
    pub(super) released: Option<NativeDisplayOrdinaryReleasedRecord>,
}

pub(super) fn read_ordinary_retirement(
    scope: &linura_core::DisplayOrdinaryReleaseScope,
) -> Result<OrdinaryRetirement, String> {
    read_ordinary_retirement_at(&open()?, 0, scope)
}

fn read_ordinary_retirement_at(
    fd: &OwnedFd,
    uid: u32,
    scope: &linura_core::DisplayOrdinaryReleaseScope,
) -> Result<OrdinaryRetirement, String> {
    read_ordinary_history_at(fd, uid, |lineage| {
        let key = scope.original_dispatch();
        let root = lineage.ordinary_root_prepared.remove(key);
        let final_preparation = lineage.ordinary_final_prepared.remove(key);
        let released = lineage.ordinary_released.remove(key);
        if root.as_ref().is_some_and(|r| r.frames().scope() != scope)
            || final_preparation
                .as_ref()
                .is_some_and(|r| r.frames().scope() != scope)
            || released
                .as_ref()
                .is_some_and(|r| r.parent().frames().scope() != scope)
        {
            return Err(unavailable());
        }
        Ok(OrdinaryRetirement {
            root,
            final_preparation: final_preparation
                .map(|r| (r, lineage.ordinary_final_spent.contains_key(key))),
            released,
        })
    })
}

fn read_ordinary_release_at(
    fd: &OwnedFd,
    uid: u32,
    record: &NativeDisplayOrdinaryReleasePreparation,
) -> Result<Vec<u8>, String> {
    let scope = record
        .decoded_material()?
        .release_scope()
        .map_err(|_| unavailable())?;
    let (actual, _) = read_ordinary_release_state_at(fd, uid, &scope)?.ok_or_else(unavailable)?;
    if actual.canonical_bytes() != record.canonical_bytes() {
        return Err(unavailable());
    }
    Ok(actual.canonical_bytes())
}

fn read_ordinary_release_state_at(
    fd: &OwnedFd,
    uid: u32,
    scope: &linura_core::DisplayOrdinaryReleaseScope,
) -> Result<Option<(NativeDisplayOrdinaryReleasePreparation, bool)>, String> {
    Ok(read_ordinary_grants_at(fd, uid, scope)?.release)
}

pub(super) fn reserve_ordinary_completion(
    record: &NativeDisplayOrdinaryCompletionPreparation,
) -> Result<(), String> {
    reserve_kind_at(
        &open()?,
        0,
        &record.parent().binding().dispatch_digest,
        &record.canonical_bytes(),
        Kind::OrdinaryCompletionPrepared,
    )
}
pub(super) fn spend_ordinary_completion(
    record: &NativeDisplayOrdinaryCompletionPreparation,
) -> Result<(), String> {
    reserve_kind_at(
        &open()?,
        0,
        &record.parent().binding().dispatch_digest,
        &record.canonical_bytes(),
        Kind::OrdinaryCompletionSpent,
    )
}
pub(super) fn read_ordinary_completion(
    scope: &linura_core::DisplayOrdinaryReleaseScope,
) -> Result<Option<(NativeDisplayOrdinaryCompletionPreparation, bool)>, String> {
    read_ordinary_completion_at(&open()?, 0, scope)
}
fn read_ordinary_completion_at(
    fd: &OwnedFd,
    uid: u32,
    scope: &linura_core::DisplayOrdinaryReleaseScope,
) -> Result<Option<(NativeDisplayOrdinaryCompletionPreparation, bool)>, String> {
    Ok(read_ordinary_grants_at(fd, uid, scope)?.completion)
}

/// Immutable before-effect grant data only. This never retires native power.
pub(super) fn reserve_ordinary_power(
    record: &NativeDisplayOrdinaryPowerPreparation,
    spent: bool,
) -> Result<(), String> {
    reserve_kind_at(
        &open()?,
        0,
        &record.parent().parent().binding().dispatch_digest,
        &record.canonical_bytes(),
        if spent {
            Kind::OrdinaryPowerSpent
        } else {
            Kind::OrdinaryPowerPrepared
        },
    )
}
pub(super) fn read_ordinary_power(
    scope: &linura_core::DisplayOrdinaryReleaseScope,
) -> Result<Option<(NativeDisplayOrdinaryPowerPreparation, bool)>, String> {
    read_ordinary_power_at(&open()?, 0, scope)
}
fn read_ordinary_power_at(
    fd: &OwnedFd,
    uid: u32,
    scope: &linura_core::DisplayOrdinaryReleaseScope,
) -> Result<Option<(NativeDisplayOrdinaryPowerPreparation, bool)>, String> {
    directory(fd, uid, false)?;
    fs::flock(fd, FlockOperation::NonBlockingLockShared).map_err(|_| unavailable())?;
    let result = (|| {
        let mut lineage = read_verified_history_at(fd, uid)?;
        let Some(record) = lineage
            .ordinary_power_prepared
            .remove(scope.original_dispatch())
        else {
            return Ok(None);
        };
        if record.frames().scope() != scope {
            return Err(unavailable());
        }
        Ok(Some((
            record,
            lineage
                .ordinary_power_spent
                .contains_key(scope.original_dispatch()),
        )))
    })();
    let unlocked = fs::flock(fd, FlockOperation::Unlock).map_err(|_| unavailable());
    match (result, unlocked) {
        (Ok(record), Ok(())) => Ok(record),
        (Err(error), _) | (_, Err(error)) => Err(error),
    }
}

/// Preparation/spend provenance only, not native current qualification.
pub(super) fn reserve_ordinary_final(
    record: &NativeDisplayOrdinaryFinalPreparation,
    spent: bool,
) -> Result<(), String> {
    reserve_kind_at(
        &open()?,
        0,
        &record
            .parent()
            .parent()
            .parent()
            .parent()
            .parent()
            .binding()
            .dispatch_digest,
        &record.canonical_bytes(),
        if spent {
            Kind::OrdinaryFinalSpent
        } else {
            Kind::OrdinaryFinalPrepared
        },
    )
}
pub(super) fn read_ordinary_final(
    scope: &linura_core::DisplayOrdinaryReleaseScope,
) -> Result<Option<(NativeDisplayOrdinaryFinalPreparation, bool)>, String> {
    read_ordinary_final_at(&open()?, 0, scope)
}
fn read_ordinary_final_at(
    fd: &OwnedFd,
    uid: u32,
    scope: &linura_core::DisplayOrdinaryReleaseScope,
) -> Result<Option<(NativeDisplayOrdinaryFinalPreparation, bool)>, String> {
    Ok(read_ordinary_retirement_at(fd, uid, scope)?.final_preparation)
}

/// Preparation/spend provenance only, not native current qualification.
pub(super) fn reserve_ordinary_current(
    record: &NativeDisplayOrdinaryCurrentPreparation,
    spent: bool,
) -> Result<(), String> {
    reserve_kind_at(
        &open()?,
        0,
        &record
            .parent()
            .parent()
            .parent()
            .parent()
            .binding()
            .dispatch_digest,
        &record.canonical_bytes(),
        if spent {
            Kind::OrdinaryCurrentSpent
        } else {
            Kind::OrdinaryCurrentPrepared
        },
    )
}
pub(super) fn read_ordinary_current(
    scope: &linura_core::DisplayOrdinaryReleaseScope,
) -> Result<Option<(NativeDisplayOrdinaryCurrentPreparation, bool)>, String> {
    read_ordinary_current_at(&open()?, 0, scope)
}
fn read_ordinary_current_at(
    fd: &OwnedFd,
    uid: u32,
    scope: &linura_core::DisplayOrdinaryReleaseScope,
) -> Result<Option<(NativeDisplayOrdinaryCurrentPreparation, bool)>, String> {
    directory(fd, uid, false)?;
    fs::flock(fd, FlockOperation::NonBlockingLockShared).map_err(|_| unavailable())?;
    let result = (|| {
        let mut lineage = read_verified_history_at(fd, uid)?;
        let Some(record) = lineage
            .ordinary_current_prepared
            .remove(scope.original_dispatch())
        else {
            return Ok(None);
        };
        if record.frames().scope() != scope {
            return Err(unavailable());
        }
        Ok(Some((
            record,
            lineage
                .ordinary_current_spent
                .contains_key(scope.original_dispatch()),
        )))
    })();
    let unlocked = fs::flock(fd, FlockOperation::Unlock).map_err(|_| unavailable());
    match (result, unlocked) {
        (Ok(record), Ok(())) => Ok(record),
        (Err(error), _) | (_, Err(error)) => Err(error),
    }
}

/// Root preparation is before-effect provenance, never a closed-power claim.
pub(super) fn reserve_ordinary_root(
    record: &NativeDisplayOrdinaryRootPreparation,
) -> Result<(), String> {
    reserve_kind_at(
        &open()?,
        0,
        &record.parent().parent().parent().binding().dispatch_digest,
        &record.canonical_bytes(),
        Kind::OrdinaryRootPrepared,
    )
}
pub(super) fn read_ordinary_root(
    scope: &linura_core::DisplayOrdinaryReleaseScope,
) -> Result<Option<NativeDisplayOrdinaryRootPreparation>, String> {
    read_ordinary_root_at(&open()?, 0, scope)
}
fn read_ordinary_root_at(
    fd: &OwnedFd,
    uid: u32,
    scope: &linura_core::DisplayOrdinaryReleaseScope,
) -> Result<Option<NativeDisplayOrdinaryRootPreparation>, String> {
    Ok(read_ordinary_retirement_at(fd, uid, scope)?.root)
}

pub(super) fn reserve_restoration(
    record: &NativeDisplayRestorationReservation,
) -> Result<(), String> {
    reserve_kind_at(
        &open()?,
        0,
        &record.binding().dispatch_digest,
        &record.canonical_bytes(),
        Kind::Restoration,
    )
}

pub(super) fn retain_kept_adoption(
    record: &NativeKeptAdoptionCheckpoint,
    spent: bool,
) -> Result<(), String> {
    reserve_kind_at(
        &open()?,
        0,
        &record.binding().dispatch_digest,
        record.canonical_bytes(),
        if spent {
            Kind::KeptAdoptionSpent
        } else {
            Kind::KeptAdoptionReserved
        },
    )
}

pub(super) fn finish_kept_adoption(record: &NativeKeptAdoptionCheckpoint) -> Result<(), String> {
    reserve_kind_at(
        &open()?,
        0,
        &record.binding().dispatch_digest,
        record.canonical_bytes(),
        Kind::KeptAdoptionFinished,
    )
}

pub(super) fn validate_kept_adoption(
    record: &NativeKeptAdoptionCheckpoint,
    spent: bool,
) -> Result<(), String> {
    check_kept_adoption(record, if spent { 2 } else { 1 })
}

pub(super) fn validate_finished_kept_adoption(
    record: &NativeKeptAdoptionCheckpoint,
) -> Result<(), String> {
    check_kept_adoption(record, 3)
}

fn check_kept_adoption(record: &NativeKeptAdoptionCheckpoint, count: usize) -> Result<(), String> {
    let fd = open()?;
    directory(&fd, 0, false)?;
    fs::flock(&fd, FlockOperation::NonBlockingLockShared).map_err(|_| unavailable())?;
    let result = (|| {
        let phases = [
            Kind::KeptAdoptionReserved,
            Kind::KeptAdoptionSpent,
            Kind::KeptAdoptionFinished,
        ];
        for kind in phases.into_iter().take(count) {
            let name = std::ffi::CString::new(kind.name(&record.binding().dispatch_digest))
                .map_err(|_| unavailable())?;
            let (_, _, bytes) = read_named_record(&fd, 0, &name, &mut TerminalLineage::default())?;
            if bytes != record.canonical_bytes() {
                return Err(unavailable());
            }
        }
        Ok(())
    })();
    fs::flock(&fd, FlockOperation::Unlock).map_err(|_| unavailable())?;
    result
}

/// Compare the full bounded Root inventory. The caller separately requires
/// the live completed witness. This scan identifies retained records only.
pub(super) fn kept_adoption_reference_inventory(
    record: &NativeKeptAdoptionCheckpoint,
) -> Result<(String, String), String> {
    kept_adoption_reference_inventory_at(&open()?, 0, record)
}

fn kept_adoption_reference_inventory_at(
    fd: &OwnedFd,
    uid: u32,
    record: &NativeKeptAdoptionCheckpoint,
) -> Result<(String, String), String> {
    read_kept_adoption_inventory_at(fd, uid, record, |_, _, _, _| Ok(()))
}

fn read_kept_adoption_inventory_at(
    fd: &OwnedFd,
    uid: u32,
    record: &NativeKeptAdoptionCheckpoint,
    mut observe_member: impl FnMut(&std::ffi::CStr, Kind, ComponentDigest, &[u8]) -> Result<(), String>,
) -> Result<(String, String), String> {
    directory(fd, uid, true)?;
    fs::flock(fd, FlockOperation::NonBlockingLockShared).map_err(|_| unavailable())?;
    let result = (|| {
        let mut members = BTreeMap::new();
        let (lineage, _) = visit_checkpoint_history_at(fd, uid, |name, kind, dispatch, bytes| {
            observe_member(name, kind, dispatch, bytes)?;
            if members
                .insert(name.to_bytes().to_vec(), Sha256::digest(bytes).into())
                .is_some()
            {
                return Err(unavailable());
            }
            Ok(())
        })?;
        lineage.verify()?;
        let material = record.material()?;
        let predecessor = material.release().lineage().original_dispatch;
        if lineage
            .kept_adoption_finished
            .get(predecessor)
            .is_none_or(|finished| finished.canonical_bytes() != record.canonical_bytes())
        {
            return Err(unavailable());
        }
        Ok((
            predecessor.to_owned(),
            kept_reference_inventory_digest(&members).to_hex(),
        ))
    })();
    fs::flock(fd, FlockOperation::Unlock).map_err(|_| unavailable())?;
    result
}

fn kept_reference_inventory_digest(members: &BTreeMap<Vec<u8>, [u8; 32]>) -> ComponentDigest {
    let mut digest = Sha256::new();
    digest.update(b"linura.display.root-kept-reference-inventory.v1\0");
    for (name, bytes) in members {
        digest.update((name.len() as u64).to_be_bytes());
        digest.update(name);
        digest.update(bytes);
    }
    ComponentDigest::from_bytes(digest.finalize().into())
}

pub(super) fn reserve_finalization(
    record: &NativeDisplayFinalizationReservation,
) -> Result<(), String> {
    reserve_kind_at(
        &open()?,
        0,
        &record.binding().dispatch_digest,
        &record.canonical_bytes(),
        Kind::Finalization,
    )
}

/// A durable one-use quiescence marker, not Root retirement or release.
/// It requires an exact synced terminal plus restoration parent. Interrupted
/// writes leave the reservation fenced and never authorize a retry.
pub(super) fn reserve_quiescence(
    record: &NativeDisplayFinalizationReservation,
) -> Result<(), String> {
    reserve_kind_at(
        &open()?,
        0,
        &record.binding().dispatch_digest,
        &record.canonical_bytes(),
        Kind::Quiescence,
    )
}

/// Root-only durable preparation. It binds the exact immutable LNRT/LNRQ
/// parents and records the Control correlation before any physical retirement.
/// This never releases a witness, inhibitor, input fence or startup admission.
pub(super) fn reserve_retirement_preparation(
    record: &NativeDisplayRetirementPreparation,
) -> Result<(), String> {
    reserve_kind_at(
        &open()?,
        0,
        &record.terminal().binding().dispatch_digest,
        &record.canonical_bytes(),
        Kind::RetirementPreparation,
    )
}

/// The second durable barrier is an immutable one-use Root state. It
/// deliberately leaves original witnesses, the physical native scene, S17
/// input and power inhibitors held. A successful sync is not native release.
pub(super) fn reserve_root_retired_held(
    record: &NativeDisplayRetirementPreparation,
) -> Result<(), String> {
    reserve_kind_at(
        &open()?,
        0,
        &record.terminal().binding().dispatch_digest,
        &record.canonical_bytes(),
        Kind::RootRetiredHeld,
    )
}

/// Root-only, immutable, single-use reservation for a future authenticated
/// native release attempt. This checkpoint makes no native call and cannot
/// retire the compositor, S17, power or ordinary startup fences.
pub(super) fn reserve_native_release(
    record: &NativeDisplayRetirementPreparation,
) -> Result<(), String> {
    reserve_kind_at(
        &open()?,
        0,
        &record.terminal().binding().dispatch_digest,
        &record.canonical_bytes(),
        Kind::NativeReleaseReserved,
    )
}

/// A separate irreversible spent-before-effect Root record. Publication
/// requires the original LNRT/LNRQ/LNRP/LNRH/LNRN ancestry under one exclusive
/// locked scan, creates an immutable LNRX record with O_EXCL + both fsyncs,
/// and never admits output, focus, power or ordinary startup. A torn record
/// is permanently indeterminate; no regrant or delete-to-retry is possible.
/// Only the original authenticated Root grant worker may call this after
/// verifying a live original native compositor and Control's exact decision.
pub(super) fn spend_native_release(
    record: &NativeDisplayRetirementPreparation,
    clocks_current: impl FnOnce() -> bool,
) -> Result<(), String> {
    reserve_kind_checked_at(
        &open()?,
        0,
        &record.terminal().binding().dispatch_digest,
        &record.canonical_bytes(),
        Kind::NativeReleaseSpent,
        clocks_current,
    )
}

pub(super) fn reserve_completion(
    record: &NativeDisplayCompletionPreparation,
) -> Result<(), String> {
    reserve_kind_at(
        &open()?,
        0,
        &record.parent().terminal().binding().dispatch_digest,
        &record.canonical_bytes(),
        Kind::CompletionPrepared,
    )
}
pub(super) fn spend_completion(
    record: &NativeDisplayCompletionPreparation,
    clocks_current: impl FnOnce() -> bool,
) -> Result<(), String> {
    reserve_kind_checked_at(
        &open()?,
        0,
        &record.parent().terminal().binding().dispatch_digest,
        &record.canonical_bytes(),
        Kind::CompletionSpent,
        clocks_current,
    )
}

/// Paired comparison within a single grant verification. Never retain these
/// records across a live peer check, publication or subsequent verification.
pub(super) struct CompletionHistory {
    pub(super) prepared: Option<Arc<NativeDisplayCompletionPreparation>>,
    pub(super) spent: Option<Arc<NativeDisplayCompletionPreparation>>,
}

fn read_completion_history_at(
    fd: &OwnedFd,
    uid: u32,
    retained: &NativeDisplayRestorationReservation,
) -> Result<CompletionHistory, String> {
    read_final_lineage_at(fd, uid, retained, |lineage, scope| CompletionHistory {
        prepared: lineage.completion_prepared.remove(scope),
        spent: lineage.completion_spent.remove(scope),
    })
}

pub(super) fn read_completion_history(
    retained: &NativeDisplayRestorationReservation,
) -> Result<CompletionHistory, String> {
    read_completion_history_at(&open()?, 0, retained)
}

fn read_completion_at(
    fd: &OwnedFd,
    uid: u32,
    retained: &NativeDisplayRestorationReservation,
    spent: bool,
) -> Result<Option<Arc<NativeDisplayCompletionPreparation>>, String> {
    let history = read_completion_history_at(fd, uid, retained)?;
    Ok(if spent {
        history.spent
    } else {
        history.prepared
    })
}

pub(super) fn read_completion(
    retained: &NativeDisplayRestorationReservation,
    spent: bool,
) -> Result<Option<Arc<NativeDisplayCompletionPreparation>>, String> {
    read_completion_at(&open()?, 0, retained, spent)
}

/// One comparison of the immutable markers for a retained restoration.
/// A separate query, publication or grant verification requires a fresh read.
pub(super) struct NativeReleaseHistory {
    pub(super) terminal: Option<Arc<NativeDisplayFinalizationReservation>>,
    pub(super) quiesced: bool,
    pub(super) held: Option<Arc<NativeDisplayRetirementPreparation>>,
    pub(super) reserved: Option<Arc<NativeDisplayRetirementPreparation>>,
    pub(super) spent: Option<Arc<NativeDisplayRetirementPreparation>>,
}

impl NativeReleaseHistory {
    /// Durable comparison only. The caller must independently verify the live channel.
    pub(super) fn quiesced_terminal(
        &self,
        expected: &NativeDisplayFinalizationReservation,
    ) -> Result<&NativeDisplayFinalizationReservation, String> {
        self.terminal
            .as_deref()
            .filter(|actual| {
                self.quiesced && actual.canonical_bytes() == expected.canonical_bytes()
            })
            .ok_or_else(unavailable)
    }
}

fn native_release_history(lineage: &mut TerminalLineage, scope: &str) -> NativeReleaseHistory {
    NativeReleaseHistory {
        terminal: lineage.terminals.remove(scope),
        quiesced: lineage.quiescences.contains_key(scope),
        held: lineage.root_held.remove(scope),
        reserved: lineage.release_reservations.remove(scope),
        spent: lineage.release_spent.remove(scope),
    }
}

fn read_native_release_history_at(
    fd: &OwnedFd,
    uid: u32,
    retained: &NativeDisplayRestorationReservation,
) -> Result<NativeReleaseHistory, String> {
    read_final_lineage_at(fd, uid, retained, native_release_history)
}

pub(super) fn read_native_release_history(
    retained: &NativeDisplayRestorationReservation,
) -> Result<NativeReleaseHistory, String> {
    read_native_release_history_at(&open()?, 0, retained)
}

fn read_retirement_preparation_at(
    fd: &OwnedFd,
    uid: u32,
    retained: &NativeDisplayRestorationReservation,
) -> Result<Option<Arc<NativeDisplayRetirementPreparation>>, String> {
    read_final_lineage_at(fd, uid, retained, |lineage, scope| {
        lineage.preparations.remove(scope)
    })
}

fn read_root_retired_held_at(
    fd: &OwnedFd,
    uid: u32,
    retained: &NativeDisplayRestorationReservation,
) -> Result<Option<Arc<NativeDisplayRetirementPreparation>>, String> {
    read_final_lineage_at(fd, uid, retained, |lineage, scope| {
        lineage.root_held.remove(scope)
    })
}

fn read_native_release_reserved_at(
    fd: &OwnedFd,
    uid: u32,
    retained: &NativeDisplayRestorationReservation,
) -> Result<Option<Arc<NativeDisplayRetirementPreparation>>, String> {
    read_final_lineage_at(fd, uid, retained, |lineage, scope| {
        lineage.release_reservations.remove(scope)
    })
}
fn read_native_release_spent_at(
    fd: &OwnedFd,
    uid: u32,
    retained: &NativeDisplayRestorationReservation,
) -> Result<Option<Arc<NativeDisplayRetirementPreparation>>, String> {
    read_final_lineage_at(fd, uid, retained, |lineage, scope| {
        lineage.release_spent.remove(scope)
    })
}

/// The marker is historical durable Root comparison evidence. An independent
/// live admission check MUST accompany it before reporting RootRetiredHeld.
pub(super) fn read_root_retired_held(
    retained: &NativeDisplayRestorationReservation,
) -> Result<Option<Arc<NativeDisplayRetirementPreparation>>, String> {
    read_root_retired_held_at(&open()?, 0, retained)
}

/// A durable before-effect reservation is historical only: live Root and
/// current Control admission are mandatory for every later operation.
pub(super) fn read_native_release_reserved(
    retained: &NativeDisplayRestorationReservation,
) -> Result<Option<Arc<NativeDisplayRetirementPreparation>>, String> {
    read_native_release_reserved_at(&open()?, 0, retained)
}

/// Read-only historical spent-before-effect marker. It does not report
/// physical release, independent kernel/frame proof, or terminal success.
pub(super) fn read_native_release_spent(
    retained: &NativeDisplayRestorationReservation,
) -> Result<Option<Arc<NativeDisplayRetirementPreparation>>, String> {
    read_native_release_spent_at(&open()?, 0, retained)
}

/// Read-only byte-for-byte readback of the one original Root preparation.
/// Control must still prove current owner, authority and physical state.
pub(super) fn read_retirement_preparation(
    retained: &NativeDisplayRestorationReservation,
) -> Result<Option<Arc<NativeDisplayRetirementPreparation>>, String> {
    read_retirement_preparation_at(&open()?, 0, retained)
}

fn read_finalization_at(
    fd: &OwnedFd,
    uid: u32,
    retained: &NativeDisplayRestorationReservation,
) -> Result<Option<Arc<NativeDisplayFinalizationReservation>>, String> {
    read_finalization_state_at(fd, uid, retained).map(|(terminal, _)| terminal)
}

/// Read Root's exact immutable terminal and quiescence record under one lock.
fn read_finalization_state_at(
    fd: &OwnedFd,
    uid: u32,
    retained: &NativeDisplayRestorationReservation,
) -> Result<(Option<Arc<NativeDisplayFinalizationReservation>>, bool), String> {
    // The verified lineage rejects duplicate scopes, validates each terminal
    // against its actual restoration and matches quiescence byte for byte.
    read_final_lineage_at(fd, uid, retained, |lineage, scope| {
        (
            lineage.terminals.remove(scope),
            lineage.quiescences.contains_key(scope),
        )
    })
}

/// Reservation comparison only. The caller verifies actual original live
/// witnesses and current recovery startup before/after; no release proof exists.
pub(super) fn read_finalization(
    retained: &NativeDisplayRestorationReservation,
) -> Result<Option<Arc<NativeDisplayFinalizationReservation>>, String> {
    read_finalization_at(&open()?, 0, retained)
}

/// A disk marker is historical comparison evidence, not live native proof.
pub(super) fn read_finalization_state(
    retained: &NativeDisplayRestorationReservation,
) -> Result<(Option<Arc<NativeDisplayFinalizationReservation>>, bool), String> {
    read_finalization_state_at(&open()?, 0, retained)
}

fn read_restoration_with_at<T>(
    fd: &OwnedFd,
    uid: u32,
    scope: &linura_core::DisplayRecoveryScope,
    extract: impl FnOnce(&mut TerminalLineage, &str) -> Result<T, String>,
) -> Result<(NativeDisplayRestorationReservation, T), String> {
    directory(fd, uid, true)?;
    fs::flock(fd, FlockOperation::NonBlockingLockShared).map_err(|_| unavailable())?;
    let result = (|| {
        let key = scope.resource_id().map_err(|_| unavailable())?;
        let mut lineage = read_verified_history_at(fd, uid)?;
        let record = lineage
            .restorations
            .remove(key.as_str())
            .ok_or_else(unavailable)?;
        Ok::<_, String>((record, extract(&mut lineage, key.as_str())?))
    })();
    let unlocked = fs::flock(fd, FlockOperation::Unlock).map_err(|_| unavailable());
    match (result, unlocked) {
        (Ok(record), Ok(())) => Ok(record),
        _ => Err(unavailable()),
    }
}

// Only adjacent immutable comparisons belong to the same scan. Each call
// reopens the directory and verifies the entire ancestry. Reads following
// publication or live channel checks still compare the retained restoration
// against an independently reopened history.
fn prepared_completion(
    lineage: &mut TerminalLineage,
    key: &str,
) -> Result<Arc<NativeDisplayCompletionPreparation>, String> {
    lineage
        .completion_prepared
        .remove(key)
        .ok_or_else(unavailable)
}

pub(super) fn read_prepared_completion(
    scope: &linura_core::DisplayRecoveryScope,
) -> Result<
    (
        NativeDisplayRestorationReservation,
        Arc<NativeDisplayCompletionPreparation>,
    ),
    String,
> {
    read_restoration_with_at(&open()?, 0, scope, prepared_completion)
}

fn prepared_root_power(
    lineage: &mut TerminalLineage,
    key: &str,
) -> Result<NativeDisplayRootRetirementPreparation, String> {
    lineage
        .root_power_prepared
        .remove(key)
        .ok_or_else(unavailable)
}

pub(super) fn read_prepared_root_power(
    scope: &linura_core::DisplayRecoveryScope,
) -> Result<NativeDisplayRootRetirementPreparation, String> {
    read_restoration_with_at(&open()?, 0, scope, prepared_root_power).map(|(_, record)| record)
}

type SpentCurrent = (
    NativeDisplayCurrentCommitPreparation,
    NativeDisplayCurrentCommitPreparation,
);

fn spent_current(lineage: &mut TerminalLineage, key: &str) -> Result<SpentCurrent, String> {
    Ok((
        lineage
            .current_commit_prepared
            .remove(key)
            .ok_or_else(unavailable)?,
        lineage
            .current_commit_spent
            .remove(key)
            .ok_or_else(unavailable)?,
    ))
}

pub(super) fn read_spent_current(
    scope: &linura_core::DisplayRecoveryScope,
) -> Result<SpentCurrent, String> {
    read_restoration_with_at(&open()?, 0, scope, spent_current).map(|(_, pair)| pair)
}

type SpentRetirement = (
    NativeDisplayFinalRetirementPreparation,
    Option<NativeDisplayReleasedCurrentRecord>,
);

fn spent_retirement(lineage: &mut TerminalLineage, key: &str) -> Result<SpentRetirement, String> {
    Ok((
        lineage
            .final_retirement_spent
            .remove(key)
            .ok_or_else(unavailable)?,
        lineage.released_current.remove(key),
    ))
}

pub(super) fn read_spent_retirement(
    scope: &linura_core::DisplayRecoveryScope,
) -> Result<SpentRetirement, String> {
    read_restoration_with_at(&open()?, 0, scope, spent_retirement).map(|(_, pair)| pair)
}

fn read_restoration_at(
    fd: &OwnedFd,
    uid: u32,
    scope: &linura_core::DisplayRecoveryScope,
) -> Result<NativeDisplayRestorationReservation, String> {
    read_restoration_with_at(fd, uid, scope, |_, _| Ok(())).map(|(record, ())| record)
}

fn read_finalization_snapshot_at(
    fd: &OwnedFd,
    uid: u32,
    scope: &linura_core::DisplayRecoveryScope,
    original: &[u8],
) -> Result<(NativeDisplayRestorationReservation, NativeReleaseHistory), String> {
    read_restoration_with_at(fd, uid, scope, |lineage, key| {
        // The entire directory (including archived ancestry) has passed
        // verification. Bind this very scan to the live witness's exact bytes.
        if lineage
            .originals
            .get(scope.original_dispatch())
            .map(Vec::as_slice)
            != Some(original)
        {
            return Err(unavailable());
        }
        Ok(native_release_history(lineage, key))
    })
}

/// Read the actual parent and its complete marker
/// chain under one shared lock. Neither this result nor a marker authenticates
/// a caller, establishes liveness or replaces the post-spend reservation read.
pub(super) fn read_finalization_snapshot(
    scope: &linura_core::DisplayRecoveryScope,
    original: &[u8],
) -> Result<(NativeDisplayRestorationReservation, NativeReleaseHistory), String> {
    read_finalization_snapshot_at(&open()?, 0, scope, original)
}

/// Immutable comparison data only. The caller separately verifies the live
/// original witnesses and current recovery startup before and after this read.
pub(super) fn read_restoration(
    scope: &linura_core::DisplayRecoveryScope,
) -> Result<NativeDisplayRestorationReservation, String> {
    read_restoration_at(&open()?, 0, scope)
}

fn startup_clear_at(fd: &OwnedFd, uid: u32) -> Result<bool, String> {
    directory(fd, uid, true)?;
    fs::flock(fd, FlockOperation::NonBlockingLockShared).map_err(|_| unavailable())?;
    let result: Result<bool, String> = (|| {
        for entry in fs::Dir::read_from(fd).map_err(|_| unavailable())? {
            let entry = entry.map_err(|_| unavailable())?;
            if !matches!(entry.file_name().to_bytes(), b"." | b"..") {
                // Any retained or unknown history fences ordinary startup. No
                // corrupt/legacy file is silently ignored, repaired or removed.
                return Ok(false);
            }
        }
        Ok(archive::root_archived_members(fd, uid)?.is_empty())
    })();
    let unlocked = fs::flock(fd, FlockOperation::Unlock).map_err(|_| unavailable());
    match (result, unlocked) {
        (Ok(clear), Ok(())) => Ok(clear),
        _ => Err(unavailable()),
    }
}

/// Caller holds the protection admission mutex through lease publication and
/// reservation. The directory lock also rejects an independent busy writer;
/// the empty-history result is never cached or used without that serialization.
pub(super) fn startup_clear() -> Result<bool, String> {
    startup_clear_at(&open()?, 0)
}

fn read_power_retirement_at(
    fd: &OwnedFd,
    uid: u32,
    retained: &NativeDisplayRestorationReservation,
    spent: bool,
) -> Result<Option<NativeDisplayPowerRetirementPreparation>, String> {
    directory(fd, uid, true)?;
    fs::flock(fd, FlockOperation::NonBlockingLockShared).map_err(|_| unavailable())?;
    let result = (|| {
        let scope = retained
            .decoded_material()?
            .recovery_scope()
            .map_err(|_| unavailable())?
            .resource_id()
            .map_err(|_| unavailable())?
            .as_str()
            .to_owned();
        let mut lineage = read_verified_history_at(fd, uid)?;
        if lineage
            .restorations
            .get(&scope)
            .is_none_or(|old| old.canonical_bytes() != retained.canonical_bytes())
        {
            return Err(unavailable());
        }
        Ok(if spent {
            lineage.power_spent.remove(&scope)
        } else {
            lineage.power_prepared.remove(&scope)
        })
    })();
    let unlocked = fs::flock(fd, FlockOperation::Unlock).map_err(|_| unavailable());
    match (result, unlocked) {
        (Ok(record), Ok(())) => Ok(record),
        _ => Err(unavailable()),
    }
}

pub(super) fn reserve_power_retirement(
    record: &NativeDisplayPowerRetirementPreparation,
    spent: bool,
) -> Result<(), String> {
    reserve_kind_at(
        &open()?,
        0,
        &record
            .parent()
            .parent()
            .terminal()
            .binding()
            .dispatch_digest,
        &record.canonical_bytes(),
        if spent {
            Kind::PowerSpent
        } else {
            Kind::PowerPrepared
        },
    )
}
pub(super) fn read_power_retirement(
    retained: &NativeDisplayRestorationReservation,
    spent: bool,
) -> Result<Option<NativeDisplayPowerRetirementPreparation>, String> {
    read_power_retirement_at(&open()?, 0, retained, spent)
}

fn read_root_power_retirement_at(
    fd: &OwnedFd,
    uid: u32,
    retained: &NativeDisplayRestorationReservation,
) -> Result<Option<NativeDisplayRootRetirementPreparation>, String> {
    directory(fd, uid, true)?;
    fs::flock(fd, FlockOperation::NonBlockingLockShared).map_err(|_| unavailable())?;
    let result = (|| {
        let scope = retained
            .decoded_material()?
            .recovery_scope()
            .map_err(|_| unavailable())?
            .resource_id()
            .map_err(|_| unavailable())?
            .as_str()
            .to_owned();
        let mut lineage = read_verified_history_at(fd, uid)?;
        if lineage
            .restorations
            .get(&scope)
            .is_none_or(|old| old.canonical_bytes() != retained.canonical_bytes())
        {
            return Err(unavailable());
        }
        Ok(lineage.root_power_prepared.remove(&scope))
    })();
    let unlocked = fs::flock(fd, FlockOperation::Unlock).map_err(|_| unavailable());
    match (result, unlocked) {
        (Ok(record), Ok(())) => Ok(record),
        _ => Err(unavailable()),
    }
}

pub(super) fn reserve_root_power_retirement(
    record: &NativeDisplayRootRetirementPreparation,
) -> Result<(), String> {
    reserve_kind_at(
        &open()?,
        0,
        &record
            .parent()
            .parent()
            .parent()
            .terminal()
            .binding()
            .dispatch_digest,
        &record.canonical_bytes(),
        Kind::RootPowerPrepared,
    )
}
pub(super) fn read_root_power_retirement(
    retained: &NativeDisplayRestorationReservation,
) -> Result<Option<NativeDisplayRootRetirementPreparation>, String> {
    read_root_power_retirement_at(&open()?, 0, retained)
}

// One post-close LNRV comparison against the exact reservation transferred
// on this endpoint. No record selects a live power phase.
pub(super) struct RestorationPowerHistory {
    pub(super) root: NativeDisplayRootRetirementPreparation,
    // The verified lineage already requires each spend to equal its exact
    // preparation. Preserve its presence even when it is the last marker.
    pub(super) current: Option<(ComponentDigest, bool)>,
    pub(super) retirement: Option<(ComponentDigest, bool)>,
    pub(super) released: Option<NativeDisplayReleasedCurrentRecord>,
}

fn read_restoration_power_history_at(
    fd: &OwnedFd,
    uid: u32,
    retained: &NativeDisplayRestorationReservation,
) -> Result<RestorationPowerHistory, String> {
    read_final_lineage_at(fd, uid, retained, |lineage, scope| {
        Ok(RestorationPowerHistory {
            root: lineage
                .root_power_prepared
                .remove(scope)
                .ok_or_else(unavailable)?,
            current: lineage.current_commit_prepared.get(scope).map(|record| {
                (
                    record.record_digest(),
                    lineage.current_commit_spent.contains_key(scope),
                )
            }),
            retirement: lineage.final_retirement_prepared.get(scope).map(|record| {
                (
                    ComponentDigest::from_bytes(Sha256::digest(record.canonical_bytes()).into()),
                    lineage.final_retirement_spent.contains_key(scope),
                )
            }),
            released: lineage.released_current.remove(scope),
        })
    })?
}

pub(super) fn read_restoration_power_history(
    retained: &NativeDisplayRestorationReservation,
) -> Result<RestorationPowerHistory, String> {
    read_restoration_power_history_at(&open()?, 0, retained)
}

fn read_current_commit_at(
    fd: &OwnedFd,
    uid: u32,
    retained: &NativeDisplayRestorationReservation,
    spent: bool,
) -> Result<Option<NativeDisplayCurrentCommitPreparation>, String> {
    directory(fd, uid, true)?;
    fs::flock(fd, FlockOperation::NonBlockingLockShared).map_err(|_| unavailable())?;
    let result = (|| {
        let scope = retained
            .decoded_material()?
            .recovery_scope()
            .map_err(|_| unavailable())?
            .resource_id()
            .map_err(|_| unavailable())?
            .as_str()
            .to_owned();
        let mut lineage = read_verified_history_at(fd, uid)?;
        if lineage
            .restorations
            .get(&scope)
            .is_none_or(|old| old.canonical_bytes() != retained.canonical_bytes())
        {
            return Err(unavailable());
        }
        Ok(if spent {
            lineage.current_commit_spent.remove(&scope)
        } else {
            lineage.current_commit_prepared.remove(&scope)
        })
    })();
    let unlocked = fs::flock(fd, FlockOperation::Unlock).map_err(|_| unavailable());
    match (result, unlocked) {
        (Ok(record), Ok(())) => Ok(record),
        _ => Err(unavailable()),
    }
}

pub(super) fn reserve_current_commit(
    record: &NativeDisplayCurrentCommitPreparation,
    spent: bool,
) -> Result<(), String> {
    reserve_kind_at(
        &open()?,
        0,
        &record
            .parent()
            .parent()
            .parent()
            .parent()
            .terminal()
            .binding()
            .dispatch_digest,
        &record.canonical_bytes(),
        if spent {
            Kind::CurrentCommitSpent
        } else {
            Kind::CurrentCommitPrepared
        },
    )
}
pub(super) fn read_current_commit(
    retained: &NativeDisplayRestorationReservation,
    spent: bool,
) -> Result<Option<NativeDisplayCurrentCommitPreparation>, String> {
    read_current_commit_at(&open()?, 0, retained, spent)
}

fn read_final_lineage_at<T>(
    fd: &OwnedFd,
    uid: u32,
    retained: &NativeDisplayRestorationReservation,
    extract: impl FnOnce(&mut TerminalLineage, &str) -> T,
) -> Result<T, String> {
    directory(fd, uid, true)?;
    fs::flock(fd, FlockOperation::NonBlockingLockShared).map_err(|_| unavailable())?;
    let result = (|| {
        let scope = retained
            .decoded_material()?
            .recovery_scope()
            .map_err(|_| unavailable())?
            .resource_id()
            .map_err(|_| unavailable())?
            .as_str()
            .to_owned();
        let mut lineage = read_verified_history_at(fd, uid)?;
        if lineage
            .restorations
            .get(&scope)
            .is_none_or(|old| old.canonical_bytes() != retained.canonical_bytes())
        {
            return Err(unavailable());
        }
        Ok(extract(&mut lineage, &scope))
    })();
    let unlocked = fs::flock(fd, FlockOperation::Unlock).map_err(|_| unavailable());
    match (result, unlocked) {
        (Ok(record), Ok(())) => Ok(record),
        _ => Err(unavailable()),
    }
}
pub(super) fn reserve_final_retirement(
    record: &NativeDisplayFinalRetirementPreparation,
    spent: bool,
) -> Result<(), String> {
    let bytes = record.canonical_bytes();
    let kind = if spent {
        Kind::FinalRetirementSpent
    } else {
        Kind::FinalRetirementPrepared
    };
    reserve_kind_at(&open()?, 0, &kind.dispatch(&bytes)?, &bytes, kind)
}
pub(super) fn read_final_retirement(
    retained: &NativeDisplayRestorationReservation,
    spent: bool,
) -> Result<Option<NativeDisplayFinalRetirementPreparation>, String> {
    read_final_lineage_at(&open()?, 0, retained, |lineage, scope| {
        if spent {
            lineage.final_retirement_spent.remove(scope)
        } else {
            lineage.final_retirement_prepared.remove(scope)
        }
    })
}
pub(super) fn reserve_released_current(
    record: &NativeDisplayReleasedCurrentRecord,
) -> Result<(), String> {
    let bytes = record.canonical_bytes();
    let directory_fd = open()?;
    let digest = Kind::ReleasedCurrent.dispatch(&bytes)?;
    if reserve_kind_at(&directory_fd, 0, &digest, &bytes, Kind::ReleasedCurrent).is_ok() {
        return Ok(());
    }
    // Metadata completion may recover a failed sync, never rewrite conflicting
    // bytes or replay a native grant. Confirm every immutable parent under the
    // directory lock, then sync the exact retained file AND directory again.
    fs::flock(&directory_fd, FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| unavailable())?;
    let result = (|| {
        let lineage = read_verified_history_at(&directory_fd, 0)?;
        let scope = record
            .parent()
            .frames()
            .scope()
            .resource_id()
            .map_err(|_| unavailable())?;
        if lineage
            .released_current
            .get(scope.as_str())
            .is_none_or(|old| old.canonical_bytes() != bytes)
        {
            return Err(unavailable());
        }
        let fd = fs::openat(
            &directory_fd,
            Kind::ReleasedCurrent.name(&digest),
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|_| unavailable())?;
        record_metadata(&fs::fstat(&fd).map_err(|_| unavailable())?, 0)?;
        fs::fsync(&fd).map_err(|_| unavailable())?;
        fs::fsync(&directory_fd).map_err(|_| unavailable())?;
        if check_kind_record(
            fd,
            0,
            &digest,
            Kind::ReleasedCurrent,
            &mut TerminalLineage::default(),
        )? != bytes
        {
            return Err(unavailable());
        }
        Ok(())
    })();
    let unlocked = fs::flock(&directory_fd, FlockOperation::Unlock).map_err(|_| unavailable());
    match (result, unlocked) {
        (Ok(()), Ok(())) => Ok(()),
        _ => Err(unavailable()),
    }
}
pub(super) fn read_released_current(
    retained: &NativeDisplayRestorationReservation,
) -> Result<Option<NativeDisplayReleasedCurrentRecord>, String> {
    read_final_lineage_at(&open()?, 0, retained, |lineage, scope| {
        lineage.released_current.remove(scope)
    })
}

pub(super) fn reserve_ordinary_released(
    record: &NativeDisplayOrdinaryReleasedRecord,
) -> Result<(), String> {
    let bytes = record.canonical_bytes();
    let directory_fd = open()?;
    let digest = Kind::OrdinaryReleased.dispatch(&bytes)?;
    if reserve_kind_at(&directory_fd, 0, &digest, &bytes, Kind::OrdinaryReleased).is_ok() {
        return Ok(());
    }
    // Metadata completion may recover a failed sync, never rewrite conflicting
    // bytes or replay a native grant. Confirm every immutable parent under the
    // directory lock, then sync the exact retained file AND directory again.
    fs::flock(&directory_fd, FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| unavailable())?;
    let result = (|| {
        let lineage = read_verified_history_at(&directory_fd, 0)?;
        let scope = record.parent().frames().scope().original_dispatch();
        if lineage
            .ordinary_released
            .get(scope)
            .is_none_or(|old| old.canonical_bytes() != bytes)
        {
            return Err(unavailable());
        }
        let fd = fs::openat(
            &directory_fd,
            Kind::OrdinaryReleased.name(&digest),
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|_| unavailable())?;
        record_metadata(&fs::fstat(&fd).map_err(|_| unavailable())?, 0)?;
        fs::fsync(&fd).map_err(|_| unavailable())?;
        fs::fsync(&directory_fd).map_err(|_| unavailable())?;
        if check_kind_record(
            fd,
            0,
            &digest,
            Kind::OrdinaryReleased,
            &mut TerminalLineage::default(),
        )? != bytes
        {
            return Err(unavailable());
        }
        Ok(())
    })();
    let unlocked = fs::flock(&directory_fd, FlockOperation::Unlock).map_err(|_| unavailable());
    match (result, unlocked) {
        (Ok(()), Ok(())) => Ok(()),
        _ => Err(unavailable()),
    }
}
pub(super) fn read_ordinary_released(
    scope: &linura_core::DisplayOrdinaryReleaseScope,
) -> Result<Option<NativeDisplayOrdinaryReleasedRecord>, String> {
    Ok(read_ordinary_retirement(scope)?.released)
}

/// Both phases are exclusive before-effect records. Neither can authorize a
/// startup or recover a lost native credential from disk.
pub(super) fn reserve_successor(
    record: &NativeDisplaySuccessorPreparation,
    spent: bool,
) -> Result<(), String> {
    reserve_kind_at(
        &open()?,
        0,
        &record.binding().dispatch_digest,
        &record.canonical_bytes(),
        if spent {
            Kind::SuccessorSpent
        } else {
            Kind::SuccessorPrepared
        },
    )
}

pub(super) fn read_successor(
    retained: &NativeDisplayRestorationReservation,
    spent: bool,
) -> Result<Option<NativeDisplaySuccessorPreparation>, String> {
    read_final_lineage_at(&open()?, 0, retained, |lineage, scope| {
        if spent {
            lineage.successor_spent.remove(scope)
        } else {
            lineage.successor_prepared.remove(scope)
        }
    })
}

/// Exact one-use successor ancestry, never a startup or replay credential.
pub(super) fn reserve_ordinary_successor(
    record: &NativeDisplayOrdinarySuccessorPreparation,
    spent: bool,
) -> Result<(), String> {
    reserve_kind_at(
        &open()?,
        0,
        &record.binding().dispatch_digest,
        &record.canonical_bytes(),
        if spent {
            Kind::OrdinarySuccessorSpent
        } else {
            Kind::OrdinarySuccessorPrepared
        },
    )
}
pub(super) fn read_ordinary_successor(
    scope: &linura_core::DisplayOrdinaryReleaseScope,
    spent: bool,
) -> Result<Option<NativeDisplayOrdinarySuccessorPreparation>, String> {
    read_ordinary_successor_at(&open()?, 0, scope, spent)
}
fn read_ordinary_successor_at(
    fd: &OwnedFd,
    uid: u32,
    scope: &linura_core::DisplayOrdinaryReleaseScope,
    spent: bool,
) -> Result<Option<NativeDisplayOrdinarySuccessorPreparation>, String> {
    directory(fd, uid, false)?;
    fs::flock(fd, FlockOperation::NonBlockingLockShared).map_err(|_| unavailable())?;
    let result = (|| {
        let mut lineage = read_verified_history_at(fd, uid)?;
        let record = if spent {
            lineage
                .ordinary_successor_spent
                .remove(scope.original_dispatch())
        } else {
            lineage
                .ordinary_successor_prepared
                .remove(scope.original_dispatch())
        };
        if record
            .as_ref()
            .is_some_and(|v| v.parent().parent().frames().scope() != scope)
        {
            return Err(unavailable());
        }
        Ok(record)
    })();
    let unlocked = fs::flock(fd, FlockOperation::Unlock).map_err(|_| unavailable());
    match (result, unlocked) {
        (Ok(v), Ok(())) => Ok(v),
        (Err(e), _) | (_, Err(e)) => Err(e),
    }
}

mod archive;
pub(super) use archive::{ARCHIVE_NO_SPACE, archive_retired_predecessor};
pub(super) mod retirement;
#[cfg(test)]
pub(super) mod tests;
