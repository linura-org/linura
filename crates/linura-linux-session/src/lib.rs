#![forbid(unsafe_code)]

//! Concrete bounded native session mechanisms shared only by trusted Control
//! and the narrow session executor composition roots. No planning, policy,
//! approval minting, durable transaction mutation or orchestration lives here.
//! Native transport handles remain adapter details; this crate is forbidden to
//! semantic crates, agent interpreters and the public SDK/UI.

mod account;
mod bus;
mod display_kernel;
mod display_observer;
mod display_restoration_reservation;
pub use display_restoration_reservation::{
    MAX_NATIVE_DISPLAY_RESTORATION_RESERVATION, NativeDisplayRestorationReservation,
};
mod display_finalization_reservation;
pub use display_finalization_reservation::{
    MAX_NATIVE_DISPLAY_FINALIZATION_RESERVATION, NativeDisplayFinalizationReservation,
};
mod display_retirement_preparation;
pub use display_retirement_preparation::{
    MAX_NATIVE_DISPLAY_RETIREMENT_PREPARATION, NativeDisplayRetirementPreparation,
};
mod display_ordinary_completion_preparation;
pub use display_ordinary_completion_preparation::{
    MAX_NATIVE_DISPLAY_ORDINARY_COMPLETION, NativeDisplayOrdinaryCompletionPreparation,
};
mod display_ordinary_release_preparation;
mod display_ordinary_successor_preparation;
pub use display_ordinary_successor_preparation::{
    MAX_NATIVE_DISPLAY_ORDINARY_SUCCESSOR_PREPARATION, NativeDisplayOrdinarySuccessorPreparation,
};
mod display_successor_preparation;
pub use display_ordinary_release_preparation::{
    MAX_NATIVE_DISPLAY_ORDINARY_RELEASE, NativeDisplayOrdinaryReleasePreparation,
};
pub use display_successor_preparation::{
    MAX_NATIVE_DISPLAY_SUCCESSOR_PREPARATION, NativeDisplaySuccessorPreparation,
};
mod display_completion_preparation;
pub use display_completion_preparation::current_commit::{
    MAX_NATIVE_DISPLAY_CURRENT_COMMIT, NativeDisplayCurrentCommitPreparation,
};
pub use display_completion_preparation::final_retirement::{
    MAX_NATIVE_DISPLAY_FINAL_RETIREMENT, NativeDisplayFinalRetirementPreparation,
    NativeDisplayReleasedCurrentRecord,
};
pub use display_completion_preparation::power::{
    MAX_NATIVE_DISPLAY_POWER_RETIREMENT, NativeDisplayPowerRetirementPreparation,
};
pub use display_completion_preparation::root_retirement::{
    MAX_NATIVE_DISPLAY_ROOT_RETIREMENT, NativeDisplayRootRetirementPreparation,
};
pub use display_completion_preparation::{
    MAX_NATIVE_DISPLAY_COMPLETION_PREPARATION, NativeDisplayCompletionPreparation,
};
mod display_ordinary_power_preparation;
pub use display_ordinary_power_preparation::{
    MAX_NATIVE_DISPLAY_ORDINARY_POWER, NativeDisplayOrdinaryPowerPreparation,
};
mod original_display_observer;
pub use original_display_observer::NativeOriginalDisplayObserver;
mod observer;
mod owner;
pub use owner::backlight_worker::{
    BacklightEntryError, BacklightReservationReview, BacklightWorkerRequest, StorageDispatch,
    StorageMountReply, StorageSelection, StorageWitness, supervise_backlight_probe,
};
pub use owner::polkit::storage::{
    OriginalStorageBus, StoragePeers, StoragePolicyAction, StoragePolicyObservation,
};
mod service;
mod sleep_gate;
mod sleep_helper;
mod sleep_observer;

pub use bus::{NativeSessionChannel, NativeSessionRole, connect_original_user_system_bus};
pub use display_kernel::{NativeDisplayKernelSubscription, NativeDisplayKernelWitness};
pub use display_observer::NativeDisplayObserver;
pub use observer::{NativeLockObserver, NativePowerPermissionObserver};
pub use owner::{
    KeptAdoptionPresentation, NativeApprovalPurpose, NativeApprovalRequest,
    NativeAuthenticationSubject, NativeDisplayApprovalBinding, NativeDisplayApprovalPurpose,
    NativeDisplayApprovalRequest, NativeDisplayContinuation, NativeDisplayDecisionBinding,
    NativeDisplayDecisionRequest, NativeDisplayPowerFence, NativeDisplayRecoveryCheckpoint,
    NativeDisplayRetiredPowerFence, NativeDisplaySafetyRequest, NativeDisplayStartupPeer,
    NativeDisplayStartupRequest, NativeKeptAdoptionCheckpoint, NativeOwnerIdentity,
    StorageReviewTarget,
};
pub use service::protect_before_native_sleep;
pub use sleep_gate::NativeSleepEntry;
pub use sleep_observer::{
    NativeSleepEntryBinding, NativeSleepEntryGuard, NativeSleepEntryObserver,
};

mod display_ordinary_root_preparation;
pub use display_ordinary_root_preparation::{
    MAX_NATIVE_DISPLAY_ORDINARY_ROOT, NativeDisplayOrdinaryRootPreparation,
};

mod display_ordinary_current_preparation;
pub use display_ordinary_current_preparation::{
    MAX_NATIVE_DISPLAY_ORDINARY_CURRENT, NativeDisplayOrdinaryCurrentPreparation,
};

mod display_ordinary_final_preparation;
pub use display_ordinary_final_preparation::{
    MAX_NATIVE_DISPLAY_ORDINARY_FINAL, NativeDisplayOrdinaryFinalPreparation,
    NativeDisplayOrdinaryReleasedRecord,
};
