//! Private native comparison/interaction transport. These values neither create
//! a policy review nor grant prepared execution or human approval.
use super::*;
use linura_core::{PlanId, PrincipalId, RequestId};
use linura_provider_sdk::ComponentDigest;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use super::super::{ApprovalWire, approval_operation_slug};

/// Separate display purposes cannot enter S17's lock-only approval transport.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeDisplayApprovalPurpose {
    Apply,
    Keep,
    Revert,
    RestoreOriginal,
    FinalizeOriginal,
    ReleaseOrdinary,
    AdoptKept,
    RetireKeptPredecessor,
    SetBacklight,
    ReviewStorage,
}
impl NativeDisplayApprovalPurpose {
    fn wire(self) -> u32 {
        match self {
            Self::Apply => 8,
            Self::Keep => 9,
            Self::Revert => 10,
            Self::RestoreOriginal => 11,
            Self::FinalizeOriginal => 12,
            Self::ReleaseOrdinary => 13,
            Self::AdoptKept => 14,
            Self::RetireKeptPredecessor => 15,
            Self::SetBacklight => 16,
            Self::ReviewStorage => 17,
        }
    }

    pub(in crate::owner) fn authentication_action(self) -> Result<&'static str, String> {
        Ok(match self {
            NativeDisplayApprovalPurpose::ReviewStorage => {
                "org.linura.authority.manage-removable-storage"
            }
            NativeDisplayApprovalPurpose::SetBacklight => "org.linura.authority.set-backlight",
            NativeDisplayApprovalPurpose::Apply => "org.linura.authority.apply-display-layout",
            NativeDisplayApprovalPurpose::RestoreOriginal => {
                "org.linura.authority.restore-original-display-layout"
            }
            NativeDisplayApprovalPurpose::FinalizeOriginal => {
                "org.linura.authority.finalize-original-display-restoration"
            }
            NativeDisplayApprovalPurpose::ReleaseOrdinary => {
                "org.linura.authority.release-ordinary-display"
            }
            NativeDisplayApprovalPurpose::AdoptKept => "org.linura.authority.adopt-kept-display",
            NativeDisplayApprovalPurpose::RetireKeptPredecessor => {
                "org.linura.authority.retire-kept-display-predecessor"
            }
            NativeDisplayApprovalPurpose::Keep | NativeDisplayApprovalPurpose::Revert => {
                return Err("display decisions require the retained native attempt".into());
            }
        })
    }
}

/// The protected surface can review a quarantined attachment without
/// inventing a UDisks2 drive or selecting an executable storage method.
#[derive(Debug)]
pub enum StorageReviewTarget<'a> {
    Admission { bus: u16, port: u8 },
    Native(&'a crate::StorageSelection),
}

/// Original canonical lineage plus complete native presentation data. The
/// constructor validates syntax/identity only; Control must supply a genuine
/// sealed canonical challenge and independently authenticate the caller.
#[derive(Debug)]
pub struct NativeDisplayApprovalRequest {
    lock: SessionLockId,
    purpose: NativeDisplayApprovalPurpose,
    principal: PrincipalId,
    request: RequestId,
    plan: PlanId,
    request_digest: ComponentDigest,
    observation_digest: ComponentDigest,
    review_digest: ComponentDigest,
    material: String,
    reason: String,
    deadline_unix_ms: u64,
    deadline_boot_ms: u64,
    last_unix_ms: AtomicU64,
    last_boot_ms: AtomicU64,
}

impl NativeDisplayApprovalRequest {
    /// Reuse protected review and authentication only. No display intent,
    /// dispatch grant, layout confirmation, or lock operation is constructed.
    #[allow(clippy::too_many_arguments)]
    pub fn new_backlight(
        principal: PrincipalId,
        request: RequestId,
        plan: PlanId,
        request_digest: ComponentDigest,
        observation_digest: ComponentDigest,
        review_digest: ComponentDigest,
        scope: &linura_core::BacklightDisplayScope,
        target: &linura_core::BacklightResourceId,
        original: u32,
        desired: u32,
        minimum: u32,
        maximum: u32,
        reason: &str,
        budget: Duration,
    ) -> Result<Self, String> {
        if scope.secure
            || i32::try_from(scope.lock.epoch().uid()).is_err()
            || matches!(scope.security_epoch, 0 | u64::MAX)
            || scope.lock.epoch() != target.epoch()
            || scope.topology.session() != target.epoch()
            || minimum == 0
            || minimum >= maximum
            || desired == original
            || !(minimum..=maximum).contains(&desired)
            || !(minimum..=maximum).contains(&original)
        {
            return Err("backlight review scope or calibrated levels are invalid".into());
        }
        let material = format!(
            "LNBL-REVIEW:1\n{}\n{}\n{}\n{original}\n{desired}\n{minimum}\n{maximum}",
            target.resource_id().map_err(|e| e.to_string())?.as_str(),
            scope
                .topology
                .resource_id()
                .map_err(|e| e.to_string())?
                .as_str(),
            scope.security_epoch,
        );
        let unix = unix_ms()?;
        let boot = boot_ms()?;
        Self::check_material(
            NativeDisplayApprovalPurpose::SetBacklight,
            &material,
            reason,
            budget,
            unix,
            boot,
        )?;
        Self::bound(
            principal,
            request,
            plan,
            request_digest,
            observation_digest,
            review_digest,
            &material,
            reason,
            budget,
            unix,
            boot,
            NativeDisplayApprovalPurpose::SetBacklight,
            scope.lock.clone(),
            "request:v010:backlight:",
        )
    }

    /// The plan commits the media generation. The original login and reviewed
    /// selectors must also appear on the protected scene and remain unchanged.
    #[allow(clippy::too_many_arguments)]
    pub fn new_storage(
        principal: PrincipalId,
        request: RequestId,
        plan: PlanId,
        request_digest: ComponentDigest,
        observation_digest: ComponentDigest,
        review_digest: ComponentDigest,
        scope: &linura_core::BacklightDisplayScope,
        target: StorageReviewTarget<'_>,
        generation: ComponentDigest,
        reason: &str,
        budget: Duration,
    ) -> Result<Self, String> {
        use crate::StoragePolicyAction;
        let (tag, method, drive, block) = match target {
            StorageReviewTarget::Admission { bus, port } => {
                if !(1..=999).contains(&bus)
                    || !(1..=31).contains(&port)
                    || request.as_str().strip_prefix("request:v010:storage:")
                        != Some(generation.to_hex().as_str())
                {
                    return Err("unsupported quarantined attachment".into());
                }
                ("LNST-ADMIT:1", "probe", bus.to_string(), port.to_string())
            }
            StorageReviewTarget::Native(selection) => {
                let method = match selection.action() {
                    StoragePolicyAction::Mount => "mount",
                    StoragePolicyAction::Unmount => "unmount",
                    StoragePolicyAction::Eject => "eject",
                    StoragePolicyAction::PowerOff => "power-off",
                };
                let drive = selection
                    .drive()
                    .rsplit('/')
                    .next()
                    .ok_or("missing drive")?;
                let block = selection
                    .block()
                    .and_then(|p| p.rsplit('/').next())
                    .unwrap_or("-");
                (
                    "LNST-REVIEW:1",
                    method,
                    drive.to_string(),
                    block.to_string(),
                )
            }
        };
        if scope.secure
            || scope.lock.epoch().uid() == 0
            || i32::try_from(scope.lock.epoch().uid()).is_err()
            || matches!(scope.security_epoch, 0 | u64::MAX)
            || scope.topology.session() != scope.lock.epoch()
            || drive.len() > 64
            || block.len() > 64
            || generation == ComponentDigest::from_bytes([0; 32])
        {
            return Err("unsupported removable device review".into());
        }
        let material = format!(
            "{tag}\n{generation}\n{}\n{}\n{method}\n{drive}\n{block}",
            scope
                .topology
                .resource_id()
                .map_err(|e| e.to_string())?
                .as_str(),
            scope.security_epoch
        );
        let unix = unix_ms()?;
        let boot = boot_ms()?;
        let purpose = NativeDisplayApprovalPurpose::ReviewStorage;
        Self::check_material(purpose, &material, reason, budget, unix, boot)?;
        Self::bound(
            principal,
            request,
            plan,
            request_digest,
            observation_digest,
            review_digest,
            &material,
            reason,
            budget,
            unix,
            boot,
            purpose,
            scope.lock.clone(),
            "request:v010:storage:",
        )
    }

    /// Apply admission only. Keep/Revert continue a retained original native
    /// transaction; they cannot reconstruct its review from client hashes.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        principal: PrincipalId,
        request: RequestId,
        plan: PlanId,
        request_digest: ComponentDigest,
        observation_digest: ComponentDigest,
        review_digest: ComponentDigest,
        material: &str,
        reason: &str,
        budget: Duration,
    ) -> Result<Self, String> {
        let started_unix_ms = unix_ms()?;
        let started_boot_ms = boot_ms()?;
        Self::at(
            principal,
            request,
            plan,
            request_digest,
            observation_digest,
            review_digest,
            material,
            reason,
            budget,
            started_unix_ms,
            started_boot_ms,
            NativeDisplayApprovalPurpose::Apply,
        )
    }

    /// Fresh original restoration purpose only. Material is comparison data;
    /// Control must independently derive/review it and consume fresh native
    /// administrator proof before preparing a one-use managed handoff.
    #[allow(clippy::too_many_arguments)]
    pub fn new_restoration(
        principal: PrincipalId,
        request: RequestId,
        plan: PlanId,
        request_digest: ComponentDigest,
        observation_digest: ComponentDigest,
        review_digest: ComponentDigest,
        material: &str,
        reason: &str,
        budget: Duration,
    ) -> Result<Self, String> {
        Self::at(
            principal,
            request,
            plan,
            request_digest,
            observation_digest,
            review_digest,
            material,
            reason,
            budget,
            unix_ms()?,
            boot_ms()?,
            NativeDisplayApprovalPurpose::RestoreOriginal,
        )
    }

    /// Fresh terminal review on the actual retained original Recovery scene.
    /// Complete material remains comparison data; no old approval or historical
    /// completion becomes prepared terminal execution authority.
    #[allow(clippy::too_many_arguments)]
    pub fn new_finalization(
        principal: PrincipalId,
        request: RequestId,
        plan: PlanId,
        request_digest: ComponentDigest,
        observation_digest: ComponentDigest,
        review_digest: ComponentDigest,
        material: &str,
        reason: &str,
        budget: Duration,
    ) -> Result<Self, String> {
        Self::at(
            principal,
            request,
            plan,
            request_digest,
            observation_digest,
            review_digest,
            material,
            reason,
            budget,
            unix_ms()?,
            boot_ms()?,
            NativeDisplayApprovalPurpose::FinalizeOriginal,
        )
    }

    /// Fresh ordinary post-commit review; old Apply/Keep/Revert/restoration
    /// receipts never authorize releasing the retained protective fences.
    #[allow(clippy::too_many_arguments)]
    pub fn new_ordinary_release(
        principal: PrincipalId,
        request: RequestId,
        plan: PlanId,
        request_digest: ComponentDigest,
        observation_digest: ComponentDigest,
        review_digest: ComponentDigest,
        material: &str,
        reason: &str,
        budget: Duration,
    ) -> Result<Self, String> {
        Self::at(
            principal,
            request,
            plan,
            request_digest,
            observation_digest,
            review_digest,
            material,
            reason,
            budget,
            unix_ms()?,
            boot_ms()?,
            NativeDisplayApprovalPurpose::ReleaseOrdinary,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_kept_adoption(
        principal: PrincipalId,
        request: RequestId,
        plan: PlanId,
        request_digest: ComponentDigest,
        observation_digest: ComponentDigest,
        review_digest: ComponentDigest,
        material: &str,
        reason: &str,
        budget: Duration,
    ) -> Result<Self, String> {
        Self::at(
            principal,
            request,
            plan,
            request_digest,
            observation_digest,
            review_digest,
            material,
            reason,
            budget,
            unix_ms()?,
            boot_ms()?,
            NativeDisplayApprovalPurpose::AdoptKept,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_kept_predecessor_retirement(
        principal: PrincipalId,
        request: RequestId,
        plan: PlanId,
        request_digest: ComponentDigest,
        observation_digest: ComponentDigest,
        review_digest: ComponentDigest,
        material: &str,
        replacement_dispatch: ComponentDigest,
        comparison: ComponentDigest,
        reason: &str,
        budget: Duration,
    ) -> Result<Self, String> {
        let review = format!(
            "LNKR-REVIEW:1\n{}\n{}\n{material}",
            replacement_dispatch.to_hex(),
            comparison.to_hex(),
        );
        Self::at(
            principal,
            request,
            plan,
            request_digest,
            observation_digest,
            review_digest,
            &review,
            reason,
            budget,
            unix_ms()?,
            boot_ms()?,
            NativeDisplayApprovalPurpose::RetireKeptPredecessor,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn at(
        principal: PrincipalId,
        request: RequestId,
        plan: PlanId,
        request_digest: ComponentDigest,
        observation_digest: ComponentDigest,
        review_digest: ComponentDigest,
        material: &str,
        reason: &str,
        budget: Duration,
        started_unix_ms: u64,
        started_boot_ms: u64,
        purpose: NativeDisplayApprovalPurpose,
    ) -> Result<Self, String> {
        Self::check_material(
            purpose,
            material,
            reason,
            budget,
            started_unix_ms,
            started_boot_ms,
        )?;
        let (lock, prefix) = match purpose {
            NativeDisplayApprovalPurpose::ReviewStorage => {
                return Err("storage review requires an exact method and generation".into());
            }
            NativeDisplayApprovalPurpose::SetBacklight => {
                return Err("backlight approval requires a typed target and calibration".into());
            }
            NativeDisplayApprovalPurpose::RetireKeptPredecessor => {
                let mut fields = material.splitn(4, '\n');
                if fields.next() != Some("LNKR-REVIEW:1") {
                    return Err("kept predecessor retirement review domain differs".into());
                }
                for _ in 0..2 {
                    let text = fields.next().ok_or("retirement review digest is missing")?;
                    let digest =
                        ComponentDigest::parse_hex(text).map_err(|error| error.to_string())?;
                    if digest == ComponentDigest::from_bytes([0; 32]) || digest.to_hex() != text {
                        return Err("kept predecessor retirement digest differs".into());
                    }
                }
                let adoption = linura_core::DisplayKeptAdoptionMaterial::decode(
                    fields
                        .next()
                        .ok_or("retirement review replacement is missing")?,
                )
                .map_err(|error| error.to_string())?;
                (
                    adoption.current().lock().clone(),
                    "request:v010:display-kept-predecessor-retirement:",
                )
            }
            NativeDisplayApprovalPurpose::AdoptKept => (
                linura_core::DisplayKeptAdoptionMaterial::decode(material)
                    .map_err(|e| e.to_string())?
                    .current()
                    .lock()
                    .clone(),
                "request:v010:display-kept-adoption:",
            ),
            NativeDisplayApprovalPurpose::ReleaseOrdinary => (
                linura_core::DisplayOrdinaryReleaseMaterial::decode(material)
                    .map_err(|e| e.to_string())?
                    .current_lock()
                    .clone(),
                "request:v010:display-ordinary-release:",
            ),
            NativeDisplayApprovalPurpose::Apply => (
                linura_core::DisplayLayoutMaterial::decode(material)
                    .map_err(|e| e.to_string())?
                    .lock()
                    .clone(),
                "request:v010:display-layout:",
            ),
            NativeDisplayApprovalPurpose::FinalizeOriginal => (
                linura_core::DisplayFinalizationMaterial::decode(material)
                    .map_err(|e| e.to_string())?
                    .current_lock()
                    .clone(),
                "request:v010:display-finalization:",
            ),
            NativeDisplayApprovalPurpose::RestoreOriginal => (
                linura_core::DisplayRestorationMaterial::decode(material)
                    .map_err(|e| e.to_string())?
                    .replacement()
                    .lock()
                    .clone(),
                "request:v010:display-restoration:",
            ),
            NativeDisplayApprovalPurpose::Keep | NativeDisplayApprovalPurpose::Revert => {
                return Err("display decisions require their original retained attempt".into());
            }
        };
        Self::bound(
            principal,
            request,
            plan,
            request_digest,
            observation_digest,
            review_digest,
            material,
            reason,
            budget,
            started_unix_ms,
            started_boot_ms,
            purpose,
            lock,
            prefix,
        )
    }

    fn check_material(
        purpose: NativeDisplayApprovalPurpose,
        material: &str,
        reason: &str,
        budget: Duration,
        started_unix_ms: u64,
        started_boot_ms: u64,
    ) -> Result<(), String> {
        let maximum = match purpose {
            NativeDisplayApprovalPurpose::SetBacklight
            | NativeDisplayApprovalPurpose::ReviewStorage => 640,
            NativeDisplayApprovalPurpose::AdoptKept => linura_core::MAX_DISPLAY_KEPT_ADOPTION_BYTES,
            NativeDisplayApprovalPurpose::RetireKeptPredecessor => {
                linura_core::MAX_DISPLAY_KEPT_ADOPTION_BYTES + 144
            }
            NativeDisplayApprovalPurpose::ReleaseOrdinary => {
                linura_core::MAX_DISPLAY_ORDINARY_RELEASE_BYTES
            }
            NativeDisplayApprovalPurpose::FinalizeOriginal => {
                linura_core::MAX_DISPLAY_FINALIZATION_BYTES
            }
            NativeDisplayApprovalPurpose::RestoreOriginal => {
                linura_core::MAX_DISPLAY_RESTORATION_BYTES
            }
            _ => linura_core::MAX_DISPLAY_INTENT_BYTES,
        };
        if material.len() > maximum
            || reason.is_empty()
            || reason.len() > 8192
            || reason.encode_utf16().count() > 2048
            || reason.chars().any(|c| c.is_control() && c != '\n')
            || budget.is_zero()
            || budget > Duration::from_secs(60)
            || !budget.subsec_nanos().is_multiple_of(1_000_000)
            || started_unix_ms == 0
            || started_boot_ms == 0
        {
            return Err("native display interaction material/window is unsupported".into());
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn bound(
        principal: PrincipalId,
        request: RequestId,
        plan: PlanId,
        request_digest: ComponentDigest,
        observation_digest: ComponentDigest,
        review_digest: ComponentDigest,
        material: &str,
        reason: &str,
        budget: Duration,
        started_unix_ms: u64,
        started_boot_ms: u64,
        purpose: NativeDisplayApprovalPurpose,
        lock: SessionLockId,
        prefix: &str,
    ) -> Result<Self, String> {
        let operation = request
            .as_str()
            .strip_prefix(prefix)
            .ok_or("native display approval has another operation purpose")?;
        if !approval_operation_slug(operation)
            || plan.as_str() != request.as_str()
            || principal.as_str() != format!("unix:uid:{}", lock.epoch().uid())
        {
            return Err("native display approval principal/plan/request mismatch".into());
        }
        let millis = u64::try_from(budget.as_millis())
            .map_err(|_| "native display interaction window overflow")?;
        Ok(Self {
            lock,
            purpose,
            principal,
            request,
            plan,
            request_digest,
            observation_digest,
            review_digest,
            material: material.into(),
            reason: reason.into(),
            deadline_unix_ms: started_unix_ms
                .checked_add(millis)
                .ok_or("native display interaction wall clock overflow")?,
            deadline_boot_ms: started_boot_ms
                .checked_add(millis)
                .ok_or("native display interaction boot clock overflow")?,
            last_unix_ms: AtomicU64::new(started_unix_ms),
            last_boot_ms: AtomicU64::new(started_boot_ms),
        })
    }

    #[must_use]
    pub fn lock(&self) -> &SessionLockId {
        &self.lock
    }

    #[must_use]
    pub fn request_id(&self) -> &RequestId {
        &self.request
    }

    /// Comparison with the native compositor conversation, not a credential.
    pub fn protected_scope_digest(&self) -> Result<ComponentDigest, String> {
        let (lock, principal, request, plan, request_digest, observation, review, purpose) =
            self.wire()?;
        let fields = [
            "linura.native.display-approval.v1".to_owned(),
            lock,
            principal,
            request,
            plan,
            request_digest,
            observation,
            review,
            purpose.to_string(),
            self.material.clone(),
            String::new(),
            self.deadline_unix_ms.to_string(),
            self.deadline_boot_ms.to_string(),
            self.reason.clone(),
        ];
        let mut hash = Sha256::new();
        for field in fields {
            hash.update((field.len() as u64).to_be_bytes());
            hash.update(field.as_bytes());
        }
        Ok(ComponentDigest::from_bytes(hash.finalize().into()))
    }

    /// Original dual-clock budget. Polling, a native reply or suspend cannot
    /// renew it. A detected rollback terminally exhausts this comparison scope.
    pub fn remaining(&self) -> Result<Duration, String> {
        self.remaining_at(unix_ms()?, boot_ms()?)
    }

    fn remaining_at(&self, unix: u64, boot: u64) -> Result<Duration, String> {
        let old_unix = self.last_unix_ms.fetch_max(unix, Ordering::SeqCst);
        let old_boot = self.last_boot_ms.fetch_max(boot, Ordering::SeqCst);
        if unix < old_unix || boot < old_boot {
            self.last_unix_ms.store(u64::MAX, Ordering::SeqCst);
            self.last_boot_ms.store(u64::MAX, Ordering::SeqCst);
            return Err("native display interaction clock rolled back".into());
        }
        self.deadline_unix_ms
            .checked_sub(unix)
            .zip(self.deadline_boot_ms.checked_sub(boot))
            .map(|(wall, monotonic)| wall.min(monotonic))
            .filter(|left| *left != 0)
            .map(Duration::from_millis)
            .ok_or_else(|| "native display interaction original deadline expired".into())
    }

    fn wire(&self) -> Result<ApprovalWire, String> {
        Ok((
            self.lock
                .resource_id()
                .map_err(|e| e.to_string())?
                .as_str()
                .into(),
            self.principal.as_str().into(),
            self.request.as_str().into(),
            self.plan.as_str().into(),
            format!("sha256:{}", self.request_digest.to_hex()),
            format!("sha256:{}", self.observation_digest.to_hex()),
            format!("sha256:{}", self.review_digest.to_hex()),
            self.purpose.wire(),
        ))
    }
}

/// Correlation for one conversation between the requesting Control connection
/// and the first fully attested unique owner. Every step rechecks that peer
/// and its supervised invocation. A peer replacement ends the conversation.
pub struct NativeDisplayApprovalBinding<'a> {
    channel: &'a NativeSessionChannel,
    request: &'a NativeDisplayApprovalRequest,
    owner: super::super::NativeOwnerIdentity,
}

impl std::fmt::Debug for NativeDisplayApprovalBinding<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NativeDisplayApprovalBinding")
            .finish_non_exhaustive()
    }
}

impl NativeSessionChannel {
    pub fn bind_display_approval<'a>(
        &'a self,
        request: &'a NativeDisplayApprovalRequest,
    ) -> Result<NativeDisplayApprovalBinding<'a>, String> {
        self.require_role(NativeSessionRole::Control)?;
        request.remaining()?;
        let started = Instant::now();
        let owner = self.discover(request.lock.epoch().uid(), started)?;
        let binding = NativeDisplayApprovalBinding {
            channel: self,
            request,
            owner,
        };
        binding.require_current(started)?;
        request.remaining()?;
        Ok(binding)
    }
}

impl NativeDisplayApprovalBinding<'_> {
    fn require_current(&self, started: Instant) -> Result<(), String> {
        if self.owner.invocation != *self.request.lock.security_owner_invocation()
            || current_boot()? != *self.request.lock.epoch().boot()
        {
            return Err("display approval native owner/boot was replaced".into());
        }
        self.channel.revalidate(&self.owner, started)
    }

    fn call(&self, method: &str) -> Result<bool, String> {
        self.channel.require_role(NativeSessionRole::Control)?;
        let request = self.request;
        // Cancellation is scoped comparison-only cleanup. It must remain
        // possible after expiry/clock rollback, without reaching a new scope.
        if method != "CancelDisplayApproval" {
            request.remaining()?;
        }
        let started = Instant::now();
        self.require_current(started)?;
        let reply = self.channel.call_with_budget(
            &self.owner.unique_name,
            ENDPOINT,
            INTERFACE,
            method,
            &(
                request.wire()?,
                request.material.as_str(),
                request.reason.as_str(),
                request.deadline_unix_ms,
                request.deadline_boot_ms,
            ),
            if method == "CancelDisplayApproval" {
                owner_reply_budget(started.elapsed())?
            } else {
                owner_reply_budget(started.elapsed())?.min(request.remaining()?)
            },
        )?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != self.owner.unique_name)
            || reply.body().signature().to_string() != "b"
        {
            return Err("display approval native reply identity/shape mismatch".into());
        }
        let (result,): (bool,) = reply
            .body()
            .deserialize()
            .map_err(|_| "display approval native result is malformed")?;
        self.require_current(started)?;
        if method != "CancelDisplayApproval" {
            request.remaining()?;
        }
        Ok(result)
    }

    pub fn arm(&self) -> Result<bool, String> {
        self.call("ArmDisplayApproval")
    }
    pub fn ready(&self) -> Result<bool, String> {
        self.call("DisplayApprovalReady")
    }
    pub fn consume(&self) -> Result<bool, String> {
        self.call("ConsumeDisplayApproval")
    }
    pub fn cancel(&self) -> Result<bool, String> {
        self.call("CancelDisplayApproval")
    }

    /// Same Control connection, official Polkit/PAM and original dual-clock
    /// interaction window. A positive reply still requires native consumption.
    pub fn authenticate(&self) -> Result<(), String> {
        let request = self.request;
        let budget = request.remaining()?;
        request.wire()?;
        self.channel.authenticate_native_scope(
            &request.lock,
            &request.request,
            request.purpose.authentication_action()?,
            "linura-s21-display",
            budget,
            Some(&self.owner),
        )?;
        request.remaining()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn value<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|e| unreachable!("{e:?}"))
    }
    fn fixture() -> NativeDisplayApprovalRequest {
        let topology = "display:topology:11111111-1111-4111-8111-111111111111:1000:c2:42:seat0:33333333-3333-4333-8333-333333333333:3";
        let material = format!(
            "LNDI:1;session:lock:11111111-1111-4111-8111-111111111111:1000:c2:42:22222222-2222-4222-8222-222222222222:1;LNDL:1;{topology};1:2:enabled:1920:1080:60000:1000:0:0:0:-;LNDL:1;{topology};1:2:enabled:1280:720:59940:1250:1:-100:20:-;"
        );
        value(NativeDisplayApprovalRequest::at(
            value(PrincipalId::new("unix:uid:1000")),
            value(RequestId::new("request:v010:display-layout:review")),
            value(PlanId::new("request:v010:display-layout:review")),
            ComponentDigest::from_bytes([0x11; 32]),
            ComponentDigest::from_bytes([0x22; 32]),
            ComponentDigest::from_bytes([0x33; 32]),
            &material,
            "Make text easier to read",
            Duration::from_millis(999),
            1,
            1,
            NativeDisplayApprovalPurpose::Apply,
        ))
    }
    #[test]
    fn storage_review_requires_original_unlocked_scope_and_exact_method() {
        use linura_core::BacklightDisplayScope;
        let source = fixture();
        let scope = BacklightDisplayScope {
            lock: source.lock.clone(),
            topology: value(DisplayTopologyId::new(
                source.lock.epoch().clone(),
                "seat0",
                value(CompositorInvocationId::new(
                    "33333333-3333-4333-8333-333333333333",
                )),
                3,
            )),
            security_epoch: 7,
            secure: false,
        };
        let selection = value(crate::StorageSelection::new(
            crate::StoragePolicyAction::Mount,
            "/org/freedesktop/UDisks2/drives/usb_A",
            Some("/org/freedesktop/UDisks2/block_devices/sda1"),
        ));
        let make = |scope: &BacklightDisplayScope, id: &str, generation| {
            NativeDisplayApprovalRequest::new_storage(
                source.principal.clone(),
                value(RequestId::new(id)),
                value(PlanId::new(id)),
                source.request_digest,
                source.observation_digest,
                source.review_digest,
                scope,
                StorageReviewTarget::Native(&selection),
                generation,
                "Read files",
                Duration::from_secs(60),
            )
        };
        let generation = ComponentDigest::from_bytes([0xaa; 32]);
        let admission = |id: &str, bus, port| {
            NativeDisplayApprovalRequest::new_storage(
                source.principal.clone(),
                value(RequestId::new(id)),
                value(PlanId::new(id)),
                source.request_digest,
                source.observation_digest,
                source.review_digest,
                &scope,
                StorageReviewTarget::Admission { bus, port },
                generation,
                "Inspect media",
                Duration::from_secs(60),
            )
        };
        let request = format!("request:v010:storage:{generation}");
        let mut probe = value(admission(&request, 2, 1));
        assert!(probe.material.starts_with("LNST-ADMIT:1\n"));
        assert!(probe.material.ends_with("\nprobe\n2\n1"));
        probe.deadline_boot_ms = 1000;
        probe.deadline_unix_ms = 1000;
        assert_eq!(
            value(probe.protected_scope_digest()).to_hex(),
            "845ef5ca525a15c4392d999b29ecf73f2f5e433c902089d6621daf2b2c980407"
        );
        for (bus, port) in [(0, 1), (1000, 1), (1, 0), (1, 32)] {
            assert!(admission(&request, bus, port).is_err());
        }
        assert!(admission("request:v010:storage:review", 2, 1).is_err());
        let mut same_port = value(make(&scope, &request, generation));
        same_port.deadline_boot_ms = 1000;
        same_port.deadline_unix_ms = 1000;
        assert_ne!(
            value(probe.protected_scope_digest()),
            value(same_port.protected_scope_digest())
        );
        let id = "request:v010:storage:review";
        let mut r = value(make(&scope, id, generation));
        assert_eq!(r.purpose.wire(), 17);
        assert_eq!(
            value(r.purpose.authentication_action()),
            "org.linura.authority.manage-removable-storage"
        );
        r.deadline_boot_ms = 1000;
        r.deadline_unix_ms = 1000;
        assert_eq!(
            value(r.protected_scope_digest()).to_hex(),
            "5e577d12c0f51d3eecb1b1dabb2f8358de13fad9129385ca835e13026d022f1b"
        );
        assert!(make(&scope, "request:v010:backlight:review", generation).is_err());
        assert!(make(&scope, id, ComponentDigest::from_bytes([0; 32])).is_err());
        assert!(
            make(
                &BacklightDisplayScope {
                    secure: true,
                    ..scope
                },
                id,
                generation
            )
            .is_err()
        );
    }

    #[test]
    fn backlight_review_is_typed_unlocked_and_distinct_from_layout_review() {
        use linura_core::{BacklightDeviceGeneration, BacklightDisplayScope, BacklightResourceId};
        let source = fixture();
        let scope = BacklightDisplayScope {
            lock: source.lock.clone(),
            topology: value(DisplayTopologyId::new(
                source.lock.epoch().clone(),
                "seat0",
                value(CompositorInvocationId::new(
                    "33333333-3333-4333-8333-333333333333",
                )),
                3,
            )),
            security_epoch: 7,
            secure: false,
        };
        let target = value(BacklightResourceId::new(
            source.lock.epoch().clone(),
            value(BacklightDeviceGeneration::new(
                "44444444-4444-4444-8444-444444444444",
            )),
        ));
        let make =
            |scope: &BacklightDisplayScope, request: &str, original, desired, minimum, maximum| {
                NativeDisplayApprovalRequest::new_backlight(
                    source.principal.clone(),
                    value(RequestId::new(request)),
                    value(PlanId::new(request)),
                    source.request_digest,
                    source.observation_digest,
                    source.review_digest,
                    scope,
                    &target,
                    original,
                    desired,
                    minimum,
                    maximum,
                    "Reduce glare",
                    Duration::from_secs(60),
                )
            };
        let request = "request:v010:backlight:review";
        let mut review = value(make(&scope, request, 70, 50, 10, 100));
        assert_eq!(review.purpose.wire(), 16);
        assert_eq!(
            value(review.purpose.authentication_action()),
            "org.linura.authority.set-backlight"
        );
        // Same immutable comparison vector as the native protected UI.
        review.deadline_boot_ms = 1000;
        review.deadline_unix_ms = 1000;
        assert_eq!(
            value(review.protected_scope_digest()).to_hex(),
            "def4fe6e86aeaa55ae49b7c8e420d0c493b3cd24f3f6e6561927b9137a636c52"
        );
        assert!(make(&scope, source.request.as_str(), 70, 50, 10, 100).is_err());
        for (original, desired, minimum, maximum) in [
            (70, 70, 10, 100),
            (9, 50, 10, 100),
            (70, 9, 10, 100),
            (70, 50, 0, 100),
            (70, 101, 10, 100),
        ] {
            assert!(make(&scope, request, original, desired, minimum, maximum).is_err());
        }
        let mut changed = scope.clone();
        changed.secure = true;
        assert!(make(&changed, request, 70, 50, 10, 100).is_err());
        changed.secure = false;
        changed.security_epoch = 0;
        assert!(make(&changed, request, 70, 50, 10, 100).is_err());
    }

    #[test]
    fn ordinary_release_requires_its_own_full_material_principal_purpose_and_window() {
        use linura_core::{
            DisplayLayoutMaterial, DisplayOrdinaryReleaseLineage, DisplayOrdinaryReleaseMaterial,
            DisplayOrdinaryReleaseOutcome,
        };
        let source = fixture();
        let original = value(DisplayLayoutMaterial::decode(&source.material));
        let lineage = DisplayOrdinaryReleaseLineage {
            original_request: source.request.clone(),
            original_dispatch: &"a".repeat(64),
            terminal_record: &"b".repeat(64),
            original_checkpoint: &"c".repeat(64),
            signed_binding: &"d".repeat(64),
            generation: 0,
            state_version: 9,
            current_source_guard: &"e".repeat(64),
        };
        let make = |purpose, text: &str, request: &str, principal: &str, budget| {
            NativeDisplayApprovalRequest::at(
                value(PrincipalId::new(principal)),
                value(RequestId::new(request)),
                value(PlanId::new(request)),
                source.request_digest,
                source.observation_digest,
                source.review_digest,
                text,
                "Finish the terminal display change",
                budget,
                100,
                200,
                purpose,
            )
        };
        let purpose = NativeDisplayApprovalPurpose::ReleaseOrdinary;
        let request = "request:v010:display-ordinary-release:review";
        assert_eq!(purpose.wire(), 13);
        assert_eq!(
            purpose.authentication_action(),
            Ok("org.linura.authority.release-ordinary-display")
        );
        let mut digests = BTreeSet::new();
        for outcome in [
            DisplayOrdinaryReleaseOutcome::Keep,
            DisplayOrdinaryReleaseOutcome::Revert,
            DisplayOrdinaryReleaseOutcome::Expired,
        ] {
            let text = value(DisplayOrdinaryReleaseMaterial::encode(
                &lineage,
                outcome,
                original.lock(),
                &source.material,
            ));
            let approval = value(make(
                purpose,
                &text,
                request,
                "unix:uid:1000",
                Duration::from_secs(60),
            ));
            assert_eq!(approval.material, text);
            assert_eq!(
                (approval.deadline_unix_ms, approval.deadline_boot_ms),
                (60_100, 60_200)
            );
            assert!(digests.insert(value(approval.protected_scope_digest()).to_hex()));
            // Neither earlier terminal review nor a restoration/finalization
            // namespace can be relabelled into fresh ordinary authority.
            for other in [
                NativeDisplayApprovalPurpose::Apply,
                NativeDisplayApprovalPurpose::Keep,
                NativeDisplayApprovalPurpose::Revert,
                NativeDisplayApprovalPurpose::RestoreOriginal,
                NativeDisplayApprovalPurpose::FinalizeOriginal,
            ] {
                assert!(
                    make(
                        other,
                        &text,
                        request,
                        "unix:uid:1000",
                        Duration::from_secs(1)
                    )
                    .is_err()
                );
            }
            for prefix in [
                "display-layout",
                "display-restoration",
                "display-finalization",
                "session-lock",
            ] {
                assert!(
                    make(
                        purpose,
                        &text,
                        &format!("request:v010:{prefix}:review"),
                        "unix:uid:1000",
                        Duration::from_secs(1)
                    )
                    .is_err()
                );
            }
            assert!(
                make(
                    purpose,
                    &text,
                    request,
                    "unix:uid:1001",
                    Duration::from_secs(1)
                )
                .is_err()
            );
            assert!(
                make(
                    purpose,
                    &text,
                    request,
                    "unix:uid:1000",
                    Duration::from_secs(61)
                )
                .is_err()
            );
            assert!(
                make(
                    purpose,
                    &source.material,
                    request,
                    "unix:uid:1000",
                    Duration::from_secs(1)
                )
                .is_err()
            );
            assert!(
                make(
                    purpose,
                    &format!("{text}0:;"),
                    request,
                    "unix:uid:1000",
                    Duration::from_secs(1)
                )
                .is_err()
            );
            assert_eq!(
                approval.remaining_at(101, 201),
                Ok(Duration::from_millis(59_999))
            );
            assert!(approval.remaining_at(102, 60_200).is_err());
            assert!(approval.remaining_at(103, 203).is_err()); // terminal; never renew on retry
        }
    }

    #[test]
    fn finalization_has_fresh_material_principal_purpose_and_clock_bounds() {
        let source = fixture();
        let material = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../linura-core/src/display_recovery/fixtures/original-finalization.txt"
        ))
        .trim_end();
        let make = |purpose, text: &str, request: &str, principal: &str, budget| {
            NativeDisplayApprovalRequest::at(
                value(PrincipalId::new(principal)),
                value(RequestId::new(request)),
                value(PlanId::new(request)),
                source.request_digest,
                source.observation_digest,
                source.review_digest,
                text,
                "Finish independently verified recovery",
                budget,
                100,
                200,
                purpose,
            )
        };
        let purpose = NativeDisplayApprovalPurpose::FinalizeOriginal;
        let request = "request:v010:display-finalization:review";
        let terminal = value(make(
            purpose,
            material,
            request,
            "unix:uid:1000",
            Duration::from_secs(60),
        ));
        assert_eq!(purpose.wire(), 12);
        assert_eq!(
            purpose.authentication_action(),
            Ok("org.linura.authority.finalize-original-display-restoration")
        );
        assert_eq!(terminal.material, material);
        assert_eq!(
            (terminal.deadline_unix_ms, terminal.deadline_boot_ms),
            (60_100, 60_200)
        );
        assert!(terminal.remaining_at(101, 60_200).is_err());
        assert!(terminal.remaining_at(101, 201).is_err()); // A failed clock/window is terminal.
        for other in [
            NativeDisplayApprovalPurpose::Apply,
            NativeDisplayApprovalPurpose::Keep,
            NativeDisplayApprovalPurpose::Revert,
            NativeDisplayApprovalPurpose::RestoreOriginal,
        ] {
            assert!(
                make(
                    other,
                    material,
                    request,
                    "unix:uid:1000",
                    Duration::from_secs(1)
                )
                .is_err()
            );
        }
        for bad_request in [
            "request:v010:display-layout:review",
            "request:v010:display-restoration:review",
            "request:v010:session-lock:review",
        ] {
            assert!(
                make(
                    purpose,
                    material,
                    bad_request,
                    "unix:uid:1000",
                    Duration::from_secs(1)
                )
                .is_err()
            );
        }
        assert!(
            make(
                purpose,
                &source.material,
                request,
                "unix:uid:1000",
                Duration::from_secs(1)
            )
            .is_err()
        );
        assert!(
            make(
                purpose,
                material,
                request,
                "unix:uid:1001",
                Duration::from_secs(1)
            )
            .is_err()
        );
        assert!(
            make(
                purpose,
                material,
                request,
                "unix:uid:1000",
                Duration::from_secs(61)
            )
            .is_err()
        );
        assert!(
            make(
                purpose,
                &"x".repeat(linura_core::MAX_DISPLAY_FINALIZATION_BYTES + 1),
                request,
                "unix:uid:1000",
                Duration::from_secs(1)
            )
            .is_err()
        );
    }

    #[test]
    fn fresh_original_restoration_cannot_enter_apply_or_reuse_its_window() {
        let source = fixture();
        let replacement = source
            .material
            .replace(
                "33333333-3333-4333-8333-333333333333",
                "44444444-4444-4444-8444-444444444444",
            )
            .replace(
                "1280:720:59940:1250:1:-100:20",
                "1920:1080:60000:1000:0:0:0",
            );
        let mut material = "LNRI:1;".to_owned();
        for field in [
            source.request.as_str(),
            &"a".repeat(64),
            &"b".repeat(64),
            &"c".repeat(64),
            &source.material,
            &replacement,
            "1:2:1:2;",
        ] {
            material.push_str(&format!("{}:{field};", field.len()));
        }
        let make = |purpose, text: &str, request: &str| {
            NativeDisplayApprovalRequest::at(
                source.principal.clone(),
                value(RequestId::new(request)),
                value(PlanId::new(request)),
                source.request_digest,
                source.observation_digest,
                source.review_digest,
                text,
                "Restore original settings",
                Duration::from_millis(999),
                1,
                1,
                purpose,
            )
        };
        let request = "request:v010:display-restoration:review";
        let recovery = value(make(
            NativeDisplayApprovalPurpose::RestoreOriginal,
            &material,
            request,
        ));
        assert_eq!(value(recovery.wire()).7, 11);
        assert_eq!(
            NativeDisplayApprovalPurpose::RestoreOriginal.authentication_action(),
            Ok("org.linura.authority.restore-original-display-layout")
        );
        assert_ne!(
            value(recovery.protected_scope_digest()),
            value(source.protected_scope_digest())
        );
        assert!(make(NativeDisplayApprovalPurpose::Apply, &material, request).is_err());
        assert!(
            make(
                NativeDisplayApprovalPurpose::RestoreOriginal,
                &source.material,
                request
            )
            .is_err()
        );
        assert!(
            make(
                NativeDisplayApprovalPurpose::RestoreOriginal,
                &material,
                source.request.as_str()
            )
            .is_err()
        );
        for purpose in [
            NativeDisplayApprovalPurpose::Keep,
            NativeDisplayApprovalPurpose::Revert,
        ] {
            assert!(make(purpose, &material, request).is_err());
        }
        assert_eq!(recovery.remaining_at(2, 2), Ok(Duration::from_millis(998)));
        assert!(recovery.remaining_at(3, 1000).is_err());
        assert!(recovery.remaining_at(4, 4).is_err());
    }
    #[test]
    fn original_deadline_includes_suspend_and_rollback_is_terminal() {
        let request = fixture();
        assert_eq!(request.remaining_at(2, 2), Ok(Duration::from_millis(998)));
        assert!(request.remaining_at(3, 1000).is_err());
        assert!(request.remaining_at(4, 4).is_err());
        assert!(request.remaining_at(5, 1001).is_err());
        let request = fixture();
        assert!(request.remaining_at(200, 200).is_ok());
        assert!(request.remaining_at(199, 201).is_err());
        assert!(request.remaining_at(201, 201).is_err());
    }
    #[test]
    fn wire_is_apply_only_and_retains_original_canonical_review() {
        let request = fixture();
        let wire = value(request.wire());
        assert_eq!(wire.7, 8);
        assert_eq!(wire.1, "unix:uid:1000");
        assert_eq!(wire.2, wire.3);
        assert_eq!(wire.6, format!("sha256:{}", "3".repeat(64)));
        assert_eq!(NativeDisplayApprovalPurpose::Keep.wire(), 9);
        assert_eq!(NativeDisplayApprovalPurpose::Revert.wire(), 10);
        assert_eq!(
            value(NativeDisplayApprovalPurpose::Apply.authentication_action()),
            "org.linura.authority.apply-display-layout"
        );
        assert!(
            NativeDisplayApprovalPurpose::Keep
                .authentication_action()
                .is_err()
        );
        assert!(
            NativeDisplayApprovalPurpose::Revert
                .authentication_action()
                .is_err()
        );
        let original = value(request.protected_scope_digest());
        assert_eq!(
            original.to_hex(),
            "1912667e4c6dda437542c3d34758044bdf6b575ce2aec12b6837e682bf92e907"
        );
        let mut changed = fixture();
        changed.review_digest = ComponentDigest::from_bytes([0x44; 32]);
        assert_ne!(value(changed.protected_scope_digest()), original);
        changed = fixture();
        changed.material = changed.material.replace(":-100:", ":-101:");
        assert_ne!(value(changed.protected_scope_digest()), original);
        changed = fixture();
        changed.deadline_unix_ms += 1;
        assert_ne!(value(changed.protected_scope_digest()), original);
        changed = fixture();
        changed.deadline_boot_ms += 1;
        assert_ne!(value(changed.protected_scope_digest()), original);
    }
    #[test]
    fn malformed_or_substituted_scope_and_unbounded_window_are_rejected() {
        let source = fixture();
        for (principal, request, plan, reason, budget) in [
            (
                "unix:uid:1001",
                "request:v010:display-layout:review",
                "request:v010:display-layout:review",
                "why",
                Duration::from_secs(1),
            ),
            (
                "unix:uid:1000",
                "request:v010:session-lock:review",
                "request:v010:session-lock:review",
                "why",
                Duration::from_secs(1),
            ),
            (
                "unix:uid:1000",
                "request:v010:display-layout:review",
                "request:v010:display-layout:other",
                "why",
                Duration::from_secs(1),
            ),
            (
                "unix:uid:1000",
                "request:v010:display-layout:review",
                "request:v010:display-layout:review",
                "",
                Duration::from_secs(1),
            ),
            (
                "unix:uid:1000",
                "request:v010:display-layout:review",
                "request:v010:display-layout:review",
                "why",
                Duration::ZERO,
            ),
            (
                "unix:uid:1000",
                "request:v010:display-layout:review",
                "request:v010:display-layout:review",
                "why",
                Duration::from_secs(61),
            ),
        ] {
            assert!(
                NativeDisplayApprovalRequest::at(
                    value(PrincipalId::new(principal)),
                    value(RequestId::new(request)),
                    value(PlanId::new(plan)),
                    source.request_digest,
                    source.observation_digest,
                    source.review_digest,
                    &source.material,
                    reason,
                    budget,
                    1,
                    1,
                    NativeDisplayApprovalPurpose::Apply,
                )
                .is_err()
            );
        }
    }

    #[test]
    fn kept_adoption_approval_is_bound_to_its_own_purpose_and_login() {
        let source = fixture();
        let material = include_str!(
            "../../../../linura-core/src/display_recovery/fixtures/kept-adoption-root.txt"
        )
        .trim_end_matches('\n');
        let request = "request:v010:display-kept-adoption:review";
        let make = |purpose, request, principal| {
            NativeDisplayApprovalRequest::at(
                value(PrincipalId::new(principal)),
                value(RequestId::new(request)),
                value(PlanId::new(request)),
                source.request_digest,
                source.observation_digest,
                source.review_digest,
                material,
                "Adopt the kept settings",
                Duration::from_secs(60),
                100,
                200,
                purpose,
            )
        };
        let purpose = NativeDisplayApprovalPurpose::AdoptKept;
        let authorized = value(make(purpose, request, "unix:uid:1000"));
        assert_eq!(value(authorized.wire()).7, 14);
        assert_eq!(
            purpose.authentication_action(),
            Ok("org.linura.authority.adopt-kept-display")
        );
        assert!(authorized.remaining_at(100, 60_200).is_err());
        assert!(make(purpose, request, "unix:uid:1001").is_err());
        assert!(
            make(
                purpose,
                "request:v010:display-layout:review",
                "unix:uid:1000"
            )
            .is_err()
        );
        assert!(
            make(
                NativeDisplayApprovalPurpose::Apply,
                request,
                "unix:uid:1000"
            )
            .is_err()
        );
        assert!(
            make(
                NativeDisplayApprovalPurpose::RestoreOriginal,
                request,
                "unix:uid:1000"
            )
            .is_err()
        );
    }
}
