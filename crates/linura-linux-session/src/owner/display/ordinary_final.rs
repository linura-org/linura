//! Original live Root/native final retirement after independent qualification.
//! Transport ACKs remain separate from independent physical qualification.
use super::ordinary_power::attest_display_peers;
use super::*;
use crate::{
    NativeDisplayOrdinaryCurrentPreparation, NativeDisplayOrdinaryFinalPreparation,
    NativeDisplayOrdinaryReleasedRecord, NativeDisplayOrdinaryRootPreparation,
};
use linura_core::DisplayOrdinaryReleaseScope;
use linura_observation::{DisplayOrdinaryCurrentFacts, DisplayOrdinaryRootRetirementFacts};
use linura_provider_sdk::ComponentDigest;
fn unavailable() -> String {
    "original final-retirement grant unavailable; no replay".into()
}
impl NativeSessionChannel {
    #[allow(clippy::too_many_arguments)]
    pub fn retire_ordinary_display_current(
        &self,
        root_facts: &DisplayOrdinaryRootRetirementFacts,
        frames: &DisplayOrdinaryCurrentFacts,
        preparation: ComponentDigest,
        qualified_record: ComponentDigest,
        expiry: u64,
    ) -> Result<(), String> {
        let scope = frames.scope();
        let key = scope.resource_id().map_err(|_| unavailable())?;
        let window = frames.window();
        let deadline = current_display_probe_deadline(window, expiry)?;
        let started = crate::bus::probe_started_before(deadline)?;
        self.require_role_started(NativeSessionRole::Control, started)?;
        let current = || {
            remaining_display_window(window, expiry, unix_ms()?, boot_ms()?)?;
            if Instant::now() >= deadline {
                return Err(unavailable());
            }
            Ok(())
        };
        current()?;
        if root_facts.current_grant().is_none()
            || frames.current_commit_digest().is_none()
            || frames.final_retirement_digest().is_some()
        {
            return Err(unavailable());
        }
        let boot = current_boot()?;
        if boot != *scope.topology().session().boot() {
            return Err(unavailable());
        }
        let (root, owner) = attest_display_peers(
            || self.trusted_service(NativeSessionRole::DisplayProtection, started),
            || self.discover(scope.topology().session().uid(), started),
        )?;
        let read_root = || {
            let reply = self.call(
                &root.sender,
                "/org/linura/DisplayProtection1",
                "org.linura.DisplayProtection1",
                "ReadOrdinaryRootPower",
                &(key.as_str(),),
                started,
            )?;
            if reply
                .header()
                .sender()
                .is_none_or(|sender| sender.as_str() != root.sender)
                || !crate::bus::has_output_signature(&reply, "ayayayb")
                || reply.body().len()
                    > crate::MAX_NATIVE_DISPLAY_ORDINARY_ROOT
                        + crate::MAX_NATIVE_DISPLAY_ORDINARY_CURRENT
                        + 384 * 1024
                        + 96
            {
                return Err(unavailable());
            }
            reply
                .body()
                .deserialize::<(Vec<u8>, Vec<u8>, Vec<u8>, bool)>()
                .map_err(|_| unavailable())
        };
        // Both reads are independent. Keep the original deadline and recheck
        // both peers after the reads and again across each effect boundary.
        let ((bytes, preimage, grant, retired), sample) = attest_display_peers(read_root, || {
            self.observe_current_frames_from_owner(scope, 1, &owner, &boot, started)
        })?;
        let root_parent = NativeDisplayOrdinaryRootPreparation::decode(&bytes)?;
        let parent = NativeDisplayOrdinaryCurrentPreparation::decode(&grant)?;
        let lineage = root_facts.current_grant().ok_or_else(unavailable)?;
        if !retired
            || parent.parent().canonical_bytes() != bytes
            || parent.record_digest().to_hex() != lineage.record
            || parent.preparation_digest().to_hex() != lineage.preparation
            || parent.committed_record_digest().to_hex() != lineage.committed_record
            || frames.current_commit_digest() != Some(lineage.record.as_str())
            || ComponentDigest::from_bytes(Sha256::digest(&bytes).into()).to_hex()
                != root_facts.lineage().record
            || root_parent.preparation_digest().to_hex() != root_facts.lineage().preparation
            || root_parent.verification_digest().to_hex() != root_facts.lineage().verification
            || NativeDisplayRecoveryCheckpoint::ordinary_original_facts(&preimage, scope)?
                .comparison()
                != root_facts.original()
        {
            return Err(unavailable());
        }
        let record = NativeDisplayOrdinaryFinalPreparation::new(
            &parent,
            preparation,
            qualified_record,
            frames,
            expiry,
        )?;
        let fresh = DisplayOrdinaryCurrentFacts::from_envelope(&sample, scope, unix_ms()?)
            .map_err(|_| unavailable())?;
        if !fresh.reconciles(frames) {
            return Err(unavailable());
        }
        let revalidate = || {
            current()?;
            let (after, ()) = attest_display_peers(
                || self.trusted_service(NativeSessionRole::DisplayProtection, started),
                || self.revalidate_observation(&owner, &boot, started),
            )?;
            if after != root {
                return Err(unavailable());
            }
            current()
        };
        let body = record.canonical_bytes();
        revalidate()?;
        let reply = self.call(
            &root.sender,
            "/org/linura/DisplayProtection1",
            "org.linura.DisplayProtection1",
            "ReserveOrdinaryFinalRetirement",
            &(&body,),
            started,
        )?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != root.sender)
            || reply.body().signature().to_string() != "b"
            || !reply
                .body()
                .deserialize::<bool>()
                .map_err(|_| unavailable())?
        {
            return Err(unavailable());
        }
        revalidate()?;
        let bound = parent.parent().parent().parent().parent().binding();
        let reply = self.call_with_budget(
            &owner.unique_name,
            ENDPOINT,
            INTERFACE,
            "RetireOrdinaryDisplayCurrent",
            &(
                (
                    root_facts.completion().lineage().material.as_str(),
                    bound.transaction_id.as_str(),
                    bound.effect_digest.to_hex(),
                    bound.dispatch_digest.to_hex(),
                    expiry,
                ),
                ComponentDigest::from_bytes(Sha256::digest(&body).into()).to_hex(),
                &body,
            ),
            owner_reply_budget(started.elapsed())?,
        )?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != owner.unique_name)
            || reply.body().signature().to_string() != "u"
            || reply
                .body()
                .deserialize::<u32>()
                .map_err(|_| unavailable())?
                != 11
        {
            return Err(unavailable());
        }
        revalidate()?;
        let reply = self.call(
            &root.sender,
            "/org/linura/DisplayProtection1",
            "org.linura.DisplayProtection1",
            "ReadOrdinaryFinalRetirement",
            &(key.as_str(),),
            started,
        )?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != root.sender)
            || !crate::bus::has_output_signature(&reply, "ayuay")
            || reply.body().len() > 2 * crate::MAX_NATIVE_DISPLAY_ORDINARY_FINAL + 1024
        {
            return Err(unavailable());
        }
        let (retained, phase, completed): (Vec<u8>, u32, Vec<u8>) =
            reply.body().deserialize().map_err(|_| unavailable())?;
        if retained != body || phase != 2 || !completed.is_empty() {
            return Err(unavailable());
        }
        revalidate()?;
        Ok(()) // Permission ACK; Control independently observes final native retirement.
    }

    /// Metadata completion only: this never recreates or invokes native authority.
    /// The caller supplies the immutable first post-effect proof and its clocks.
    pub fn complete_ordinary_display_released_current(
        &self,
        scope: &DisplayOrdinaryReleaseScope,
        final_record: ComponentDigest,
        verification: ComponentDigest,
        window: linura_observation::DisplayNativeHandoffWindow,
    ) -> Result<(), String> {
        self.require_role(NativeSessionRole::Control)?;
        let started = Instant::now();
        let boot = current_boot()?;
        if boot != *scope.topology().session().boot() {
            return Err(unavailable());
        }
        let root = self.trusted_service(NativeSessionRole::DisplayProtection, started)?;
        let key = scope.resource_id().map_err(|_| unavailable())?;
        let read = || {
            let reply = self.call(
                &root.sender,
                "/org/linura/DisplayProtection1",
                "org.linura.DisplayProtection1",
                "ReadOrdinaryFinalRetirement",
                &(key.as_str(),),
                started,
            )?;
            if reply
                .header()
                .sender()
                .is_none_or(|sender| sender.as_str() != root.sender)
                || !crate::bus::has_output_signature(&reply, "ayuay")
                || reply.body().len() > 2 * crate::MAX_NATIVE_DISPLAY_ORDINARY_FINAL + 1024
            {
                return Err(unavailable());
            }
            reply
                .body()
                .deserialize::<(Vec<u8>, u32, Vec<u8>)>()
                .map_err(|_| unavailable())
        };
        let (bytes, phase, completed) = read()?;
        let parent = NativeDisplayOrdinaryFinalPreparation::decode(&bytes)?;
        if parent.frames().scope() != scope
            || ComponentDigest::from_bytes(Sha256::digest(&bytes).into()) != final_record
            || !matches!(phase, 2 | 3)
        {
            return Err(unavailable());
        }
        let record = NativeDisplayOrdinaryReleasedRecord::new(&parent, verification, window)?;
        let body = record.canonical_bytes();
        if phase == 2 {
            if !completed.is_empty() {
                return Err(unavailable());
            }
            let reply = self.call(
                &root.sender,
                "/org/linura/DisplayProtection1",
                "org.linura.DisplayProtection1",
                "CompleteOrdinaryReleasedCurrent",
                &(&body,),
                started,
            )?;
            if reply
                .header()
                .sender()
                .is_none_or(|sender| sender.as_str() != root.sender)
                || reply.body().signature().to_string() != "b"
                || !reply
                    .body()
                    .deserialize::<bool>()
                    .map_err(|_| unavailable())?
            {
                return Err(unavailable());
            }
        } else if completed != body {
            return Err(unavailable());
        }
        let (after, phase, completed) = read()?;
        if after != bytes
            || phase != 3
            || completed != body
            || current_boot()? != boot
            || self.trusted_service(NativeSessionRole::DisplayProtection, started)? != root
        {
            return Err(unavailable());
        }
        Ok(())
    }
}
