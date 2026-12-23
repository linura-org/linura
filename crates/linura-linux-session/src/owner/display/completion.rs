//! One Control-prepared transfer of the original Root lifetime. No retries,
//! privileged executor handle or physical-completion inference. The native
//! recipient alone performs the narrowly scoped same-invocation handoff; this
//! acknowledgement cannot retire power or commit terminal state.
use super::ordinary_power::{attest_display_peers, stage};
use super::*;
use crate::{
    NativeDisplayCompletionPreparation, NativeDisplayFinalizationReservation,
    NativeDisplayRestorationReservation, NativeDisplayRetirementPreparation,
};
use linura_observation::DisplayNativeHandoffFacts;
use linura_provider_sdk::ComponentDigest;

fn unavailable() -> String {
    "original completion transfer unavailable; no replay".into()
}

impl NativeSessionChannel {
    #[allow(clippy::too_many_arguments)]
    pub fn transfer_original_display_completion(
        &self,
        material: &str,
        terminal_transaction: &str,
        terminal_dispatch: &str,
        control_version: u64,
        control_binding: ComponentDigest,
        retirement_observation: ComponentDigest,
        preparation_digest: ComponentDigest,
        verification_digest: ComponentDigest,
        frames: &DisplayNativeHandoffFacts,
        expires_at_unix_ms: u64,
    ) -> Result<(), String> {
        let window = frames.window();
        let deadline = current_display_probe_deadline(window, expires_at_unix_ms)?;
        let started = crate::bus::probe_started_before(deadline)?;
        self.require_role_started(NativeSessionRole::Control, started)?;
        let intended = linura_core::DisplayFinalizationMaterial::decode(material)
            .map_err(|_| unavailable())?;
        let scope = intended.recovery_scope().map_err(|_| unavailable())?;
        let key = scope.resource_id().map_err(|_| unavailable())?;
        let binding = control_binding;
        let observation = retirement_observation;
        let preparation = preparation_digest;
        let verification = verification_digest;
        let current = || {
            let remaining =
                remaining_display_window(window, expires_at_unix_ms, unix_ms()?, boot_ms()?)
                    .map_err(|_| unavailable())?;
            deadline
                .checked_duration_since(Instant::now())
                .filter(|budget| !budget.is_zero())
                .map(|budget| budget.min(remaining))
                .ok_or_else(unavailable)
        };
        current()?;
        let boot = current_boot()?;
        let (root, owner) = attest_display_peers(
            || self.trusted_service(NativeSessionRole::DisplayProtection, started),
            || self.discover(scope.replacement().session().uid(), started),
        )?;
        stage("control-original-transfer-sources");
        // The Control preparation already binds the verified first frames
        // and terminal parent. Independently re-read both before the only
        // grant request. The caller retains its decision peer and the worker
        // uses the same absolute deadline for the authenticated Root read.
        let (reply, sample) = attest_display_peers(
            || {
                self.call(
                    &root.sender,
                    "/org/linura/DisplayProtection1",
                    "org.linura.DisplayProtection1",
                    "ReadFinalization",
                    &(key.as_str(),),
                    started,
                )
            },
            || self.observe_native_display_handoff_before(&scope, 1, deadline),
        )?;
        stage("control-original-transfer-sampled");
        current()?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != root.sender)
            || !crate::bus::has_output_signature(&reply, "ayuay")
            || reply.body().len()
                > crate::MAX_NATIVE_DISPLAY_RESTORATION_RESERVATION
                    + crate::MAX_NATIVE_DISPLAY_FINALIZATION_RESERVATION
                    + 64
        {
            return Err(unavailable());
        }
        let (restoration, phase, native): (Vec<u8>, u32, Vec<u8>) =
            reply.body().deserialize().map_err(|_| unavailable())?;
        let restoration = NativeDisplayRestorationReservation::decode(&restoration)?;
        let terminal = NativeDisplayFinalizationReservation::decode(&native)?;
        terminal.validate_restoration(&restoration)?;
        if phase != 6
            || terminal.material() != material
            || terminal.binding().transaction_id != terminal_transaction
            || terminal.binding().dispatch_digest.to_hex() != terminal_dispatch
        {
            return Err(unavailable());
        }
        let parent = NativeDisplayRetirementPreparation::new(
            &terminal,
            control_version,
            binding,
            observation,
        )?;
        let record = NativeDisplayCompletionPreparation::new(
            &parent,
            preparation,
            verification,
            frames,
            expires_at_unix_ms,
        )?;
        record.validate_restoration(&restoration)?;
        let bytes = record.canonical_bytes();
        let fingerprint = ComponentDigest::from_bytes(Sha256::digest(&bytes).into());
        let fresh = DisplayNativeHandoffFacts::from_envelope(&sample, &scope, unix_ms()?)
            .map_err(|_| unavailable())?;
        if fresh.lineage() != frames.lineage()
            || fresh.outputs() != frames.outputs()
            || fresh.window().deadline_unix_ms != window.deadline_unix_ms
            || fresh.window().deadline_boot_ms != window.deadline_boot_ms
            || fresh.window().observed_unix_ms < window.observed_unix_ms
            || fresh.window().observed_boot_ms < window.observed_boot_ms
        {
            return Err(unavailable());
        }
        let (root_after, ()) = attest_display_peers(
            || self.trusted_service(NativeSessionRole::DisplayProtection, started),
            || self.revalidate_observation(&owner, &boot, started),
        )?;
        if root_after != root {
            return Err(unavailable());
        }
        // Irreversible from here: an error never repeats this call or sends
        // the same lifetime to a replacement owner/Root process.
        stage("control-original-transfer-reserve");
        current()?;
        let reply = self.call(
            &root.sender,
            "/org/linura/DisplayProtection1",
            "org.linura.DisplayProtection1",
            "ReserveCompletionGrant",
            &(&bytes,),
            started,
        )?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != root.sender)
            || reply.body().signature().to_string() != "h"
        {
            return Err(unavailable());
        }
        let (descriptor,): (zbus::zvariant::OwnedFd,) =
            reply.body().deserialize().map_err(|_| unavailable())?;
        let descriptor: std::os::fd::OwnedFd = descriptor.into();
        let peer = rustix::net::sockopt::socket_peercred(&descriptor).map_err(|_| unavailable())?;
        if peer.uid.as_raw() != 0
            || peer.gid.as_raw() != 0
            || peer.pid.as_raw_nonzero().get() as u32 != root.pid
        {
            return Err(unavailable());
        }
        stage("control-original-transfer-granted");
        let (root_after, ()) = attest_display_peers(
            || self.trusted_service(NativeSessionRole::DisplayProtection, started),
            || self.revalidate_observation(&owner, &boot, started),
        )?;
        if root_after != root {
            return Err(unavailable());
        }
        stage("control-original-transfer-owner");
        let descriptor = zbus::zvariant::OwnedFd::from(descriptor);
        let bound = terminal.binding();
        stage("control-original-transfer-dispatch");
        let reply = self
            .call_with_budget(
                &owner.unique_name,
                ENDPOINT,
                INTERFACE,
                "TransferOriginalDisplayCompletion",
                &(
                    (
                        material,
                        bound.transaction_id.as_str(),
                        bound.effect_digest.to_hex(),
                        bound.dispatch_digest.to_hex(),
                        expires_at_unix_ms,
                    ),
                    fingerprint.to_hex(),
                    descriptor,
                ),
                current()
                    .and_then(|remaining| {
                        owner_reply_budget(started.elapsed()).map(|budget| remaining.min(budget))
                    })
                    .inspect_err(|_| stage("control-original-transfer-expired"))?,
            )
            .inspect_err(|_| {
                stage(if current().is_ok() {
                    "control-original-transfer-call-failed"
                } else {
                    "control-original-transfer-expired"
                });
            })?;
        stage("control-original-transfer-replied");
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != owner.unique_name)
            || reply.body().signature().to_string() != "u"
        {
            stage("control-original-transfer-invalid");
            return Err(unavailable());
        }
        let (phase,): (u32,) = reply.body().deserialize().map_err(|_| {
            stage("control-original-transfer-invalid");
            unavailable()
        })?;
        if phase != 8 {
            stage("control-original-transfer-invalid");
            return Err(unavailable());
        }
        stage("control-original-transfer-ack");
        self.revalidate_observation(&owner, &boot, started)?;
        current()?;
        let reply = self.call(
            &root.sender,
            "/org/linura/DisplayProtection1",
            "org.linura.DisplayProtection1",
            "ReadCompletion",
            &(key.as_str(),),
            started,
        )?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != root.sender)
            || !crate::bus::has_output_signature(&reply, "ayu")
            || reply.body().len() > crate::MAX_NATIVE_DISPLAY_COMPLETION_PREPARATION + 32
        {
            return Err(unavailable());
        }
        let (retained, phase): (Vec<u8>, u32) =
            reply.body().deserialize().map_err(|_| unavailable())?;
        if phase != 2
            || retained != bytes
            || self.trusted_service(NativeSessionRole::DisplayProtection, started)? != root
        {
            return Err(unavailable());
        }
        // Measure only after the independent Root readback and peer recheck.
        // The performance target has no bearing on the admission decision.
        let remaining = current()?;
        stage(if remaining >= std::time::Duration::from_millis(200) {
            "control-original-transfer-margin-200"
        } else {
            "control-original-transfer-margin-low"
        });
        Ok(()) // ACK/readback only; Control still needs independent completion.
    }
}
