//! One separately prepared native-power effect on the original completion
//! lifetime. Every transport identity and both producer clocks remain bound;
//! an acknowledgement proves neither a physical postcondition nor completion.
use super::*;
use crate::{NativeDisplayOrdinaryCompletionPreparation, NativeDisplayOrdinaryPowerPreparation};
use linura_observation::{DisplayOrdinaryCompletionFacts, DisplayOrdinaryCurrentFacts};
use linura_provider_sdk::ComponentDigest;
use std::io::{self, Write};

fn unavailable() -> String {
    "ordinary native power retirement unavailable; no replay".into()
}

fn stage(name: &'static str) {
    let _ = writeln!(io::stderr(), "linura-s21-display: {name}");
}

impl NativeSessionChannel {
    pub fn retire_ordinary_display_native_power(
        &self,
        root_facts: &DisplayOrdinaryCompletionFacts,
        frames: &DisplayOrdinaryCurrentFacts,
        preparation: ComponentDigest,
        checkpoint: ComponentDigest,
        expires_at_unix_ms: u64,
    ) -> Result<(), String> {
        self.require_role(NativeSessionRole::Control)?;
        stage("control-ordinary-power-entered");
        let scope = frames.scope();
        let key = scope.resource_id().map_err(|_| unavailable())?;
        let window = frames.window();
        let current = || {
            let wall = unix_ms()?;
            let boot = boot_ms()?;
            if wall < window.observed_unix_ms
                || wall >= expires_at_unix_ms
                || wall >= window.deadline_unix_ms
                || boot < window.observed_boot_ms
                || boot >= window.deadline_boot_ms
            {
                return Err(unavailable());
            }
            Ok(())
        };
        current()?;
        let started = Instant::now();
        let root = self.trusted_service(NativeSessionRole::DisplayProtection, started)?;
        let boot = current_boot()?;
        let owner = self.discover(scope.topology().session().uid(), started)?;
        stage("control-ordinary-power-peers-attested");
        let read = |method: &str, limit: usize| -> Result<(Vec<u8>, u32), String> {
            let reply = self.call(
                &root.sender,
                "/org/linura/DisplayProtection1",
                "org.linura.DisplayProtection1",
                method,
                &(key.as_str(),),
                started,
            )?;
            if reply
                .header()
                .sender()
                .is_none_or(|sender| sender.as_str() != root.sender)
                || !crate::bus::has_output_signature(&reply, "ayu")
                || reply.body().len() > limit + 32
            {
                return Err(unavailable());
            }
            reply.body().deserialize().map_err(|_| unavailable())
        };
        let (parent, phase) = read(
            "ReadOrdinaryCompletion",
            crate::MAX_NATIVE_DISPLAY_ORDINARY_COMPLETION,
        )?;
        let parent = NativeDisplayOrdinaryCompletionPreparation::decode(&parent)?;
        if phase != 2
            || parent.parent().window() != root_facts.producer()
            || parent.frames() != root_facts.first()
            || parent.parent().material() != root_facts.lineage().material
            || ComponentDigest::from_bytes(Sha256::digest(parent.canonical_bytes()).into()).to_hex()
                != root_facts.lineage().record
            || parent.preparation().to_hex() != root_facts.lineage().preparation
            || parent.verification().to_hex() != root_facts.lineage().verification
        {
            return Err(unavailable());
        }
        stage("control-ordinary-power-parent-verified");
        let record = NativeDisplayOrdinaryPowerPreparation::new(
            &parent,
            preparation,
            checkpoint,
            frames,
            expires_at_unix_ms,
        )?;
        stage("control-ordinary-power-record-prepared");
        let sample = self.observe_ordinary_display_current(scope, 1)?;
        let fresh = DisplayOrdinaryCurrentFacts::from_envelope(&sample, scope, unix_ms()?)
            .map_err(|_| unavailable())?;
        if !fresh.reconciles(frames) {
            return Err(unavailable());
        }
        stage("control-ordinary-power-current-verified");
        self.revalidate_observation(&owner, &boot, started)?;
        current()?;
        if self.trusted_service(NativeSessionRole::DisplayProtection, started)? != root {
            return Err(unavailable());
        }
        let bytes = record.canonical_bytes();
        // No retry after this reservation, including an absent reply.
        stage("control-ordinary-power-root-reserving");
        let reply = self.call(
            &root.sender,
            "/org/linura/DisplayProtection1",
            "org.linura.DisplayProtection1",
            "ReserveOrdinaryPowerRetirement",
            &(&bytes,),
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
        stage("control-ordinary-power-root-reserved");
        self.revalidate_observation(&owner, &boot, started)?;
        current()?;
        if self.trusted_service(NativeSessionRole::DisplayProtection, started)? != root {
            return Err(unavailable());
        }
        let bound = parent.parent().binding();
        stage("control-ordinary-power-owner-call");
        let reply = self.call_with_budget(
            &owner.unique_name,
            ENDPOINT,
            INTERFACE,
            "RetireOrdinaryDisplayPower",
            &(
                (
                    root_facts.lineage().material.as_str(),
                    bound.transaction_id.as_str(),
                    bound.effect_digest.to_hex(),
                    bound.dispatch_digest.to_hex(),
                    expires_at_unix_ms,
                ),
                ComponentDigest::from_bytes(Sha256::digest(&bytes).into()).to_hex(),
                &bytes,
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
                != 9
        {
            return Err(unavailable());
        }
        stage("control-ordinary-power-owner-replied");
        self.revalidate_observation(&owner, &boot, started)?;
        let (retained, phase) = read(
            "ReadOrdinaryPowerRetirement",
            crate::MAX_NATIVE_DISPLAY_ORDINARY_POWER,
        )?;
        if phase != 2
            || retained != bytes
            || self.trusted_service(NativeSessionRole::DisplayProtection, started)? != root
        {
            return Err(unavailable());
        }
        current()?;
        stage("control-ordinary-power-root-readback");
        Ok(()) // Grant ACK only. Control independently observes the actual effect.
    }
}
