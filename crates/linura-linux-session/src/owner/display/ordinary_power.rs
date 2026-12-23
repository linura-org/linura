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

pub(super) fn stage(name: &'static str) {
    let _ = writeln!(io::stderr(), "linura-s21-display: {name}");
}

pub(super) fn attest_display_peers<R: Send, O>(
    root: impl FnOnce() -> Result<R, String> + Send,
    owner: impl FnOnce() -> Result<O, String>,
) -> Result<(R, O), String> {
    std::thread::scope(|probes| {
        let root = std::thread::Builder::new()
            .spawn_scoped(probes, root)
            .map_err(|_| unavailable())?;
        let owner = owner();
        Ok((root.join().map_err(|_| unavailable())??, owner?))
    })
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
        stage("control-ordinary-power-entered");
        let scope = frames.scope();
        let key = scope.resource_id().map_err(|_| unavailable())?;
        let window = frames.window();
        let current = || {
            let wall = unix_ms()?;
            let boot = boot_ms()?;
            if wall < window.observed_unix_ms || boot < window.observed_boot_ms {
                stage("control-ordinary-power-clock-regressed");
                return Err(unavailable());
            }
            if wall >= expires_at_unix_ms {
                stage("control-ordinary-power-preparation-expired");
                return Err(unavailable());
            }
            if wall >= window.deadline_unix_ms || boot >= window.deadline_boot_ms {
                stage("control-ordinary-power-producer-expired");
                return Err(unavailable());
            }
            Ok(())
        };
        current()?;
        let deadline = current_display_probe_deadline(window, expires_at_unix_ms)?;
        let started = crate::bus::probe_started_before(deadline)?;
        self.require_role_started(NativeSessionRole::Control, started)?;
        let boot = current_boot()?;
        // The Root parent and native frames are independent, read-only
        // observations. Each uses its own attested peer, the same deadline
        // and a fresh sample. The Root identity is rechecked after both.
        let ((root, parent, phase), (owner, sample)) = attest_display_peers(
            || {
                let root = self.trusted_service(NativeSessionRole::DisplayProtection, started)?;
                let (parent, phase, _) =
                    self.read_ordinary_display_completion(&root, &key, false, started)?;
                Ok((root, parent, phase))
            },
            || {
                let owner = self.discover(scope.topology().session().uid(), started)?;
                stage("control-ordinary-power-current-read");
                let sample = self
                    .observe_current_frames_from_owner(scope, 1, &owner, &boot, started)
                    .inspect_err(|_| {
                        stage(if Instant::now() >= deadline {
                            "control-ordinary-power-current-deadline"
                        } else {
                            "control-ordinary-power-current-refused"
                        });
                    })?;
                Ok((owner, sample))
            },
        )?;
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
        current()?;
        let fresh = DisplayOrdinaryCurrentFacts::from_envelope(&sample, scope, unix_ms()?)
            .map_err(|_| unavailable())?;
        if !fresh.reconciles(frames) {
            return Err(unavailable());
        }
        stage("control-ordinary-power-current-verified");
        current()?;
        if self.trusted_service(NativeSessionRole::DisplayProtection, started)? != root {
            stage("control-ordinary-power-root-replaced");
            return Err(unavailable());
        }
        let bytes = record.canonical_bytes();
        current()?;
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
        // Start both after the durable reservation. Revalidate each endpoint
        // without serializing their independent supervisor queries, then
        // check the original deadline again at the actual send boundary.
        current()?;
        let (root_after, ()) = attest_display_peers(
            || self.trusted_service(NativeSessionRole::DisplayProtection, started),
            || self.revalidate_observation(&owner, &boot, started),
        )?;
        if root_after != root {
            return Err(unavailable());
        }
        current()?;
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
        let ((retained, phase, root_after), ()) = attest_display_peers(
            || {
                let (retained, phase) = read(
                    "ReadOrdinaryPowerRetirement",
                    crate::MAX_NATIVE_DISPLAY_ORDINARY_POWER,
                )?;
                let root_after =
                    self.trusted_service(NativeSessionRole::DisplayProtection, started)?;
                Ok((retained, phase, root_after))
            },
            || self.revalidate_observation(&owner, &boot, started),
        )?;
        if phase != 2 || retained != bytes || root_after != root {
            return Err(unavailable());
        }
        current()?;
        stage("control-ordinary-power-root-readback");
        Ok(()) // Grant ACK only. Control independently observes the actual effect.
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, time::Duration};

    #[test]
    fn both_live_peer_attestations_overlap_and_must_succeed() {
        let (root_entered, wait_for_root) = mpsc::channel();
        let (owner_entered, wait_for_owner) = mpsc::channel();
        let result = attest_display_peers(
            move || {
                root_entered.send(()).map_err(|_| unavailable())?;
                wait_for_owner
                    .recv_timeout(Duration::from_secs(2))
                    .map_err(|_| unavailable())?;
                Ok("root")
            },
            || {
                wait_for_root
                    .recv_timeout(Duration::from_secs(2))
                    .map_err(|_| unavailable())?;
                owner_entered.send(()).map_err(|_| unavailable())?;
                Ok("owner")
            },
        );
        assert_eq!(result, Ok(("root", "owner")));
        assert_eq!(
            attest_display_peers(|| Err::<(), _>("root replaced".into()), || Ok(())),
            Err("root replaced".into())
        );
        assert_eq!(
            attest_display_peers(|| Ok(()), || Err::<(), _>("owner replaced".into())),
            Err("owner replaced".into())
        );
    }
}
