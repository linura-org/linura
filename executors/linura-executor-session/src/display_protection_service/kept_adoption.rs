//! Root's exclusive replacement-adoption reservation and compositor socket.
//! Durable history only excludes a second attempt. This witness is live only
//! in the Root invocation that actually held the replacement startup lease.
use super::super::display_checkpoint::{
    finish_kept_adoption, validate_finished_kept_adoption, validate_kept_adoption,
};
use super::super::display_native_release_grant::ChannelState;
use super::*;
use linura_linux_session::{NativeDisplayKernelWitness, NativeDisplayPowerFence};
use sha2::Sha256;

mod retirement;
pub(super) use retirement::KeptRetirementArm;

pub(super) struct Witness {
    record: Arc<NativeKeptAdoptionCheckpoint>,
    grant: Arc<ChannelState>,
    digest: ComponentDigest,
    protection: ProtectionLock<LiveProtection>,
    completion: ProtectionLock<Completion>,
    retirement: ProtectionLock<retirement::RetirementState>,
}

enum Completion {
    Unarmed,
    Armed {
        control_sender: String,
        wall_ms: u64,
        boot_ms: u64,
    },
    Spent,
    Finished,
}

struct LiveProtection {
    kernel: NativeDisplayKernelWitness,
    power: NativeDisplayPowerFence,
    valid: bool,
}

impl Witness {
    fn verify(&self, channel: &NativeSessionChannel, budget: Duration) -> Result<(), String> {
        super::super::protection_lock::acquire(&self.protection, budget)
            .map_err(str::to_owned)?
            .verify(channel)
    }

    fn finish(&self, protection: &NativeProtection) -> zbus::fdo::Result<()> {
        let mut state = super::super::protection_lock::acquire(&self.completion, ORIGINAL_PROBE)
            .map_err(|_| unavailable())?;
        if !matches!(*state, Completion::Armed { .. }) {
            return Err(unavailable());
        }
        let Completion::Armed {
            control_sender,
            wall_ms,
            boot_ms: deadline_boot,
        } = std::mem::replace(&mut *state, Completion::Spent)
        else {
            return Err(unavailable());
        };
        let current = || -> zbus::fdo::Result<()> {
            protection.admit_control(&control_sender)?;
            if !self.grant.held() || unix_ms()? >= wall_ms || boot_ms()? >= deadline_boot {
                return Err(unavailable());
            }
            Ok(())
        };
        current()?;
        finish_kept_adoption(&self.record).map_err(|_| unavailable())?;
        current()?;
        *state = Completion::Finished;
        Ok(())
    }
}

impl LiveProtection {
    fn verify(&mut self, channel: &NativeSessionChannel) -> Result<(), String> {
        if !self.valid {
            return Err("replacement adoption witness was lost".into());
        }
        let result = self
            .kernel
            .verify()
            .and_then(|()| channel.verify_display_recovery_power_fence(&mut self.power))
            .and_then(|()| self.kernel.verify());
        if result.is_err() {
            self.valid = false;
        }
        result
    }
}

fn startup_for<'a>(
    startups: &'a [StartupLease],
    record: &NativeKeptAdoptionCheckpoint,
) -> zbus::fdo::Result<&'a StartupLease> {
    let mut candidates = startups.iter().filter(|lease| {
        lease
            .peer
            .matches_preimage(record.topology(), record.integration())
    });
    let lease = candidates.next().ok_or_else(unavailable)?;
    if candidates.next().is_some() || lease.ordinary {
        return Err(unavailable());
    }
    lease.live().map_err(|_| unavailable())?;
    Ok(lease)
}

fn require_window(record: &NativeKeptAdoptionCheckpoint) -> zbus::fdo::Result<()> {
    valid_dispatch_window(
        record.deadline_unix_ms(),
        record.sampled_boot_ms(),
        unix_ms()?,
        boot_ms()?,
    )
}

fn remaining(started: Instant) -> zbus::fdo::Result<Duration> {
    ORIGINAL_PROBE
        .checked_sub(started.elapsed())
        .filter(|budget| !budget.is_zero())
        .ok_or_else(unavailable)
}

impl NativeProtection {
    fn retained_kept_adoption_witness(
        &self,
        dispatch: ComponentDigest,
        started: Instant,
    ) -> zbus::fdo::Result<Arc<Witness>> {
        let key = dispatch.to_hex();
        let admission =
            super::super::protection_lock::acquire(&self.admission, remaining(started)?)
                .map_err(|_| unavailable())?;
        let witness = admission.kept_adoptions.get(&key).ok_or_else(unavailable)?;
        if !witness.grant.held() || witness.record.binding().dispatch_digest != dispatch {
            return Err(unavailable());
        }
        startup_for(&admission.startups, &witness.record)?;
        Ok(witness.clone())
    }

    fn kept_adoption_witness(
        &self,
        dispatch: ComponentDigest,
        started: Instant,
    ) -> zbus::fdo::Result<Arc<Witness>> {
        let witness = self.retained_kept_adoption_witness(dispatch, started)?;
        // Slow file/logind checks do not hold global startup admission or
        // prevent the independent native reader checking its retained peer.
        validate_kept_adoption(&witness.record, true).map_err(|_| unavailable())?;
        witness
            .verify(&self.channel, remaining(started)?)
            .map_err(|_| unavailable())?;
        self.check_kept_adoption_witness(&dispatch.to_hex(), &witness, started)?;
        if !witness.grant.held() {
            return Err(unavailable());
        }
        Ok(witness)
    }

    pub(super) fn observe_kept_adoption_spend(
        &self,
        sender: &str,
        dispatch: ComponentDigest,
    ) -> zbus::fdo::Result<(String, bool)> {
        let started = Instant::now();
        self.admit_control(sender)?;
        let witness = self.kept_adoption_witness(dispatch, started)?;
        let finished = {
            let state =
                super::super::protection_lock::acquire(&witness.completion, remaining(started)?)
                    .map_err(|_| unavailable())?;
            match *state {
                Completion::Unarmed | Completion::Armed { .. } => false,
                Completion::Spent => return Err(unavailable()),
                Completion::Finished => true,
            }
        };
        if finished {
            validate_finished_kept_adoption(&witness.record).map_err(|_| unavailable())?;
        }
        self.admit_control(sender)?;
        self.check_kept_adoption_witness(&dispatch.to_hex(), &witness, started)?;
        if !witness.grant.held() {
            return Err(unavailable());
        }
        Ok((witness.digest.to_hex(), finished))
    }

    pub(super) fn arm_kept_adoption_completion(
        &self,
        sender: &str,
        dispatch: ComponentDigest,
        reservation: ComponentDigest,
        expires_at_unix_ms: u64,
        expires_at_boot_ms: u64,
    ) -> zbus::fdo::Result<bool> {
        let started = Instant::now();
        self.admit_control(sender)?;
        let witness = self.kept_adoption_witness(dispatch, started)?;
        if witness.digest != reservation || expires_at_unix_ms > witness.record.deadline_unix_ms() {
            return Err(unavailable());
        }
        self.admit_control(sender)?;
        self.check_kept_adoption_witness(&dispatch.to_hex(), &witness, started)?;
        let mut state =
            super::super::protection_lock::acquire(&witness.completion, remaining(started)?)
                .map_err(|_| unavailable())?;
        let in_window = |deadline: u64, now: u64| {
            deadline
                .checked_sub(now)
                .is_some_and(|value| (1..=2000).contains(&value))
        };
        if !matches!(*state, Completion::Unarmed)
            || !witness.grant.held()
            || !in_window(expires_at_unix_ms, unix_ms()?)
            || !in_window(expires_at_boot_ms, boot_ms()?)
        {
            return Err(unavailable());
        }
        *state = Completion::Armed {
            control_sender: sender.to_owned(),
            wall_ms: expires_at_unix_ms,
            boot_ms: expires_at_boot_ms,
        };
        Ok(true)
    }

    pub(super) fn observe_kept_adoption_references(
        &self,
        sender: &str,
        dispatch: ComponentDigest,
    ) -> zbus::fdo::Result<(String, String, String)> {
        let started = Instant::now();
        self.admit_control(sender)?;
        let witness = self.retained_kept_adoption_witness(dispatch, started)?;
        {
            let state =
                super::super::protection_lock::acquire(&witness.completion, remaining(started)?)
                    .map_err(|_| unavailable())?;
            if !matches!(*state, Completion::Finished) {
                return Err(unavailable());
            }
        }
        let (predecessor, inventory) =
            super::super::display_checkpoint::kept_adoption_reference_inventory(&witness.record)
                .map_err(|_| unavailable())?;
        // The complete inventory includes the exact reservation, spend and
        // finish records. Check the actual witness after this blocking read so
        // storage latency cannot extend the native evidence window.
        witness
            .verify(&self.channel, remaining(started)?)
            .map_err(|_| unavailable())?;
        self.admit_control(sender)?;
        self.check_kept_adoption_witness(&dispatch.to_hex(), &witness, started)?;
        if !witness.grant.held() {
            return Err(unavailable());
        }
        Ok((witness.digest.to_hex(), predecessor, inventory))
    }

    fn check_kept_adoption_witness(
        &self,
        key: &str,
        witness: &Arc<Witness>,
        started: Instant,
    ) -> zbus::fdo::Result<()> {
        let admission =
            super::super::protection_lock::acquire(&self.admission, remaining(started)?)
                .map_err(|_| unavailable())?;
        if admission
            .kept_adoptions
            .get(key)
            .is_none_or(|current| !Arc::ptr_eq(current, witness))
        {
            return Err(unavailable());
        }
        startup_for(&admission.startups, &witness.record)?;
        remaining(started).map(drop)
    }

    pub(super) fn reserve_kept_adoption_mechanism(
        &self,
        sender: &str,
        record: NativeKeptAdoptionCheckpoint,
    ) -> zbus::fdo::Result<OwnedFd> {
        use super::super::display_native_release_grant::{Lifetime, serve_kept_adoption};
        let slot = StartupSlot::enter(&self.transfer_pending)?;
        let grant_slot = GrantSlot::enter(&self.live_grants)?;
        self.admit(sender)?;
        require_window(&record)?;
        self.channel
            .require_kept_adoption_root(record.root())
            .map_err(|_| unavailable())?;
        let dispatch = record.binding().dispatch_digest;
        let key = dispatch.to_hex();
        let mut admission = super::super::protection_lock::acquire(
            &self.admission,
            super::super::protection_lock::BUDGET,
        )
        .map_err(|_| unavailable())?;
        startup_for(&admission.startups, &record)?;
        if admission.kept_adoptions.len() >= MAX_PENDING
            || admission.kept_adoptions.contains_key(&key)
        {
            return Err(unavailable());
        }
        let subscription = consume(&mut admission.pending, sender, &dispatch, Instant::now())?;
        if subscription.began_boot_ms() > record.sampled_boot_ms() {
            return Err(unavailable());
        }
        let record = Arc::new(record);
        let digest: [u8; 32] = Sha256::digest(record.canonical_bytes()).into();
        let grant_state = ChannelState::reserved();
        let witness = Arc::new(Witness {
            record: record.clone(),
            grant: grant_state.clone(),
            digest: ComponentDigest::from_bytes(digest),
            completion: ProtectionLock::new(Completion::Unarmed),
            retirement: ProtectionLock::new(retirement::RetirementState::Unarmed),
            protection: ProtectionLock::new(LiveProtection {
                kernel: subscription
                    .bind(record.kernel_outputs())
                    .map_err(|_| unavailable())?,
                power: self
                    .channel
                    .retain_display_recovery_power_fence(dispatch)
                    .map_err(|_| unavailable())?,
                valid: true,
            }),
        });
        witness
            .verify(&self.channel, ORIGINAL_PROBE)
            .map_err(|_| unavailable())?;
        require_window(&record)?;
        self.admit(sender)?;
        // Preserve the independent inhibitor and native witness even if the
        // file write or later descriptor transfer produces an ambiguous result.
        admission
            .kept_adoptions
            .insert(key.clone(), witness.clone());
        super::super::display_checkpoint::retain_kept_adoption(&record, false)
            .map_err(|_| unavailable())?;
        let (mut writer, native) = UnixStream::pair().map_err(|_| unavailable())?;
        rustix::net::sockopt::set_socket_passcred(&writer, true).map_err(|_| unavailable())?;
        writer.set_nonblocking(true).map_err(|_| unavailable())?;
        let mut grant = b"LNKG:1\n\0".to_vec();
        grant.extend_from_slice(&digest);
        grant.extend_from_slice(&dispatch.to_hex().into_bytes());
        grant.extend_from_slice(&record.binding().effect_digest.to_hex().into_bytes());
        grant.extend_from_slice(&record.material_digest().to_hex().into_bytes());
        grant.extend_from_slice(&record.deadline_unix_ms().to_be_bytes());
        grant.extend_from_slice(&record.sampled_boot_ms().to_be_bytes());
        let service = self.clone();
        drop(admission);
        std::thread::Builder::new()
            .name("display-kept-adoption-grant".into())
            .spawn(move || {
                let _grant_slot = grant_slot;
                let verify = || {
                    let started = Instant::now();
                    service.check_kept_adoption_witness(&key, &witness, started)?;
                    witness
                        .verify(&service.channel, remaining(started)?)
                        .map_err(|_| unavailable())?;
                    service.check_kept_adoption_witness(&key, &witness, started)
                };
                let fresh = || {
                    require_window(&record)?;
                    validate_kept_adoption(&record, false).map_err(|_| unavailable())?;
                    verify()?;
                    require_window(&record)
                };
                let authenticate = |sender: &rustix::net::UCred| {
                    let admission = super::super::protection_lock::acquire(
                        &service.admission,
                        super::super::protection_lock::BUDGET,
                    )
                    .map_err(|_| unavailable())?;
                    startup_for(&admission.startups, &record)?
                        .peer
                        .require_message_sender(sender)
                        .map_err(|_| unavailable())
                };
                let spent = write_grant_with_marker(
                    &mut writer,
                    &grant,
                    b"LNKG-END:1\n",
                    ORIGINAL_PROBE,
                    fresh,
                )
                .and_then(|()| {
                    serve_kept_adoption(
                        &mut writer,
                        &digest,
                        Lifetime::new(grant_state),
                        authenticate,
                        fresh,
                        || {
                            super::super::display_checkpoint::retain_kept_adoption(&record, true)
                                .map_err(|_| unavailable())
                        },
                    )
                });
                drop(slot);
                if let Ok(_lifetime) = spent {
                    let _ = serve_live_grant_with_retirement(
                        &mut writer,
                        authenticate,
                        || {
                            validate_kept_adoption(&record, true).map_err(|_| unavailable())?;
                            verify()
                        },
                        Some(|| witness.finish(&service)),
                        Some(&mut |phase, dispatch| {
                            witness.retirement_exchange(&service, phase, dispatch)
                        }),
                    );
                }
            })
            .map_err(|_| unavailable())?;
        Ok(OwnedFd::from(std::os::fd::OwnedFd::from(native)))
    }
}
