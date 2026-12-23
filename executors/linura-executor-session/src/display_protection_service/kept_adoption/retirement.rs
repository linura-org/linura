//! The authenticated replacement socket spends one separate retirement arm.
//! Current ownership is retained before, during and after detachment.
use super::*;
use crate::display_checkpoint::retirement::{RetirementCheckpoint, RetirementMarker};

#[derive(Clone, Copy, Debug)]
pub(in crate::display_protection_service) struct KeptRetirementArm {
    pub adoption: ComponentDigest,
    pub retirement: ComponentDigest,
    pub reservation: ComponentDigest,
    pub inventory: ComponentDigest,
    pub wall_ms: u64,
    pub boot_ms: u64,
}

pub(super) struct LiveRetirement {
    checkpoints: RetirementCheckpoint,
    sender: String,
    window: KeptRetirementArm,
}

pub(super) enum RetirementState {
    Unarmed,
    Armed(LiveRetirement),
    Spent(LiveRetirement),
    Detached(RetirementCheckpoint, ComponentDigest),
    Lost,
}

impl KeptRetirementArm {
    fn current(self) -> zbus::fdo::Result<()> {
        let fresh = |deadline: u64, now: u64| {
            deadline
                .checked_sub(now)
                .is_some_and(|age| (1..=2000).contains(&age))
        };
        if !fresh(self.wall_ms, unix_ms()?) || !fresh(self.boot_ms, boot_ms()?) {
            return Err(unavailable());
        }
        Ok(())
    }
}

fn matches_root_inventory(
    witness: &Witness,
    checkpoint: RetirementCheckpoint,
) -> zbus::fdo::Result<()> {
    let (predecessor, inventory) =
        crate::display_checkpoint::kept_adoption_reference_inventory(&witness.record)
            .map_err(|_| unavailable())?;
    if witness.digest != checkpoint.reservation
        || witness.record.binding().dispatch_digest != checkpoint.adoption
        || predecessor != checkpoint.predecessor.to_hex()
        || inventory != checkpoint.inventory.to_hex()
    {
        return Err(unavailable());
    }
    Ok(())
}

impl Witness {
    fn detached_retirement(
        &self,
        retirement: ComponentDigest,
        started: Instant,
    ) -> zbus::fdo::Result<(RetirementCheckpoint, ComponentDigest)> {
        let state =
            super::super::super::protection_lock::acquire(&self.retirement, remaining(started)?)
                .map_err(|_| unavailable())?;
        match *state {
            RetirementState::Detached(checkpoint, digest)
                if checkpoint.retirement == retirement =>
            {
                Ok((checkpoint, digest))
            }
            _ => Err(unavailable()),
        }
    }

    pub(super) fn retirement_exchange(
        &self,
        service: &NativeProtection,
        phase: KeptRetirementSocketPhase,
        dispatch: ComponentDigest,
    ) -> zbus::fdo::Result<()> {
        let started = Instant::now();
        let mut state =
            super::super::super::protection_lock::acquire(&self.retirement, remaining(started)?)
                .map_err(|_| unavailable())?;
        let (
            LiveRetirement {
                checkpoints,
                sender,
                window,
            },
            marker,
        ) = match (phase, std::mem::replace(&mut *state, RetirementState::Lost)) {
            (KeptRetirementSocketPhase::Spend, RetirementState::Armed(live)) => {
                (live, RetirementMarker::Spent)
            }
            (KeptRetirementSocketPhase::Detached, RetirementState::Spent(live)) => {
                (live, RetirementMarker::Detached)
            }
            _ => return Err(unavailable()),
        };
        let current = || {
            window.current()?;
            service.admit_control(&sender)?;
            if !self.grant.held() || dispatch != checkpoints.retirement {
                return Err(unavailable());
            }
            remaining(started).map(drop)
        };
        current()?;
        matches_root_inventory(self, checkpoints)?;
        self.verify(&service.channel, remaining(started)?)
            .map_err(|_| unavailable())?;
        current()?;
        let receipt = checkpoints.retain(marker).map_err(|_| unavailable())?;
        current()?;
        *state = match marker {
            RetirementMarker::Spent => RetirementState::Spent(LiveRetirement {
                checkpoints,
                sender,
                window,
            }),
            RetirementMarker::Detached => RetirementState::Detached(checkpoints, receipt),
        };
        Ok(())
    }
}

impl NativeProtection {
    pub(in crate::display_protection_service) fn arm_kept_retirement(
        &self,
        sender: &str,
        arm: KeptRetirementArm,
    ) -> zbus::fdo::Result<bool> {
        let started = Instant::now();
        self.admit_control(sender)?;
        arm.current()?;
        if arm.adoption == arm.retirement {
            return Err(unavailable());
        }
        let witness = self.retained_kept_adoption_witness(arm.adoption, started)?;
        let completion =
            super::super::super::protection_lock::acquire(&witness.completion, remaining(started)?)
                .map_err(|_| unavailable())?;
        if !matches!(*completion, Completion::Finished) {
            return Err(unavailable());
        }
        drop(completion);
        let material = witness.record.material().map_err(|_| unavailable())?;
        let predecessors = material.release().lineage().original_dispatch;
        let checkpoints = RetirementCheckpoint {
            adoption: arm.adoption,
            retirement: arm.retirement,
            reservation: arm.reservation,
            predecessor: dispatch(predecessors)?,
            inventory: arm.inventory,
        };
        matches_root_inventory(&witness, checkpoints)?;
        witness
            .verify(&self.channel, remaining(started)?)
            .map_err(|_| unavailable())?;
        self.admit_control(sender)?;
        self.check_kept_adoption_witness(&arm.adoption.to_hex(), &witness, started)?;
        let mut state =
            super::super::super::protection_lock::acquire(&witness.retirement, remaining(started)?)
                .map_err(|_| unavailable())?;
        arm.current()?;
        if !matches!(*state, RetirementState::Unarmed) || !witness.grant.held() {
            return Err(unavailable());
        }
        *state = RetirementState::Armed(LiveRetirement {
            checkpoints,
            sender: sender.to_owned(),
            window: arm,
        });
        Ok(true)
    }

    pub(in crate::display_protection_service) fn observe_kept_retirement(
        &self,
        sender: &str,
        adoption: ComponentDigest,
        retirement: ComponentDigest,
    ) -> zbus::fdo::Result<(String, String, String, String)> {
        let started = Instant::now();
        self.admit_control(sender)?;
        let witness = self.retained_kept_adoption_witness(adoption, started)?;
        let (checkpoint, digest) = witness.detached_retirement(retirement, started)?;
        if checkpoint.observe_detached().map_err(|_| unavailable())? != digest {
            return Err(unavailable());
        }
        matches_root_inventory(&witness, checkpoint)?;
        witness
            .verify(&self.channel, remaining(started)?)
            .map_err(|_| unavailable())?;
        self.admit_control(sender)?;
        self.check_kept_adoption_witness(&adoption.to_hex(), &witness, started)?;
        if !witness.grant.held() {
            return Err(unavailable());
        }
        Ok((
            checkpoint.reservation.to_hex(),
            checkpoint.predecessor.to_hex(),
            checkpoint.inventory.to_hex(),
            digest.to_hex(),
        ))
    }

    pub(in crate::display_protection_service) fn archive_kept_retirement(
        &self,
        sender: &str,
        [adoption, retirement, receipt]: [ComponentDigest; 3],
        (wall, boot): (u64, u64),
    ) -> zbus::fdo::Result<String> {
        let started = Instant::now();
        self.admit_control(sender)?;
        let witness = self.retained_kept_adoption_witness(adoption, started)?;
        let key = adoption.to_hex();
        let (checkpoint, actual_receipt) = witness.detached_retirement(retirement, started)?;
        if actual_receipt != receipt {
            return Err(unavailable());
        }
        let current = || -> zbus::fdo::Result<()> {
            let within = |deadline: u64, now: u64| {
                deadline
                    .checked_sub(now)
                    .is_some_and(|age| (1..=2000).contains(&age))
            };
            self.admit_control(sender)?;
            self.check_kept_adoption_witness(&key, &witness, started)?;
            witness
                .verify(&self.channel, remaining(started)?)
                .map_err(|_| unavailable())?;
            if !witness.grant.held() || !within(wall, unix_ms()?) || !within(boot, boot_ms()?) {
                return Err(unavailable());
            }
            Ok(())
        };
        crate::display_checkpoint::archive_retired_predecessor(
            &witness.record,
            checkpoint,
            receipt,
            started,
            || {
                current()
                    .map_err(|_| "live kept retirement archive authorization unavailable".into())
            },
        )
        .map(|digest| digest.to_hex())
        .map_err(|error| {
            if error == crate::display_checkpoint::ARCHIVE_NO_SPACE {
                zbus::fdo::Error::LimitsExceeded(error)
            } else {
                unavailable()
            }
        })
    }
}
