//! Fresh fixed-service attestation for the narrow prepared handoff. Correlation
//! hashes alone are never permission to call the executor.
use std::collections::HashMap;
use std::io::{self, Write};
use std::time::Duration;
use std::time::Instant;

use linura_core::{SessionLockId, SessionTransitionId};
use linura_provider_sdk::{
    ComponentDigest, ExecutionBinding, ExecutionDisposition, ExecutionOutcome,
};
use zbus::zvariant::OwnedValue;

use crate::{NativeSessionChannel, NativeSessionRole};

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Identity {
    pub(crate) sender: String,
    uid: u32,
    pub(crate) pid: u32,
    invocation: Vec<u8>,
}

// One transport origin per authorized transition, including role checks,
// the nested owner/grant round trip and the independent Root readback.
// This is only a cutoff. It is never a producer sample or a grant.
#[derive(Clone, Copy)]
pub(crate) struct OriginalReleaseWindow {
    wall: u64,
    pub(crate) expiry: u64,
    pub(crate) started: Instant,
}

impl OriginalReleaseWindow {
    fn capture(expiry: u64) -> Result<Self, String> {
        Self::at(Instant::now(), crate::owner::unix_ms()?, expiry)
    }

    fn at(start: Instant, wall: u64, expiry: u64) -> Result<Self, String> {
        let remaining = expiry
            .checked_sub(wall)
            .filter(|ms| wall != 0 && (1..=2_000).contains(ms))
            .ok_or("invalid original release window")?;
        let started = crate::bus::probe_started_before(start + Duration::from_millis(remaining))?;
        Ok(Self {
            wall,
            expiry,
            started,
        })
    }

    fn live(self, wall: u64, now: Instant) -> bool {
        (self.wall..self.expiry).contains(&wall)
            && now
                .checked_duration_since(self.started)
                .is_some_and(|age| age < crate::bus::PROBE_BUDGET)
    }

    pub(crate) fn require_current(self) -> Result<(), String> {
        if !self.live(crate::owner::unix_ms()?, Instant::now()) {
            return Err("original release clock regressed or expired".into());
        }
        Ok(())
    }
}

// The inherited budget can move the transport's origin into the past.
// Observation time still comes from the actual producer clocks. ReadRootPower
// samples wall time at entry. ReadOriginal and ReadFinalization map their
// measured BOOTTIME age.
fn original_display_timestamp(
    started: Instant,
    finished: Instant,
    began_boot: u64,
    began_wall: Option<u64>,
    end_boot: u64,
    end_wall: u64,
) -> Result<u64, String> {
    let age = end_boot
        .checked_sub(began_boot)
        .ok_or("original protection observation clock regressed")?;
    if began_boot == 0
        || age >= 2000
        || finished
            .checked_duration_since(started)
            .is_none_or(|elapsed| elapsed >= crate::bus::PROBE_BUDGET)
    {
        return Err("original display protection observation exceeded its original budget".into());
    }
    match began_wall {
        Some(ms) if ms != 0 && end_wall.checked_sub(ms).is_some_and(|age| age < 2000) => Ok(ms),
        Some(_) => Err("original protection wall-clock window invalid".into()),
        None => end_wall
            .checked_sub(age)
            .filter(|ms| *ms != 0)
            .ok_or_else(|| "original protection wall-clock mapping underflow".into()),
    }
}

type ExecStart = (String, Vec<String>, bool, u64, u64, u64, u64, u32, i32, i32);

fn live_launch(role: NativeSessionRole, image: &str, pid: u32, launches: &[ExecStart]) -> bool {
    let arguments = match role {
        NativeSessionRole::DisplayProtection => vec![image, "--display-protection"],
        NativeSessionRole::Control | NativeSessionRole::Executor => vec![image],
    };
    matches!(launches, [(exe, argv, false, real, mono, 0, 0, launch_pid, 0, 0)]
        if exe == image && argv == &arguments && *real != 0 && *mono != 0 && *launch_pid == pid)
}

/// Fixed supervised pre-start helper only. The anonymous connection acquires
/// no executor/Control name and exposes no channel/effect handle to its caller.
/// Control independently authenticates this process and exact systemd program.
pub fn protect_before_native_sleep() -> Result<(), String> {
    // This is the fixed process entry mode, before any bus/runtime thread or
    // transport is created. The same-PID re-exec retains native supervision.
    crate::sleep_helper::enter_unprivileged()?;
    let channel = NativeSessionChannel {
        connection: crate::bus::connect_native_bus(None)?,
        role: Some(NativeSessionRole::Executor),
    };
    let control = channel.trusted_service(NativeSessionRole::Control, Instant::now())?;
    let reply = channel.call_with_budget(
        &control.sender,
        "/org/linura/SleepGate1",
        "org.linura.SleepGate1",
        "ProtectBeforeSleep",
        &(),
        Duration::from_secs(35),
    )?;
    if reply
        .header()
        .sender()
        .is_none_or(|sender| sender.as_str() != control.sender)
    {
        return Err("native sleep gate reply has a different authenticated sender".into());
    }
    let (fenced,): (bool,) = reply
        .body()
        .deserialize()
        .map_err(|_| "native sleep gate reply is malformed")?;
    if !fenced || channel.trusted_service(NativeSessionRole::Control, Instant::now())? != control {
        return Err("native sleep coverage is not fenced by the same supervised Control".into());
    }
    Ok(())
}

impl NativeSessionChannel {
    pub fn kept_adoption_boot_ms(&self) -> Result<u64, String> {
        self.require_role(NativeSessionRole::Control)?;
        crate::owner::boot_ms()
    }

    pub fn read_kept_adoption_spend(
        &self,
        expected_root: &linura_core::DisplayProtectionInvocationId,
        dispatch: &ComponentDigest,
    ) -> Result<(ComponentDigest, bool), String> {
        let started = Instant::now();
        self.require_role(NativeSessionRole::Control)?;
        let role = NativeSessionRole::DisplayProtection;
        let root = self.trusted_service(role, started)?;
        let invalid = || "live kept adoption spend unavailable".to_owned();
        if protection_invocation(&root.invocation)? != *expected_root {
            return Err(invalid());
        }
        let reply = self.call(
            &root.sender,
            "/org/linura/DisplayProtection1",
            "org.linura.DisplayProtection1",
            "ReadKeptAdoptionSpend",
            &(dispatch.to_hex(),),
            started,
        )?;
        if reply.header().sender().map(|sender| sender.as_str()) != Some(root.sender.as_str())
            || !crate::bus::has_output_signature(&reply, "sb")
            || reply.body().len() != 76
            || self.trusted_service(role, started)? != root
        {
            return Err(invalid());
        }
        let (text, finished) = reply
            .body()
            .deserialize::<(String, bool)>()
            .map_err(|_| invalid())?;
        let digest = ComponentDigest::parse_hex(&text).map_err(|_| invalid())?;
        if digest.to_hex() != text || digest == ComponentDigest::from_bytes([0; 32]) {
            return Err(invalid());
        }
        Ok((digest, finished))
    }

    pub fn arm_kept_adoption_completion(
        &self,
        expected_root: &linura_core::DisplayProtectionInvocationId,
        dispatch: ComponentDigest,
        reservation: ComponentDigest,
        expires_at_unix_ms: u64,
        expires_at_boot_ms: u64,
    ) -> Result<(), String> {
        let started = Instant::now();
        self.require_role(NativeSessionRole::Control)?;
        let role = NativeSessionRole::DisplayProtection;
        let root = self.trusted_service(role, started)?;
        let invalid = || "kept adoption completion arm unavailable".to_owned();
        if protection_invocation(&root.invocation)? != *expected_root {
            return Err(invalid());
        }
        let reply = self.call(
            &root.sender,
            "/org/linura/DisplayProtection1",
            "org.linura.DisplayProtection1",
            "ArmKeptAdoptionCompletion",
            &(
                dispatch.to_hex(),
                reservation.to_hex(),
                expires_at_unix_ms,
                expires_at_boot_ms,
            ),
            started,
        )?;
        if reply.header().sender().map(|sender| sender.as_str()) != Some(root.sender.as_str())
            || reply.body().signature().to_string() != "b"
            || reply.body().len() != 4
            || !reply.body().deserialize::<bool>().map_err(|_| invalid())?
            || self.trusted_service(role, started)? != root
        {
            return Err(invalid());
        }
        Ok(())
    }

    pub fn read_kept_adoption_references(
        &self,
        expected_root: &linura_core::DisplayProtectionInvocationId,
        dispatch: ComponentDigest,
    ) -> Result<[ComponentDigest; 3], String> {
        self.require_role(NativeSessionRole::Control)?;
        let started = Instant::now();
        let role = NativeSessionRole::DisplayProtection;
        let root = self.trusted_service(role, started)?;
        let invalid = || "live Root predecessor inventory unavailable".to_owned();
        if protection_invocation(&root.invocation)? != *expected_root {
            return Err(invalid());
        }
        let reply = self.call(
            &root.sender,
            "/org/linura/DisplayProtection1",
            "org.linura.DisplayProtection1",
            "ReadKeptAdoptionReferences",
            &(dispatch.to_hex(),),
            started,
        )?;
        if reply.header().sender().map(|sender| sender.as_str()) != Some(root.sender.as_str())
            || !crate::bus::has_output_signature(&reply, "sss")
            || reply.body().len() != 213
            || self.trusted_service(role, started)? != root
        {
            return Err(invalid());
        }
        let (reservation, predecessor, inventory) = reply
            .body()
            .deserialize::<(String, String, String)>()
            .map_err(|_| invalid())?;
        let digest = |value: &str| {
            let digest = ComponentDigest::parse_hex(value).map_err(|_| invalid())?;
            if digest.to_hex() != value || digest == ComponentDigest::from_bytes([0; 32]) {
                return Err(invalid());
            }
            Ok(digest)
        };
        Ok([
            digest(&reservation)?,
            digest(&predecessor)?,
            digest(&inventory)?,
        ])
    }

    pub fn require_kept_adoption_root(
        &self,
        expected: &linura_core::DisplayProtectionInvocationId,
    ) -> Result<(), String> {
        self.require_role(NativeSessionRole::DisplayProtection)?;
        let root = self.trusted_service(NativeSessionRole::DisplayProtection, Instant::now())?;
        if root.pid != std::process::id() || protection_invocation(&root.invocation)? != *expected {
            return Err("kept adoption belongs to another Root invocation".into());
        }
        Ok(())
    }

    pub fn arm_kept_retirement(
        &self,
        expected_root: &linura_core::DisplayProtectionInvocationId,
        [adoption, retirement, reservation, inventory]: [ComponentDigest; 4],
        (wall_ms, boot_ms): (u64, u64),
    ) -> Result<(), String> {
        let started = Instant::now();
        self.require_role(NativeSessionRole::Control)?;
        let role = NativeSessionRole::DisplayProtection;
        let root = self.trusted_service(role, started)?;
        let invalid = || "live kept predecessor retirement arm unavailable".to_owned();
        if protection_invocation(&root.invocation)? != *expected_root {
            return Err(invalid());
        }
        let reply = self.call(
            &root.sender,
            "/org/linura/DisplayProtection1",
            "org.linura.DisplayProtection1",
            "ArmKeptRetirement",
            &(
                adoption.to_hex(),
                retirement.to_hex(),
                reservation.to_hex(),
                inventory.to_hex(),
                (wall_ms, boot_ms),
            ),
            started,
        )?;
        if reply.header().sender().map(|sender| sender.as_str()) != Some(root.sender.as_str())
            || reply.body().signature().to_string() != "b"
            || reply.body().len() != 4
            || !reply.body().deserialize::<bool>().map_err(|_| invalid())?
            || self.trusted_service(role, started)? != root
        {
            return Err(invalid());
        }
        Ok(())
    }

    pub fn read_kept_retirement(
        &self,
        expected_root: &linura_core::DisplayProtectionInvocationId,
        adoption: ComponentDigest,
        retirement: ComponentDigest,
    ) -> Result<[ComponentDigest; 4], String> {
        let started = Instant::now();
        self.require_role(NativeSessionRole::Control)?;
        let role = NativeSessionRole::DisplayProtection;
        let root = self.trusted_service(role, started)?;
        let invalid = || "live Root kept predecessor retirement unavailable".to_owned();
        if protection_invocation(&root.invocation)? != *expected_root {
            return Err(invalid());
        }
        let reply = self.call(
            &root.sender,
            "/org/linura/DisplayProtection1",
            "org.linura.DisplayProtection1",
            "ReadKeptRetirement",
            &(adoption.to_hex(), retirement.to_hex()),
            started,
        )?;
        if reply.header().sender().map(|sender| sender.as_str()) != Some(root.sender.as_str())
            || !crate::bus::has_output_signature(&reply, "ssss")
            || reply.body().len() != 285
            || self.trusted_service(role, started)? != root
        {
            return Err(invalid());
        }
        let (reservation, predecessor, inventory, receipt) = reply
            .body()
            .deserialize::<(String, String, String, String)>()
            .map_err(|_| invalid())?;
        let digest = |text: &str| {
            let digest = ComponentDigest::parse_hex(text).map_err(|_| invalid())?;
            if digest.to_hex() != text || digest == ComponentDigest::from_bytes([0; 32]) {
                return Err(invalid());
            }
            Ok(digest)
        };
        Ok([
            digest(&reservation)?,
            digest(&predecessor)?,
            digest(&inventory)?,
            digest(&receipt)?,
        ])
    }

    pub fn archive_kept_retirement(
        &self,
        expected_root: &linura_core::DisplayProtectionInvocationId,
        [adoption, retirement, receipt]: [ComponentDigest; 3],
        deadline: (u64, u64),
    ) -> Result<ComponentDigest, String> {
        let started = Instant::now();
        self.require_role(NativeSessionRole::Control)?;
        let role = NativeSessionRole::DisplayProtection;
        let root = self.trusted_service(role, started)?;
        let invalid = || "live kept predecessor archive unavailable".to_owned();
        if protection_invocation(&root.invocation)? != *expected_root {
            return Err(invalid());
        }
        let reply = self.call(
            &root.sender,
            "/org/linura/DisplayProtection1",
            "org.linura.DisplayProtection1",
            "ArchiveKeptRetirement",
            &(
                adoption.to_hex(),
                retirement.to_hex(),
                receipt.to_hex(),
                deadline,
            ),
            started,
        )?;
        if reply.header().sender().map(|sender| sender.as_str()) != Some(root.sender.as_str())
            || reply.body().signature().to_string() != "s"
            || reply.body().len() != 69
            || self.trusted_service(role, started)? != root
        {
            return Err(invalid());
        }
        let text = reply
            .body()
            .deserialize::<String>()
            .map_err(|_| invalid())?;
        let digest = ComponentDigest::parse_hex(&text).map_err(|_| invalid())?;
        if digest.to_hex() != text || digest == ComponentDigest::from_bytes([0; 32]) {
            return Err(invalid());
        }
        Ok(digest)
    }

    pub(crate) fn corroborate_kept_adoption_lease(
        &self,
        topology: &linura_core::DisplayTopologyId,
        invocation: &linura_core::DisplayProtectionInvocationId,
        started: Instant,
    ) -> Result<(), String> {
        self.require_role(NativeSessionRole::Control)?;
        let unavailable = || "current Root kept-adoption lease is unavailable".to_owned();
        let role = NativeSessionRole::DisplayProtection;
        let root = self.trusted_service(role, started)?;
        if protection_invocation(&root.invocation)? != *invocation {
            return Err(unavailable());
        }
        let resource = topology.resource_id().map_err(|_| unavailable())?;
        let reply = self.call(
            &root.sender,
            "/org/linura/DisplayProtection1",
            "org.linura.DisplayProtection1",
            "ObserveKeptAdoptionLease",
            &(resource.as_str(),),
            started,
        )?;
        if reply.header().sender().map(|sender| sender.as_str()) != Some(root.sender.as_str())
            || reply.body().signature().to_string() != "b"
            || reply.body().len() != size_of::<u32>()
            || !reply
                .body()
                .deserialize::<bool>()
                .map_err(|_| unavailable())?
            || self.trusted_service(role, started)? != root
        {
            return Err(unavailable());
        }
        Ok(())
    }

    /// A read-only identity observation from the existing fixed supervisor and
    /// kernel-credential attestation. No old record or caller-supplied UUID can
    /// select the actual service invocation. All rechecks share one deadline.
    pub(crate) fn observe_display_protection_generation(
        &self,
        boot: &linura_core::BootId,
        sequence: u64,
    ) -> Result<linura_observation::ObservationEnvelope, String> {
        use linura_observation::{
            DISPLAY_PROTECTION_GENERATION_CAPABILITY, DISPLAY_RECOVERY_PROVIDER,
            DisplayProtectionGenerationFacts, ObservationAuthority, ObservationEnvelope,
        };
        let started = Instant::now();
        self.require_role(NativeSessionRole::Control)?;
        let invalid = || "current protection generation unavailable".to_owned();
        let began_boot = crate::owner::boot_ms()?;
        let began_wall = crate::owner::unix_ms()?;
        if sequence == 0 || crate::owner::current_boot()? != *boot {
            return Err(invalid());
        }
        let identity = self.trusted_service(NativeSessionRole::DisplayProtection, started)?;
        let invocation = protection_invocation(&identity.invocation)?;
        if self.trusted_service(NativeSessionRole::DisplayProtection, started)? != identity
            || crate::owner::current_boot()? != *boot
        {
            return Err(invalid());
        }
        let end_boot = crate::owner::boot_ms()?;
        let now = crate::owner::unix_ms()?;
        if began_boot == 0
            || began_wall == 0
            || end_boot
                .checked_sub(began_boot)
                .is_none_or(|age| age >= 2000)
            || now.checked_sub(began_wall).is_none_or(|age| age >= 2000)
            || started.elapsed() >= Duration::from_secs(2)
        {
            return Err(invalid());
        }
        let facts = DisplayProtectionGenerationFacts::new(boot.clone(), invocation, began_boot)
            .map_err(|_| invalid())?;
        let sample = ObservationEnvelope {
            provider: linura_core::ProviderId::new(DISPLAY_RECOVERY_PROVIDER)
                .map_err(|_| invalid())?,
            capability: linura_core::CapabilityId::new(DISPLAY_PROTECTION_GENERATION_CAPABILITY)
                .map_err(|_| invalid())?,
            resource: DisplayProtectionGenerationFacts::resource(boot).map_err(|_| invalid())?,
            authority: ObservationAuthority::NativeApi,
            observed_at_unix_ms: began_wall,
            valid_for_ms: 2000,
            sequence,
            attributes: facts.attributes(),
        };
        DisplayProtectionGenerationFacts::from_envelope(&sample, boot, now)
            .map_err(|_| invalid())?;
        Ok(sample)
    }

    pub(crate) fn observe_original_display_completion(
        &self,
        scope: &linura_core::DisplayRecoveryScope,
        sequence: u64,
    ) -> Result<linura_observation::ObservationEnvelope, String> {
        use linura_observation::{DisplayCompletionLineage, DisplayOriginalCompletionFacts};
        use sha2::Digest;
        self.require_role(NativeSessionRole::Control)?;
        let invalid = || "original completion lifetime unavailable; no reconstruction".to_owned();
        if sequence == 0 || crate::owner::current_boot()? != *scope.replacement().session().boot() {
            return Err(invalid());
        }
        let started = Instant::now();
        let began_boot = crate::owner::boot_ms()?;
        let began_wall = crate::owner::unix_ms()?;
        let identity = self.trusted_service(NativeSessionRole::DisplayProtection, started)?;
        let resource = scope.resource_id().map_err(|_| invalid())?;
        let reply = self.call(
            &identity.sender,
            "/org/linura/DisplayProtection1",
            "org.linura.DisplayProtection1",
            "ReadCompletion",
            &(resource.as_str(),),
            started,
        )?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != identity.sender)
            || !crate::bus::has_output_signature(&reply, "ayu")
            || reply.body().len() > crate::MAX_NATIVE_DISPLAY_COMPLETION_PREPARATION + 32
        {
            return Err(invalid());
        }
        let (bytes, phase): (Vec<u8>, u32) = reply.body().deserialize().map_err(|_| invalid())?;
        if phase != 2 {
            return Err(invalid());
        }
        let record = crate::NativeDisplayCompletionPreparation::decode(&bytes)?;
        let facts = DisplayOriginalCompletionFacts::new(
            DisplayCompletionLineage {
                record: ComponentDigest::from_bytes(sha2::Sha256::digest(&bytes).into()).to_hex(),
                preparation: record.preparation_digest().to_hex(),
                verification: record.verification_digest().to_hex(),
                material: record.parent().terminal().material().into(),
            },
            record.frames().clone(),
        )
        .map_err(|_| invalid())?;
        if facts.first().scope() != scope
            || self.trusted_service(NativeSessionRole::DisplayProtection, started)? != identity
            || crate::owner::current_boot()? != *scope.replacement().session().boot()
        {
            return Err(invalid());
        }
        let end_boot = crate::owner::boot_ms()?;
        let now = crate::owner::unix_ms()?;
        if began_boot == 0
            || began_wall == 0
            || end_boot
                .checked_sub(began_boot)
                .is_none_or(|age| age >= 2000)
            || now.checked_sub(began_wall).is_none_or(|age| age >= 2000)
            || started.elapsed() >= Duration::from_secs(2)
        {
            return Err(invalid());
        }
        let observation = linura_observation::ObservationEnvelope {
            provider: linura_core::ProviderId::new(linura_observation::DISPLAY_RECOVERY_PROVIDER)
                .map_err(|_| invalid())?,
            capability: linura_core::CapabilityId::new(
                linura_observation::DISPLAY_ORIGINAL_COMPLETION_CAPABILITY,
            )
            .map_err(|_| invalid())?,
            resource,
            authority: linura_observation::ObservationAuthority::NativeApi,
            observed_at_unix_ms: began_wall,
            valid_for_ms: 2000,
            sequence,
            attributes: facts.attributes(),
        };
        DisplayOriginalCompletionFacts::from_envelope(&observation, scope, now)
            .map_err(|_| invalid())?;
        Ok(observation)
    }

    pub(crate) fn read_ordinary_display_completion(
        &self,
        identity: &Identity,
        resource: &linura_core::ResourceId,
        include_held_original: bool,
        started: Instant,
    ) -> Result<(Vec<u8>, u32, Vec<u8>), String> {
        let invalid = || "ordinary completion reply unavailable".to_owned();
        let reply = self.call(
            &identity.sender,
            "/org/linura/DisplayProtection1",
            "org.linura.DisplayProtection1",
            "ReadOrdinaryCompletion",
            &(resource.as_str(), include_held_original),
            started,
        )?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != identity.sender)
            || !crate::bus::has_output_signature(&reply, "ayuay")
        {
            return Err(invalid());
        }
        let (record, phase, original): (Vec<u8>, u32, Vec<u8>) =
            reply.body().deserialize().map_err(|_| invalid())?;
        if record.is_empty()
            || record.len() > crate::MAX_NATIVE_DISPLAY_ORDINARY_COMPLETION
            || if include_held_original {
                phase != 2
                    || original.is_empty()
                    || original.len() > crate::bus::MAX_DISPLAY_REPLY_BYTES
            } else {
                !original.is_empty()
            }
        {
            return Err(invalid());
        }
        Ok((record, phase, original))
    }

    pub(crate) fn observe_ordinary_display_completion_before(
        &self,
        scope: &linura_core::DisplayOrdinaryReleaseScope,
        sequence: u64,
        deadline: Instant,
    ) -> Result<linura_observation::ObservationEnvelope, String> {
        use linura_observation::{DisplayCompletionLineage, DisplayOrdinaryCompletionFacts};
        use sha2::Digest;
        let started = crate::bus::probe_started_before(deadline)?;
        self.require_role_started(NativeSessionRole::Control, started)?;
        let invalid = || "ordinary completion lifetime unavailable; no reconstruction".to_owned();
        if sequence == 0 || crate::owner::current_boot()? != *scope.topology().session().boot() {
            return Err(invalid());
        }
        let began_boot = crate::owner::boot_ms()?;
        let began_wall = crate::owner::unix_ms()?;
        let identity = self.trusted_service(NativeSessionRole::DisplayProtection, started)?;
        let resource = scope.resource_id().map_err(|_| invalid())?;
        let (bytes, _, original) =
            self.read_ordinary_display_completion(&identity, &resource, true, started)?;
        let record = crate::NativeDisplayOrdinaryCompletionPreparation::decode(&bytes)?;
        record.validate_original(&original)?;
        let original =
            crate::NativeDisplayRecoveryCheckpoint::ordinary_original_facts(&original, scope)?;
        let facts = DisplayOrdinaryCompletionFacts::new(
            DisplayCompletionLineage {
                record: ComponentDigest::from_bytes(sha2::Sha256::digest(&bytes).into()).to_hex(),
                preparation: record.preparation().to_hex(),
                verification: record.verification().to_hex(),
                material: record.parent().material().into(),
            },
            record.frames().clone(),
            record.parent().window(),
        )
        .map_err(|_| invalid())?;
        if facts.first().scope() != scope
            || self.trusted_service(NativeSessionRole::DisplayProtection, started)? != identity
            || crate::owner::current_boot()? != *scope.topology().session().boot()
        {
            return Err(invalid());
        }
        let end_boot = crate::owner::boot_ms()?;
        let now = crate::owner::unix_ms()?;
        if began_boot == 0
            || began_wall == 0
            || end_boot
                .checked_sub(began_boot)
                .is_none_or(|age| age >= 2000)
            || now.checked_sub(began_wall).is_none_or(|age| age >= 2000)
            || started.elapsed() >= Duration::from_secs(2)
        {
            return Err(invalid());
        }
        let observation = linura_observation::ObservationEnvelope {
            provider: linura_core::ProviderId::new(linura_observation::DISPLAY_RECOVERY_PROVIDER)
                .map_err(|_| invalid())?,
            capability: linura_core::CapabilityId::new(
                linura_observation::DISPLAY_ORDINARY_COMPLETION_CAPABILITY,
            )
            .map_err(|_| invalid())?,
            resource,
            authority: linura_observation::ObservationAuthority::NativeApi,
            observed_at_unix_ms: began_wall,
            valid_for_ms: 2000,
            sequence,
            attributes: facts
                .attributes_with_held_original(&original)
                .map_err(|_| invalid())?,
        };
        DisplayOrdinaryCompletionFacts::from_envelope(&observation, scope, now)
            .map_err(|_| invalid())?;
        Ok(observation)
    }

    pub(crate) fn observe_ordinary_display_root_retirement(
        &self,
        scope: &linura_core::DisplayOrdinaryReleaseScope,
        sequence: u64,
    ) -> Result<linura_observation::ObservationEnvelope, String> {
        use linura_observation::{
            DisplayCompletionLineage, DisplayOrdinaryCompletionFacts,
            DisplayOrdinaryRootRetirementFacts, DisplayRootRetirementLineage,
        };
        self.require_role(NativeSessionRole::Control)?;
        let invalid = || "ordinary completion lifetime unavailable; no reconstruction".to_owned();
        if sequence == 0 || crate::owner::current_boot()? != *scope.topology().session().boot() {
            return Err(invalid());
        }
        let started = Instant::now();
        let began_boot = crate::owner::boot_ms()?;
        let began_wall = crate::owner::unix_ms()?;
        let identity = self.trusted_service(NativeSessionRole::DisplayProtection, started)?;
        let resource = scope.resource_id().map_err(|_| invalid())?;
        let reply = self.call(
            &identity.sender,
            "/org/linura/DisplayProtection1",
            "org.linura.DisplayProtection1",
            "ReadOrdinaryRootPower",
            &(resource.as_str(),),
            started,
        )?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != identity.sender)
            || !crate::bus::has_output_signature(&reply, "ayayayb")
            || reply.body().len()
                > crate::MAX_NATIVE_DISPLAY_ORDINARY_ROOT
                    + crate::MAX_NATIVE_DISPLAY_ORDINARY_CURRENT
                    + crate::bus::MAX_DISPLAY_REPLY_BYTES
                    + 96
        {
            return Err(invalid());
        }
        let (bytes, original, current, retired): (Vec<u8>, Vec<u8>, Vec<u8>, bool) =
            reply.body().deserialize().map_err(|_| invalid())?;
        if !retired {
            return Err(invalid());
        }
        let record = crate::NativeDisplayOrdinaryRootPreparation::decode(&bytes)?;
        let completion = record.parent().parent();
        completion.validate_original(&original)?;
        let current = if current.is_empty() {
            None
        } else {
            let grant = crate::NativeDisplayOrdinaryCurrentPreparation::decode(&current)?;
            if grant.parent().canonical_bytes() != record.canonical_bytes() {
                return Err(invalid());
            }
            Some((
                linura_observation::DisplayCurrentGrantLineage {
                    record: grant.record_digest().to_hex(),
                    preparation: grant.preparation_digest().to_hex(),
                    committed_record: grant.committed_record_digest().to_hex(),
                },
                grant.frames().clone(),
            ))
        };
        let facts = DisplayOrdinaryRootRetirementFacts::new(
            DisplayRootRetirementLineage {
                record: record.record_digest().to_hex(),
                preparation: record.preparation_digest().to_hex(),
                verification: record.verification_digest().to_hex(),
                power_record: record.parent().record_digest().to_hex(),
            },
            DisplayOrdinaryCompletionFacts::new(
                DisplayCompletionLineage {
                    record: completion.record_digest().to_hex(),
                    preparation: completion.preparation().to_hex(),
                    verification: completion.verification().to_hex(),
                    material: completion.parent().material().into(),
                },
                completion.frames().clone(),
                completion.parent().window(),
            )
            .map_err(|_| invalid())?,
            crate::NativeDisplayRecoveryCheckpoint::ordinary_original_facts(&original, scope)?
                .comparison()
                .clone(),
            current,
        )
        .map_err(|_| invalid())?;
        if facts.completion().first().scope() != scope
            || self.trusted_service(NativeSessionRole::DisplayProtection, started)? != identity
            || crate::owner::current_boot()? != *scope.topology().session().boot()
        {
            return Err(invalid());
        }
        let end_boot = crate::owner::boot_ms()?;
        let now = crate::owner::unix_ms()?;
        if began_boot == 0
            || began_wall == 0
            || end_boot
                .checked_sub(began_boot)
                .is_none_or(|age| age >= 2000)
            || now.checked_sub(began_wall).is_none_or(|age| age >= 2000)
            || started.elapsed() >= Duration::from_secs(2)
        {
            return Err(invalid());
        }
        let observation = linura_observation::ObservationEnvelope {
            provider: linura_core::ProviderId::new(linura_observation::DISPLAY_RECOVERY_PROVIDER)
                .map_err(|_| invalid())?,
            capability: linura_core::CapabilityId::new(
                linura_observation::DISPLAY_ORDINARY_ROOT_RETIREMENT_CAPABILITY,
            )
            .map_err(|_| invalid())?,
            resource,
            authority: linura_observation::ObservationAuthority::NativeApi,
            observed_at_unix_ms: began_wall,
            valid_for_ms: 2000,
            sequence,
            attributes: facts.attributes(),
        };
        DisplayOrdinaryRootRetirementFacts::from_envelope(&observation, scope, now)
            .map_err(|_| invalid())?;
        Ok(observation)
    }

    pub(crate) fn observe_ordinary_display_original_before(
        &self,
        scope: &linura_core::DisplayOrdinaryReleaseScope,
        sequence: u64,
        deadline: Instant,
    ) -> Result<linura_observation::ObservationEnvelope, String> {
        use linura_observation::DisplayOrdinaryOriginalFacts;
        let started = crate::bus::probe_started_before(deadline)?;
        self.require_role_started(NativeSessionRole::Control, started)?;
        let invalid = || "original completion lifetime unavailable; no reconstruction".to_owned();
        let report = |stage: &'static str| {
            move |_: &String| {
                let _ = writeln!(io::stderr(), "linura-s21-display: {stage}");
            }
        };
        if sequence == 0 || crate::owner::current_boot()? != *scope.topology().session().boot() {
            return Err(invalid());
        }
        let began_boot = crate::owner::boot_ms()?;
        let began_wall = crate::owner::unix_ms()?;
        let identity = self
            .trusted_service(NativeSessionRole::DisplayProtection, started)
            .inspect_err(report("control-ordinary-root-peer"))?;
        let resource = scope.resource_id().map_err(|_| invalid())?;
        let reply = self
            .call(
                &identity.sender,
                "/org/linura/DisplayProtection1",
                "org.linura.DisplayProtection1",
                "ReadOrdinaryOriginal",
                &(resource.as_str(),),
                started,
            )
            .inspect_err(report("control-ordinary-root-call"))?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != identity.sender)
            || reply.body().signature().to_string() != "ay"
            || reply.body().len() > crate::bus::MAX_DISPLAY_REPLY_BYTES + 32
        {
            return Err(invalid());
        }
        let (bytes,): (Vec<u8>,) = reply.body().deserialize().map_err(|_| invalid())?;
        let facts = crate::NativeDisplayRecoveryCheckpoint::ordinary_original_facts(&bytes, scope)
            .inspect_err(report("control-ordinary-root-checkpoint"))?;
        if self
            .trusted_service(NativeSessionRole::DisplayProtection, started)
            .inspect_err(report("control-ordinary-root-recheck"))?
            != identity
            || crate::owner::current_boot()? != *scope.topology().session().boot()
        {
            let _ = writeln!(
                io::stderr(),
                "linura-s21-display: control-ordinary-root-identity"
            );
            return Err(invalid());
        }
        let end_boot = crate::owner::boot_ms()?;
        let now = crate::owner::unix_ms()?;
        if began_boot == 0
            || began_wall == 0
            || end_boot
                .checked_sub(began_boot)
                .is_none_or(|age| age >= 2000)
            || now.checked_sub(began_wall).is_none_or(|age| age >= 2000)
            || started.elapsed() >= Duration::from_secs(2)
        {
            let _ = writeln!(
                io::stderr(),
                "linura-s21-display: control-ordinary-root-budget"
            );
            return Err(invalid());
        }
        let observation = linura_observation::ObservationEnvelope {
            provider: linura_core::ProviderId::new(linura_observation::DISPLAY_RECOVERY_PROVIDER)
                .map_err(|_| invalid())?,
            capability: linura_core::CapabilityId::new(
                linura_observation::DISPLAY_ORDINARY_ORIGINAL_CAPABILITY,
            )
            .map_err(|_| invalid())?,
            resource,
            authority: linura_observation::ObservationAuthority::NativeApi,
            observed_at_unix_ms: began_wall,
            valid_for_ms: 2000,
            sequence,
            attributes: facts.attributes(),
        };
        DisplayOrdinaryOriginalFacts::from_envelope(&observation, scope, now)
            .map_err(|_| invalid())?;
        Ok(observation)
    }

    pub(crate) fn observe_original_display_power_retirement(
        &self,
        scope: &linura_core::DisplayRecoveryScope,
        sequence: u64,
    ) -> Result<linura_observation::ObservationEnvelope, String> {
        use linura_observation::DisplayOriginalPowerRetirementFacts;
        use sha2::Digest;
        self.require_role(NativeSessionRole::Control)?;
        let invalid = || "original completion lifetime unavailable; no reconstruction".to_owned();
        if sequence == 0 || crate::owner::current_boot()? != *scope.replacement().session().boot() {
            return Err(invalid());
        }
        let started = Instant::now();
        let began_boot = crate::owner::boot_ms()?;
        let began_wall = crate::owner::unix_ms()?;
        let identity = self.trusted_service(NativeSessionRole::DisplayProtection, started)?;
        let resource = scope.resource_id().map_err(|_| invalid())?;
        let reply = self.call(
            &identity.sender,
            "/org/linura/DisplayProtection1",
            "org.linura.DisplayProtection1",
            "ReadPowerRetirement",
            &(resource.as_str(),),
            started,
        )?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != identity.sender)
            || !crate::bus::has_output_signature(&reply, "ayu")
            || reply.body().len() > crate::MAX_NATIVE_DISPLAY_POWER_RETIREMENT + 32
        {
            return Err(invalid());
        }
        let (bytes, phase): (Vec<u8>, u32) = reply.body().deserialize().map_err(|_| invalid())?;
        if !matches!(phase, 1 | 2) {
            return Err(invalid());
        }
        let record = crate::NativeDisplayPowerRetirementPreparation::decode(&bytes)?;
        let facts = DisplayOriginalPowerRetirementFacts::new(
            scope.clone(),
            ComponentDigest::from_bytes(sha2::Sha256::digest(&bytes).into()).to_hex(),
            ComponentDigest::from_bytes(
                sha2::Sha256::digest(record.parent().canonical_bytes()).into(),
            )
            .to_hex(),
            record.preparation_digest().to_hex(),
            record.checkpoint_digest().to_hex(),
            phase == 2,
        )
        .map_err(|_| invalid())?;
        if record.parent().frames().scope() != scope
            || self.trusted_service(NativeSessionRole::DisplayProtection, started)? != identity
            || crate::owner::current_boot()? != *scope.replacement().session().boot()
        {
            return Err(invalid());
        }
        let end_boot = crate::owner::boot_ms()?;
        let now = crate::owner::unix_ms()?;
        if began_boot == 0
            || began_wall == 0
            || end_boot
                .checked_sub(began_boot)
                .is_none_or(|age| age >= 2000)
            || now.checked_sub(began_wall).is_none_or(|age| age >= 2000)
            || started.elapsed() >= Duration::from_secs(2)
        {
            return Err(invalid());
        }
        let observation = linura_observation::ObservationEnvelope {
            provider: linura_core::ProviderId::new(linura_observation::DISPLAY_RECOVERY_PROVIDER)
                .map_err(|_| invalid())?,
            capability: linura_core::CapabilityId::new(
                linura_observation::DISPLAY_ORIGINAL_POWER_RETIREMENT_CAPABILITY,
            )
            .map_err(|_| invalid())?,
            resource,
            authority: linura_observation::ObservationAuthority::NativeApi,
            observed_at_unix_ms: began_wall,
            valid_for_ms: 2000,
            sequence,
            attributes: facts.attributes(),
        };
        DisplayOriginalPowerRetirementFacts::from_envelope(&observation, scope, now)
            .map_err(|_| invalid())?;
        Ok(observation)
    }

    pub(crate) fn observe_ordinary_display_power_retirement(
        &self,
        scope: &linura_core::DisplayOrdinaryReleaseScope,
        sequence: u64,
    ) -> Result<linura_observation::ObservationEnvelope, String> {
        use linura_observation::DisplayOrdinaryPowerRetirementFacts;
        use sha2::Digest;
        self.require_role(NativeSessionRole::Control)?;
        let invalid = || "original completion lifetime unavailable; no reconstruction".to_owned();
        if sequence == 0 || crate::owner::current_boot()? != *scope.topology().session().boot() {
            return Err(invalid());
        }
        let started = Instant::now();
        let began_boot = crate::owner::boot_ms()?;
        let began_wall = crate::owner::unix_ms()?;
        let identity = self.trusted_service(NativeSessionRole::DisplayProtection, started)?;
        let resource = scope.resource_id().map_err(|_| invalid())?;
        let reply = self.call(
            &identity.sender,
            "/org/linura/DisplayProtection1",
            "org.linura.DisplayProtection1",
            "ReadOrdinaryPowerRetirement",
            &(resource.as_str(),),
            started,
        )?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != identity.sender)
            || !crate::bus::has_output_signature(&reply, "ayu")
            || reply.body().len() > crate::MAX_NATIVE_DISPLAY_ORDINARY_POWER + 32
        {
            return Err(invalid());
        }
        let (bytes, phase): (Vec<u8>, u32) = reply.body().deserialize().map_err(|_| invalid())?;
        if !matches!(phase, 1 | 2) {
            return Err(invalid());
        }
        let record = crate::NativeDisplayOrdinaryPowerPreparation::decode(&bytes)?;
        let facts = DisplayOrdinaryPowerRetirementFacts::new(
            scope.clone(),
            ComponentDigest::from_bytes(sha2::Sha256::digest(&bytes).into()).to_hex(),
            ComponentDigest::from_bytes(
                sha2::Sha256::digest(record.parent().canonical_bytes()).into(),
            )
            .to_hex(),
            record.preparation_digest().to_hex(),
            record.checkpoint_digest().to_hex(),
            phase == 2,
        )
        .map_err(|_| invalid())?;
        if record.parent().frames().scope() != scope
            || self.trusted_service(NativeSessionRole::DisplayProtection, started)? != identity
            || crate::owner::current_boot()? != *scope.topology().session().boot()
        {
            return Err(invalid());
        }
        let end_boot = crate::owner::boot_ms()?;
        let now = crate::owner::unix_ms()?;
        if began_boot == 0
            || began_wall == 0
            || end_boot
                .checked_sub(began_boot)
                .is_none_or(|age| age >= 2000)
            || now.checked_sub(began_wall).is_none_or(|age| age >= 2000)
            || started.elapsed() >= Duration::from_secs(2)
        {
            return Err(invalid());
        }
        let observation = linura_observation::ObservationEnvelope {
            provider: linura_core::ProviderId::new(linura_observation::DISPLAY_RECOVERY_PROVIDER)
                .map_err(|_| invalid())?,
            capability: linura_core::CapabilityId::new(
                linura_observation::DISPLAY_ORDINARY_POWER_RETIREMENT_CAPABILITY,
            )
            .map_err(|_| invalid())?,
            resource,
            authority: linura_observation::ObservationAuthority::NativeApi,
            observed_at_unix_ms: began_wall,
            valid_for_ms: 2000,
            sequence,
            attributes: facts.attributes(),
        };
        DisplayOrdinaryPowerRetirementFacts::from_envelope(&observation, scope, now)
            .map_err(|_| invalid())?;
        Ok(observation)
    }

    pub(crate) fn observe_display_successor(
        &self,
        scope: &linura_core::DisplayRecoveryScope,
        sequence: u64,
    ) -> Result<linura_observation::ObservationEnvelope, String> {
        use linura_observation::{DisplaySuccessorFacts, DisplaySuccessorLineage};
        use sha2::Digest;
        self.require_role(NativeSessionRole::Control)?;
        let invalid = || "original successor lifetime unavailable; no reconstruction".to_owned();
        if sequence == 0 || crate::owner::current_boot()? != *scope.replacement().session().boot() {
            return Err(invalid());
        }
        let started = Instant::now();
        let began_boot = crate::owner::boot_ms()?;
        let began_wall = crate::owner::unix_ms()?;
        let identity = self.trusted_service(NativeSessionRole::DisplayProtection, started)?;
        let resource = scope.resource_id().map_err(|_| invalid())?;
        let reply = self.call(
            &identity.sender,
            "/org/linura/DisplayProtection1",
            "org.linura.DisplayProtection1",
            "ReadSuccessor",
            &(resource.as_str(),),
            started,
        )?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != identity.sender)
            || !crate::bus::has_output_signature(&reply, "ayb")
            || reply.body().len() > crate::MAX_NATIVE_DISPLAY_SUCCESSOR_PREPARATION + 64
        {
            return Err(invalid());
        }
        let (bytes, spent): (Vec<u8>, bool) = reply.body().deserialize().map_err(|_| invalid())?;
        let record = crate::NativeDisplaySuccessorPreparation::decode(&bytes)?;
        let old = record.parent().parent().parent().parent().parent().parent();
        if old.frames().scope() != scope
            || self.trusted_service(NativeSessionRole::DisplayProtection, started)? != identity
            || crate::owner::current_boot()? != *scope.replacement().session().boot()
        {
            return Err(invalid());
        }
        let facts = DisplaySuccessorFacts::new(
            scope.clone(),
            DisplaySuccessorLineage {
                record: record.record_digest().to_hex(),
                released_parent: ComponentDigest::from_bytes(
                    sha2::Sha256::digest(record.parent().canonical_bytes()).into(),
                )
                .to_hex(),
                checkpoint: record.checkpoint_digest().to_hex(),
                native_guard: record.source_guard().to_hex(),
                transaction: record.binding().transaction_id.clone(),
                effect: record.binding().effect_digest.to_hex(),
                dispatch: record.binding().dispatch_digest.to_hex(),
            },
            spent,
        )
        .map_err(|_| invalid())?;
        let end_boot = crate::owner::boot_ms()?;
        let now = crate::owner::unix_ms()?;
        if began_boot == 0
            || began_wall == 0
            || end_boot
                .checked_sub(began_boot)
                .is_none_or(|age| age >= 2000)
            || now.checked_sub(began_wall).is_none_or(|age| age >= 2000)
            || started.elapsed() >= Duration::from_secs(2)
        {
            return Err(invalid());
        }
        let observation = linura_observation::ObservationEnvelope {
            provider: linura_core::ProviderId::new(linura_observation::DISPLAY_RECOVERY_PROVIDER)
                .map_err(|_| invalid())?,
            capability: linura_core::CapabilityId::new(
                linura_observation::DISPLAY_SUCCESSOR_CAPABILITY,
            )
            .map_err(|_| invalid())?,
            resource,
            authority: linura_observation::ObservationAuthority::NativeApi,
            observed_at_unix_ms: began_wall,
            valid_for_ms: 2000,
            sequence,
            attributes: facts.attributes(),
        };
        DisplaySuccessorFacts::from_envelope(&observation, scope, now).map_err(|_| invalid())?;
        Ok(observation)
    }

    pub(crate) fn observe_ordinary_display_successor(
        &self,
        scope: &linura_core::DisplayOrdinaryReleaseScope,
        sequence: u64,
    ) -> Result<linura_observation::ObservationEnvelope, String> {
        use linura_observation::{DisplayOrdinarySuccessorFacts, DisplaySuccessorLineage};
        use sha2::Digest;
        self.require_role(NativeSessionRole::Control)?;
        let invalid = || "ordinary successor lifetime unavailable; no reconstruction".to_owned();
        if sequence == 0 || crate::owner::current_boot()? != *scope.topology().session().boot() {
            return Err(invalid());
        }
        let started = Instant::now();
        let began_boot = crate::owner::boot_ms()?;
        let began_wall = crate::owner::unix_ms()?;
        let identity = self.trusted_service(NativeSessionRole::DisplayProtection, started)?;
        let resource = scope.resource_id().map_err(|_| invalid())?;
        let reply = self.call(
            &identity.sender,
            "/org/linura/DisplayProtection1",
            "org.linura.DisplayProtection1",
            "ReadOrdinarySuccessor",
            &(resource.as_str(),),
            started,
        )?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != identity.sender)
            || !crate::bus::has_output_signature(&reply, "ayb")
            || reply.body().len() > crate::MAX_NATIVE_DISPLAY_ORDINARY_SUCCESSOR_PREPARATION + 64
        {
            return Err(invalid());
        }
        let (bytes, spent): (Vec<u8>, bool) = reply.body().deserialize().map_err(|_| invalid())?;
        let record = crate::NativeDisplayOrdinarySuccessorPreparation::decode(&bytes)?;
        let old = record.parent().parent().parent().parent().parent().parent();
        if old.frames().scope() != scope
            || self.trusted_service(NativeSessionRole::DisplayProtection, started)? != identity
            || crate::owner::current_boot()? != *scope.topology().session().boot()
        {
            return Err(invalid());
        }
        let facts = DisplayOrdinarySuccessorFacts::new(
            scope.clone(),
            DisplaySuccessorLineage {
                record: record.record_digest().to_hex(),
                released_parent: ComponentDigest::from_bytes(
                    sha2::Sha256::digest(record.parent().canonical_bytes()).into(),
                )
                .to_hex(),
                checkpoint: record.checkpoint_digest().to_hex(),
                native_guard: record.source_guard().to_hex(),
                transaction: record.binding().transaction_id.clone(),
                effect: record.binding().effect_digest.to_hex(),
                dispatch: record.binding().dispatch_digest.to_hex(),
            },
            spent,
        )
        .map_err(|_| invalid())?;
        let end_boot = crate::owner::boot_ms()?;
        let now = crate::owner::unix_ms()?;
        if began_boot == 0
            || began_wall == 0
            || end_boot
                .checked_sub(began_boot)
                .is_none_or(|age| age >= 2000)
            || now.checked_sub(began_wall).is_none_or(|age| age >= 2000)
            || started.elapsed() >= Duration::from_secs(2)
        {
            return Err(invalid());
        }
        let observation = linura_observation::ObservationEnvelope {
            provider: linura_core::ProviderId::new(linura_observation::DISPLAY_RECOVERY_PROVIDER)
                .map_err(|_| invalid())?,
            capability: linura_core::CapabilityId::new(
                linura_observation::DISPLAY_ORDINARY_SUCCESSOR_CAPABILITY,
            )
            .map_err(|_| invalid())?,
            resource,
            authority: linura_observation::ObservationAuthority::NativeApi,
            observed_at_unix_ms: began_wall,
            valid_for_ms: 2000,
            sequence,
            attributes: facts.attributes(),
        };
        DisplayOrdinarySuccessorFacts::from_envelope(&observation, scope, now)
            .map_err(|_| invalid())?;
        Ok(observation)
    }

    pub(crate) fn observe_original_display_final_retirement(
        &self,
        scope: &linura_core::DisplayRecoveryScope,
        sequence: u64,
    ) -> Result<linura_observation::ObservationEnvelope, String> {
        use linura_observation::DisplayOriginalFinalRetirementFacts;
        use sha2::Digest;
        self.require_role(NativeSessionRole::Control)?;
        let invalid = || "original completion lifetime unavailable; no reconstruction".to_owned();
        if sequence == 0 || crate::owner::current_boot()? != *scope.replacement().session().boot() {
            return Err(invalid());
        }
        let started = Instant::now();
        let began_boot = crate::owner::boot_ms()?;
        let began_wall = crate::owner::unix_ms()?;
        let identity = self.trusted_service(NativeSessionRole::DisplayProtection, started)?;
        let resource = scope.resource_id().map_err(|_| invalid())?;
        let reply = self.call(
            &identity.sender,
            "/org/linura/DisplayProtection1",
            "org.linura.DisplayProtection1",
            "ReadFinalRetirement",
            &(resource.as_str(),),
            started,
        )?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != identity.sender)
            || !crate::bus::has_output_signature(&reply, "ayuay")
            || reply.body().len() > 2 * crate::MAX_NATIVE_DISPLAY_FINAL_RETIREMENT + 1024
        {
            return Err(invalid());
        }
        let (bytes, phase, completed): (Vec<u8>, u32, Vec<u8>) =
            reply.body().deserialize().map_err(|_| invalid())?;
        if !matches!(phase, 1..=3) {
            return Err(invalid());
        }
        let record = crate::NativeDisplayFinalRetirementPreparation::decode(&bytes)?;
        let completed = if phase == 3 {
            let retained = crate::NativeDisplayReleasedCurrentRecord::decode(&completed)?;
            if retained.parent().canonical_bytes() != bytes {
                return Err(invalid());
            }
            Some(linura_observation::DisplayReleasedCurrentLineage {
                record: ComponentDigest::from_bytes(sha2::Sha256::digest(&completed).into())
                    .to_hex(),
                verification: retained.verification_digest().to_hex(),
            })
        } else {
            if !completed.is_empty() {
                return Err(invalid());
            }
            None
        };
        let facts = DisplayOriginalFinalRetirementFacts::new(
            scope.clone(),
            linura_observation::DisplayFinalRetirementLineage {
                record: ComponentDigest::from_bytes(sha2::Sha256::digest(&bytes).into()).to_hex(),
                preparation: record.preparation_digest().to_hex(),
                verification: record.verification_digest().to_hex(),
                current_grant: record.parent().record_digest().to_hex(),
                committed_record: record.parent().committed_record_digest().to_hex(),
            },
            u64::from(phase),
            completed,
        )
        .map_err(|_| invalid())?;
        if record.parent().frames().scope() != scope
            || self.trusted_service(NativeSessionRole::DisplayProtection, started)? != identity
            || crate::owner::current_boot()? != *scope.replacement().session().boot()
        {
            return Err(invalid());
        }
        let end_boot = crate::owner::boot_ms()?;
        let now = crate::owner::unix_ms()?;
        if began_boot == 0
            || began_wall == 0
            || end_boot
                .checked_sub(began_boot)
                .is_none_or(|age| age >= 2000)
            || now.checked_sub(began_wall).is_none_or(|age| age >= 2000)
            || started.elapsed() >= Duration::from_secs(2)
        {
            return Err(invalid());
        }
        let observation = linura_observation::ObservationEnvelope {
            provider: linura_core::ProviderId::new(linura_observation::DISPLAY_RECOVERY_PROVIDER)
                .map_err(|_| invalid())?,
            capability: linura_core::CapabilityId::new(
                linura_observation::DISPLAY_ORIGINAL_FINAL_RETIREMENT_CAPABILITY,
            )
            .map_err(|_| invalid())?,
            resource,
            authority: linura_observation::ObservationAuthority::NativeApi,
            observed_at_unix_ms: began_wall,
            valid_for_ms: 2000,
            sequence,
            attributes: facts.attributes(),
        };
        DisplayOriginalFinalRetirementFacts::from_envelope(&observation, scope, now)
            .map_err(|_| invalid())?;
        Ok(observation)
    }

    pub(crate) fn observe_ordinary_display_final_retirement(
        &self,
        scope: &linura_core::DisplayOrdinaryReleaseScope,
        sequence: u64,
    ) -> Result<linura_observation::ObservationEnvelope, String> {
        use linura_observation::DisplayOrdinaryFinalRetirementFacts;
        use sha2::Digest;
        self.require_role(NativeSessionRole::Control)?;
        let invalid = || "original completion lifetime unavailable; no reconstruction".to_owned();
        if sequence == 0 || crate::owner::current_boot()? != *scope.topology().session().boot() {
            return Err(invalid());
        }
        let started = Instant::now();
        let began_boot = crate::owner::boot_ms()?;
        let began_wall = crate::owner::unix_ms()?;
        let identity = self.trusted_service(NativeSessionRole::DisplayProtection, started)?;
        let resource = scope.resource_id().map_err(|_| invalid())?;
        let reply = self.call(
            &identity.sender,
            "/org/linura/DisplayProtection1",
            "org.linura.DisplayProtection1",
            "ReadOrdinaryFinalRetirement",
            &(resource.as_str(),),
            started,
        )?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != identity.sender)
            || !crate::bus::has_output_signature(&reply, "ayuay")
            || reply.body().len() > 2 * crate::MAX_NATIVE_DISPLAY_ORDINARY_FINAL + 1024
        {
            return Err(invalid());
        }
        let (bytes, phase, completed): (Vec<u8>, u32, Vec<u8>) =
            reply.body().deserialize().map_err(|_| invalid())?;
        if !matches!(phase, 1..=3) {
            return Err(invalid());
        }
        let record = crate::NativeDisplayOrdinaryFinalPreparation::decode(&bytes)?;
        let completed = if phase == 3 {
            let retained = crate::NativeDisplayOrdinaryReleasedRecord::decode(&completed)?;
            if retained.parent().canonical_bytes() != bytes {
                return Err(invalid());
            }
            Some(linura_observation::DisplayReleasedCurrentLineage {
                record: ComponentDigest::from_bytes(sha2::Sha256::digest(&completed).into())
                    .to_hex(),
                verification: retained.verification_digest().to_hex(),
            })
        } else {
            if !completed.is_empty() {
                return Err(invalid());
            }
            None
        };
        let facts = DisplayOrdinaryFinalRetirementFacts::new(
            scope.clone(),
            record.frames().clone(),
            linura_observation::DisplayFinalRetirementLineage {
                record: ComponentDigest::from_bytes(sha2::Sha256::digest(&bytes).into()).to_hex(),
                preparation: record.preparation_digest().to_hex(),
                verification: record.verification_digest().to_hex(),
                current_grant: record.parent().record_digest().to_hex(),
                committed_record: record.parent().committed_record_digest().to_hex(),
            },
            u64::from(phase),
            completed,
        )
        .map_err(|_| invalid())?;
        if record.parent().frames().scope() != scope
            || self.trusted_service(NativeSessionRole::DisplayProtection, started)? != identity
            || crate::owner::current_boot()? != *scope.topology().session().boot()
        {
            return Err(invalid());
        }
        let end_boot = crate::owner::boot_ms()?;
        let now = crate::owner::unix_ms()?;
        if began_boot == 0
            || began_wall == 0
            || end_boot
                .checked_sub(began_boot)
                .is_none_or(|age| age >= 2000)
            || now.checked_sub(began_wall).is_none_or(|age| age >= 2000)
            || started.elapsed() >= Duration::from_secs(2)
        {
            return Err(invalid());
        }
        let observation = linura_observation::ObservationEnvelope {
            provider: linura_core::ProviderId::new(linura_observation::DISPLAY_RECOVERY_PROVIDER)
                .map_err(|_| invalid())?,
            capability: linura_core::CapabilityId::new(
                linura_observation::DISPLAY_ORDINARY_FINAL_RETIREMENT_CAPABILITY,
            )
            .map_err(|_| invalid())?,
            resource,
            authority: linura_observation::ObservationAuthority::NativeApi,
            observed_at_unix_ms: began_wall,
            valid_for_ms: 2000,
            sequence,
            attributes: facts.attributes(),
        };
        DisplayOrdinaryFinalRetirementFacts::from_envelope(&observation, scope, now)
            .map_err(|_| invalid())?;
        Ok(observation)
    }

    pub(crate) fn observe_original_display_root_retirement_before(
        &self,
        scope: &linura_core::DisplayRecoveryScope,
        sequence: u64,
        deadline: Instant,
    ) -> Result<linura_observation::ObservationEnvelope, String> {
        use linura_observation::DisplayOriginalRootRetirementFacts;
        use sha2::Digest;
        let started = crate::bus::probe_started_before(deadline)?;
        self.require_role_started(NativeSessionRole::Control, started)?;
        let invalid = || "original completion lifetime unavailable; no reconstruction".to_owned();
        if sequence == 0 || crate::owner::current_boot()? != *scope.replacement().session().boot() {
            return Err(invalid());
        }
        let began_boot = crate::owner::boot_ms()?;
        let began_wall = crate::owner::unix_ms()?;
        let identity = self.trusted_service(NativeSessionRole::DisplayProtection, started)?;
        let resource = scope.resource_id().map_err(|_| invalid())?;
        let reply = self.call(
            &identity.sender,
            "/org/linura/DisplayProtection1",
            "org.linura.DisplayProtection1",
            "ReadRootPower",
            &(resource.as_str(),),
            started,
        )?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != identity.sender)
            || !crate::bus::has_output_signature(&reply, "ayayayb")
            || reply.body().len()
                > crate::MAX_NATIVE_DISPLAY_ROOT_RETIREMENT
                    + crate::MAX_NATIVE_DISPLAY_CURRENT_COMMIT
                    + 384 * 1024
                    + 160
        {
            return Err(invalid());
        }
        let (bytes, preimage, current_grant, retired): (Vec<u8>, Vec<u8>, Vec<u8>, bool) =
            reply.body().deserialize().map_err(|_| invalid())?;
        if !retired {
            return Err(invalid());
        }
        let record = crate::NativeDisplayRootRetirementPreparation::decode(&bytes)?;
        let completion = record.parent().parent();
        let facts = DisplayOriginalRootRetirementFacts::new(
            linura_observation::DisplayRootRetirementLineage {
                record: ComponentDigest::from_bytes(
                    sha2::Sha256::digest(record.canonical_bytes()).into(),
                )
                .to_hex(),
                preparation: record.preparation_digest().to_hex(),
                verification: record.verification_digest().to_hex(),
                power_record: ComponentDigest::from_bytes(
                    sha2::Sha256::digest(record.parent().canonical_bytes()).into(),
                )
                .to_hex(),
            },
            crate::NativeDisplayRecoveryCheckpoint::original_protection_facts(&preimage, scope)?,
            linura_observation::DisplayOriginalCompletionFacts::new(
                linura_observation::DisplayCompletionLineage {
                    record: ComponentDigest::from_bytes(
                        sha2::Sha256::digest(completion.canonical_bytes()).into(),
                    )
                    .to_hex(),
                    preparation: completion.preparation_digest().to_hex(),
                    verification: completion.verification_digest().to_hex(),
                    material: completion.parent().terminal().material().into(),
                },
                completion.frames().clone(),
            )
            .map_err(|_| invalid())?,
            if current_grant.is_empty() {
                None
            } else {
                let grant = crate::NativeDisplayCurrentCommitPreparation::decode(&current_grant)?;
                if grant.parent().canonical_bytes() != bytes {
                    return Err(invalid());
                }
                Some(linura_observation::DisplayCurrentGrantLineage {
                    record: ComponentDigest::from_bytes(
                        sha2::Sha256::digest(&current_grant).into(),
                    )
                    .to_hex(),
                    preparation: grant.preparation_digest().to_hex(),
                    committed_record: grant.committed_record_digest().to_hex(),
                })
            },
        )
        .map_err(|_| invalid())?;
        if record.frames().scope() != scope
            || self.trusted_service(NativeSessionRole::DisplayProtection, started)? != identity
            || crate::owner::current_boot()? != *scope.replacement().session().boot()
        {
            return Err(invalid());
        }
        let end_boot = crate::owner::boot_ms()?;
        let now = crate::owner::unix_ms()?;
        let observed_at_unix_ms = original_display_timestamp(
            started,
            Instant::now(),
            began_boot,
            Some(began_wall),
            end_boot,
            now,
        )
        .map_err(|_| invalid())?;
        let observation = linura_observation::ObservationEnvelope {
            provider: linura_core::ProviderId::new(linura_observation::DISPLAY_RECOVERY_PROVIDER)
                .map_err(|_| invalid())?,
            capability: linura_core::CapabilityId::new(
                linura_observation::DISPLAY_ORIGINAL_ROOT_RETIREMENT_CAPABILITY,
            )
            .map_err(|_| invalid())?,
            resource,
            authority: linura_observation::ObservationAuthority::NativeApi,
            observed_at_unix_ms,
            valid_for_ms: 2000,
            sequence,
            attributes: facts.attributes(),
        };
        DisplayOriginalRootRetirementFacts::from_envelope(&observation, scope, now)
            .map_err(|_| invalid())?;
        if started.elapsed() >= crate::bus::PROBE_BUDGET {
            return Err("original display observation deadline expired".into());
        }
        Ok(observation)
    }

    pub(crate) fn observe_original_display_finalization_before(
        &self,
        scope: &linura_core::DisplayRecoveryScope,
        sequence: u64,
        deadline: Instant,
    ) -> Result<linura_observation::ObservationEnvelope, String> {
        let started = crate::bus::probe_started_before(deadline)?;
        if sequence == 0 || crate::owner::current_boot()? != *scope.replacement().session().boot() {
            return Err("original finalization observation scope unavailable".into());
        }
        let began_boot = crate::owner::boot_ms()?;
        let identity = self.attest_service(
            NativeSessionRole::DisplayProtection,
            Some(NativeSessionRole::Control),
            started,
        )?;
        let resource = scope.resource_id().map_err(|e| e.to_string())?;
        let reply = self.call(
            &identity.sender,
            "/org/linura/DisplayProtection1",
            "org.linura.DisplayProtection1",
            "ReadFinalization",
            &(resource.as_str(),),
            started,
        )?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != identity.sender)
            || !crate::bus::has_output_signature(&reply, "ayuay")
        {
            return Err("original finalization observation peer or signature differs".into());
        }
        // This reply remains within the ordinary 64KiB transport limit; no
        // display-preimage size exception or another probe clock is introduced.
        let (restoration, phase, terminal): (Vec<u8>, u32, Vec<u8>) = reply
            .body()
            .deserialize()
            .map_err(|_| "original finalization observation reply is malformed")?;
        let facts = crate::original_display_observer::finalization_facts(
            scope,
            &restoration,
            phase,
            &terminal,
        )?;
        if self.trusted_service(NativeSessionRole::DisplayProtection, started)? != identity
            || crate::owner::current_boot()? != *scope.replacement().session().boot()
        {
            return Err(
                "original finalization service changed; no admission reconstruction".into(),
            );
        }
        let now_boot = crate::owner::boot_ms()?;
        let now = crate::owner::unix_ms()?;
        let observed_at_unix_ms =
            original_display_timestamp(started, Instant::now(), began_boot, None, now_boot, now)?;
        let observation = linura_observation::ObservationEnvelope {
            provider: linura_core::ProviderId::new(linura_observation::DISPLAY_RECOVERY_PROVIDER)
                .map_err(|e| e.to_string())?,
            capability: linura_core::CapabilityId::new(
                linura_observation::DISPLAY_ORIGINAL_FINALIZATION_CAPABILITY,
            )
            .map_err(|e| e.to_string())?,
            resource,
            authority: linura_observation::ObservationAuthority::NativeApi,
            observed_at_unix_ms,
            valid_for_ms: 2000,
            sequence,
            attributes: facts.attributes(),
        };
        linura_observation::DisplayOriginalFinalizationFacts::from_envelope(
            &observation,
            scope,
            now,
        )
        .map_err(|e| e.to_string())?;
        if started.elapsed() >= crate::bus::PROBE_BUDGET {
            return Err("original finalization observation deadline expired".into());
        }
        Ok(observation)
    }

    pub(crate) fn observe_original_display_protection_before(
        &self,
        scope: &linura_core::DisplayRecoveryScope,
        sequence: u64,
        deadline: Instant,
    ) -> Result<linura_observation::ObservationEnvelope, String> {
        let started = crate::bus::probe_started_before(deadline)?;
        if sequence == 0 || crate::owner::current_boot()? != *scope.replacement().session().boot() {
            return Err("original display protection observation scope unavailable".into());
        }
        let began_boot = crate::owner::boot_ms()?;
        let identity = self.attest_service(
            NativeSessionRole::DisplayProtection,
            Some(NativeSessionRole::Control),
            started,
        )?;
        let resource = scope.resource_id().map_err(|e| e.to_string())?;
        let reply = self.call_classified(
            &identity.sender,
            "/org/linura/DisplayProtection1",
            "org.linura.DisplayProtection1",
            "ReadOriginal",
            &(resource.as_str(),),
            started,
        );
        if matches!(
            reply,
            Err(crate::bus::NativeCallError::RestorationCompositorExited)
        ) && (self.trusted_service(NativeSessionRole::DisplayProtection, started)? != identity
            || crate::owner::current_boot()? != *scope.replacement().session().boot()
            || started.elapsed() >= crate::bus::PROBE_BUDGET)
        {
            return Err("original protection denial source changed or expired".into());
        }
        let reply = reply.map_err(crate::bus::NativeCallError::label)?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != identity.sender)
            || reply.body().signature().to_string() != "ay"
        {
            return Err("original display protection observation peer or signature differs".into());
        }
        let (payload,): (Vec<u8>,) = reply
            .body()
            .deserialize()
            .map_err(|_| "original checkpoint observation reply is malformed")?;
        let facts =
            crate::NativeDisplayRecoveryCheckpoint::original_protection_facts(&payload, scope)?;
        if self.trusted_service(NativeSessionRole::DisplayProtection, started)? != identity
            || crate::owner::current_boot()? != *scope.replacement().session().boot()
        {
            return Err("original protection service changed; no witness reacquisition".into());
        }
        let now_boot = crate::owner::boot_ms()?;
        let now = crate::owner::unix_ms()?;
        let observed_at_unix_ms =
            original_display_timestamp(started, Instant::now(), began_boot, None, now_boot, now)?;
        let observation = linura_observation::ObservationEnvelope {
            provider: linura_core::ProviderId::new(linura_observation::DISPLAY_RECOVERY_PROVIDER)
                .map_err(|e| e.to_string())?,
            capability: linura_core::CapabilityId::new(
                linura_observation::DISPLAY_ORIGINAL_PROTECTION_CAPABILITY,
            )
            .map_err(|e| e.to_string())?,
            resource,
            authority: linura_observation::ObservationAuthority::NativeApi,
            observed_at_unix_ms,
            valid_for_ms: 2000,
            sequence,
            attributes: facts.attributes(),
        };
        linura_observation::DisplayOriginalProtectionFacts::from_envelope(&observation, scope, now)
            .map_err(|e| e.to_string())?;
        if started.elapsed() >= crate::bus::PROBE_BUDGET {
            return Err("original display observation deadline expired".into());
        }
        Ok(observation)
    }
    fn display_protection_call<B: serde::Serialize + zbus::zvariant::DynamicType>(
        &self,
        method: &str,
        body: &B,
    ) -> Result<(), String> {
        let report_begin = |stage: &str| {
            if method == "Begin" {
                let _ = writeln!(io::stderr(), "linura-s21-display: {stage}");
            }
        };
        self.require_role(NativeSessionRole::Executor)
            .inspect_err(|_| report_begin("executor-begin-role"))?;
        let started = Instant::now();
        let identity = self
            .trusted_service(NativeSessionRole::DisplayProtection, started)
            .inspect_err(|_| report_begin("executor-begin-root-peer"))?;
        let reply = self
            .call(
                &identity.sender,
                "/org/linura/DisplayProtection1",
                "org.linura.DisplayProtection1",
                method,
                body,
                started,
            )
            .inspect_err(|_| report_begin("executor-begin-call"))?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != identity.sender)
            || reply.body().signature().to_string() != "b"
        {
            report_begin("executor-begin-reply");
            return Err("display protection peer or reply is unavailable".into());
        }
        let (verified,): (bool,) = reply.body().deserialize().map_err(|_| {
            report_begin("executor-begin-reply");
            "display protection reply is malformed"
        })?;
        if !verified
            || self
                .trusted_service(NativeSessionRole::DisplayProtection, started)
                .inspect_err(|_| report_begin("executor-begin-recheck"))?
                != identity
        {
            report_begin("executor-begin-recheck");
            return Err("original display protection is unavailable; no retry".into());
        }
        Ok(())
    }

    pub fn begin_display_protection(&self, dispatch: &ComponentDigest) -> Result<(), String> {
        self.display_protection_call("Begin", &(dispatch.to_hex(),))
    }

    pub fn reserve_display_protection(
        &self,
        record: &crate::NativeDisplayRecoveryCheckpoint,
    ) -> Result<(), String> {
        self.display_protection_call("Reserve", &(record.canonical_bytes(),))
    }

    /// Reserve exactly once after Control's fresh prepared handoff. This
    /// private endpoint remains adapter data; the native recipient must match
    /// its kernel peer to the continuously retained original startup lease.
    /// This API never retries an ambiguous call or reconstructs a lost grant.
    pub fn reserve_display_restoration(
        &self,
        record: &crate::NativeDisplayRestorationReservation,
        dispatch_deadline_unix_ms: u64,
        sampled_boot_ms: u64,
    ) -> Result<std::os::fd::OwnedFd, String> {
        self.reserve_display_grant(
            NativeSessionRole::Executor,
            "ReserveRestoration",
            &record.canonical_bytes(),
            dispatch_deadline_unix_ms,
            sampled_boot_ms,
        )
    }

    fn reserve_display_grant(
        &self,
        role: NativeSessionRole,
        method: &'static str,
        bytes: &[u8],
        dispatch_deadline_unix_ms: u64,
        sampled_boot_ms: u64,
    ) -> Result<std::os::fd::OwnedFd, String> {
        self.reserve_display_grant_body(
            role,
            method,
            &(bytes, dispatch_deadline_unix_ms, sampled_boot_ms),
            None,
        )
    }

    pub(crate) fn reserve_kept_adoption_grant(
        &self,
        record: &crate::NativeKeptAdoptionCheckpoint,
    ) -> Result<std::os::fd::OwnedFd, String> {
        self.reserve_display_grant_body(
            NativeSessionRole::Executor,
            "ReserveKeptAdoption",
            &(record.canonical_bytes(),),
            None,
        )
    }

    fn reserve_display_grant_body<B: serde::Serialize + zbus::zvariant::DynamicType>(
        &self,
        role: NativeSessionRole,
        method: &'static str,
        body: &B,
        window: Option<OriginalReleaseWindow>,
    ) -> Result<std::os::fd::OwnedFd, String> {
        let started = if let Some(window) = window {
            self.require_role_started(role, window.started)?;
            window.started
        } else {
            self.require_role(role)?;
            Instant::now()
        };
        let identity = self.trusted_service(NativeSessionRole::DisplayProtection, started)?;
        if let Some(window) = window {
            window.require_current()?;
        }
        let reply = self.call(
            &identity.sender,
            "/org/linura/DisplayProtection1",
            "org.linura.DisplayProtection1",
            method,
            body,
            started,
        )?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != identity.sender)
            || reply.body().signature().to_string() != "h"
        {
            return Err("original restoration grant peer or signature differs; no retry".into());
        }
        let (descriptor,): (zbus::zvariant::OwnedFd,) = reply
            .body()
            .deserialize()
            .map_err(|_| "original restoration grant is malformed; no retry")?;
        let descriptor: std::os::fd::OwnedFd = descriptor.into();
        let peer = rustix::net::sockopt::socket_peercred(&descriptor)
            .map_err(|_| "original restoration grant has no authenticated kernel peer")?;
        if peer.uid.as_raw() != 0
            || peer.pid.as_raw_nonzero().get() as u32 != identity.pid
            || self.trusted_service(NativeSessionRole::DisplayProtection, started)? != identity
        {
            return Err("original restoration grant service changed; no reconnection".into());
        }
        if let Some(window) = window {
            window.require_current()?;
        }
        Ok(descriptor)
    }

    /// Root's exclusive durable terminal reservation and native-only channel.
    /// The channel offers no retirement, release or ordinary admission.
    /// Actual original protection remains mandatory; ambiguous calls never retry.
    pub fn reserve_display_finalization(
        &self,
        record: &crate::NativeDisplayFinalizationReservation,
        dispatch_deadline_unix_ms: u64,
        sampled_boot_ms: u64,
    ) -> Result<std::os::fd::OwnedFd, String> {
        self.reserve_display_grant(
            NativeSessionRole::Executor,
            "ReserveFinalization",
            &record.canonical_bytes(),
            dispatch_deadline_unix_ms,
            sampled_boot_ms,
        )
    }

    /// Transfer exactly one original Root native release grant only to the
    /// trusted Control adapter after a separately durable one-use decision.
    /// Root independently authenticates the actual original compositor peer
    /// and persists LNRX before acknowledging the native spend. This does not
    /// release any physical, S17, input, power or startup fence.
    pub(crate) fn reserve_control_native_release_grant(
        &self,
        record: &crate::NativeDisplayRetirementPreparation,
        window: OriginalReleaseWindow,
        sampled_boot_ms: u64,
    ) -> Result<std::os::fd::OwnedFd, String> {
        self.reserve_display_grant_body(
            NativeSessionRole::Control,
            "ReserveNativeReleaseGrant",
            &(
                record.canonical_bytes().as_slice(),
                window.expiry,
                sampled_boot_ms,
            ),
            Some(window),
        )
    }

    /// A Control-only, exact-original Root handoff. Its caller must already
    /// have durably retained its one-use terminal retirement preparation and
    /// independently revalidated terminal quiescence. This adapter derives
    /// native binding bytes from Root's OWN retained file, not reconstructed
    /// approval or client-selected execution material. Neither RPC releases
    /// native/S17/input/power fences.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_root_retired_held(
        &self,
        material: &str,
        terminal_transaction: &str,
        terminal_dispatch: &str,
        control_state_version: u64,
        control_binding: ComponentDigest,
        control_observation: ComponentDigest,
        expires_at_unix_ms: u64,
    ) -> Result<(), String> {
        let window = OriginalReleaseWindow::capture(expires_at_unix_ms)?;
        let started = window.started;
        self.require_role_started(NativeSessionRole::Control, started)?;
        let original = linura_core::DisplayFinalizationMaterial::decode(material)
            .map_err(|_| "Root retirement terminal material is invalid")?;
        let scope = original.recovery_scope().map_err(|e| e.to_string())?;
        let key = scope.resource_id().map_err(|e| e.to_string())?;
        let binding = control_binding;
        let observation = control_observation;
        if binding == ComponentDigest::from_bytes([0; 32])
            || observation == ComponentDigest::from_bytes([0; 32])
        {
            return Err("Root retirement Control anchor is not canonical".into());
        }
        let root = self.trusted_service(NativeSessionRole::DisplayProtection, started)?;
        let read = |expected: u32| -> Result<
            (
                Vec<u8>,
                Vec<u8>,
                crate::NativeDisplayFinalizationReservation,
            ),
            String,
        > {
            window.require_current()?;
            let reply = self.call(
                &root.sender,
                "/org/linura/DisplayProtection1",
                "org.linura.DisplayProtection1",
                "ReadFinalization",
                &(key.as_str(),),
                started,
            )?;
            if reply
                .header()
                .sender()
                .is_none_or(|sender| sender.as_str() != root.sender)
                || !crate::bus::has_output_signature(&reply, "ayuay")
            {
                return Err("Root retirement readback has another peer or format".into());
            }
            let (restoration, phase, terminal): (Vec<u8>, u32, Vec<u8>) = reply
                .body()
                .deserialize()
                .map_err(|_| "Root retirement readback is malformed")?;
            let retained = crate::NativeDisplayRestorationReservation::decode(&restoration)?;
            let finalization = crate::NativeDisplayFinalizationReservation::decode(&terminal)?;
            finalization.validate_restoration(&retained)?;
            if phase != expected
                || finalization.material() != material
                || finalization.binding().transaction_id != terminal_transaction
                || finalization.binding().dispatch_digest.to_hex() != terminal_dispatch
                || retained
                    .decoded_material()?
                    .recovery_scope()
                    .map_err(|e| e.to_string())?
                    != scope
            {
                return Err("Root retirement held-native original lineage differs".into());
            }
            Ok((restoration, terminal, finalization))
        };
        let (initial_restoration, initial_terminal, terminal) = read(2)?;
        let preparation = crate::NativeDisplayRetirementPreparation::new(
            &terminal,
            control_state_version,
            binding,
            observation,
        )?;
        let bytes = preparation.canonical_bytes();
        let admit = |method: &str| -> Result<(), String> {
            if !window.live(crate::owner::unix_ms()?, Instant::now()) {
                return Err("Root retirement original Control evidence expired".into());
            }
            let reply = self.call(
                &root.sender,
                "/org/linura/DisplayProtection1",
                "org.linura.DisplayProtection1",
                method,
                &(bytes.as_slice(),),
                started,
            )?;
            if reply
                .header()
                .sender()
                .is_none_or(|sender| sender.as_str() != root.sender)
                || reply.body().signature().to_string() != "b"
            {
                return Err("Root retirement writer peer or reply differs; no retry".into());
            }
            let (accepted,): (bool,) = reply
                .body()
                .deserialize()
                .map_err(|_| "Root retirement writer reply malformed; no retry")?;
            if !accepted
                || self.trusted_service(NativeSessionRole::DisplayProtection, started)? != root
            {
                return Err("Root retirement live original service changed; no retry".into());
            }
            Ok(())
        };
        // Neither action can be retried after a failed or lost ACK. A failed
        // second step permanently leaves a reserved, fenced preparation.
        admit("PrepareRetirement")?;
        admit("RetireHeld")?;
        let (restoration, terminal, _) = read(3)?;
        if restoration != initial_restoration
            || terminal != initial_terminal
            || !window.live(crate::owner::unix_ms()?, Instant::now())
            || self.trusted_service(NativeSessionRole::DisplayProtection, started)? != root
        {
            return Err("Root retirement post-publication lineage or freshness changed".into());
        }
        window.require_current()?;
        Ok(()) // Durable RootRetiredHeld only. No physical release.
    }

    /// An authenticated Control-only, original-Root release reservation.
    /// The caller must already own a separate durable Control release
    /// decision. This call is NOT native consumption or a physical-release
    /// credential. A lost Root acknowledgement is never retried.
    #[allow(clippy::too_many_arguments)]
    pub fn reserve_root_native_release(
        &self,
        material: &str,
        terminal_transaction: &str,
        terminal_dispatch: &str,
        control_state_version: u64,
        control_binding: ComponentDigest,
        control_observation: ComponentDigest,
        expires_at_unix_ms: u64,
    ) -> Result<(), String> {
        let window = OriginalReleaseWindow::capture(expires_at_unix_ms)?;
        let started = window.started;
        self.require_role_started(NativeSessionRole::Control, started)?;
        let intended = linura_core::DisplayFinalizationMaterial::decode(material)
            .map_err(|_| "native release terminal intent malformed")?;
        let scope = intended
            .recovery_scope()
            .map_err(|error| error.to_string())?;
        let key = scope.resource_id().map_err(|error| error.to_string())?;
        let binding = control_binding;
        let observation = control_observation;
        if binding == ComponentDigest::from_bytes([0; 32])
            || observation == ComponentDigest::from_bytes([0; 32])
        {
            return Err("native release Control anchor is not canonical".into());
        }
        let root = self.trusted_service(NativeSessionRole::DisplayProtection, started)?;
        let read = |expected_phase: u32| -> Result<
            (
                Vec<u8>,
                Vec<u8>,
                crate::NativeDisplayFinalizationReservation,
            ),
            String,
        > {
            window.require_current()?;
            let reply = self.call(
                &root.sender,
                "/org/linura/DisplayProtection1",
                "org.linura.DisplayProtection1",
                "ReadFinalization",
                &(key.as_str(),),
                started,
            )?;
            if reply
                .header()
                .sender()
                .is_none_or(|sender| sender.as_str() != root.sender)
                || !crate::bus::has_output_signature(&reply, "ayuay")
            {
                return Err("native release Root readback peer or format changed".into());
            }
            let (restoration, phase, native): (Vec<u8>, u32, Vec<u8>) = reply
                .body()
                .deserialize()
                .map_err(|_| "native release Root readback is malformed")?;
            let parent = crate::NativeDisplayRestorationReservation::decode(&restoration)?;
            let terminal = crate::NativeDisplayFinalizationReservation::decode(&native)?;
            terminal.validate_restoration(&parent)?;
            if phase != expected_phase
                || terminal.material() != material
                || terminal.binding().transaction_id != terminal_transaction
                || terminal.binding().dispatch_digest.to_hex() != terminal_dispatch
                || parent
                    .decoded_material()?
                    .recovery_scope()
                    .map_err(|error| error.to_string())?
                    != scope
            {
                return Err("native release lacks exact live RootRetiredHeld parent".into());
            }
            Ok((restoration, native, terminal))
        };
        let (before_parent, before_native, terminal) = read(3)?;
        let record = crate::NativeDisplayRetirementPreparation::new(
            &terminal,
            control_state_version,
            binding,
            observation,
        )?;
        let bytes = record.canonical_bytes();
        if !window.live(crate::owner::unix_ms()?, Instant::now()) {
            return Err("native release Root reservation expired before effect".into());
        }
        // This Control-only mechanism has no physical release effect. Consume
        // exactly one Root reservation and independently re-read its new phase.
        let reply = self.call(
            &root.sender,
            "/org/linura/DisplayProtection1",
            "org.linura.DisplayProtection1",
            "ReserveNativeRelease",
            &(bytes.as_slice(),),
            started,
        )?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != root.sender)
            || reply.body().signature().to_string() != "b"
        {
            return Err("native release reservation reply peer or format differs; no retry".into());
        }
        let (accepted,): (bool,) = reply
            .body()
            .deserialize()
            .map_err(|_| "native release reservation reply is malformed; no retry")?;
        if !accepted || self.trusted_service(NativeSessionRole::DisplayProtection, started)? != root
        {
            return Err("native release reservation lost its Root ownership; no retry".into());
        }
        let (after_parent, after_native, _) = read(5)?;
        if before_parent != after_parent
            || before_native != after_native
            || self.trusted_service(NativeSessionRole::DisplayProtection, started)? != root
            || !window.live(crate::owner::unix_ms()?, Instant::now())
        {
            return Err("native release reservation lost its immutable Root lineage".into());
        }
        Ok(()) // No compositor/S17/input/power release or startup admission.
    }

    /// Consume one separately durable Control native-release spend decision.
    /// A Root LNRX acknowledgement is only the irreversible before-effect
    /// boundary, NOT physical completion or Root/S17/input/power admission.
    /// Every before/after Root read uses the same original supervised peer;
    /// any missing ACK or changed source leaves the operation indeterminate.
    #[allow(clippy::too_many_arguments)]
    pub fn spend_root_native_release(
        &self,
        material: &str,
        terminal_transaction: &str,
        terminal_dispatch: &str,
        control_state_version: u64,
        control_binding: ComponentDigest,
        control_observation: ComponentDigest,
        expires_at_unix_ms: u64,
    ) -> Result<(), String> {
        let window = OriginalReleaseWindow::capture(expires_at_unix_ms)?;
        let started = window.started;
        self.require_role_started(NativeSessionRole::Control, started)?;
        let intended = linura_core::DisplayFinalizationMaterial::decode(material)
            .map_err(|_| "native Root release spend terminal intent malformed")?;
        let scope = intended
            .recovery_scope()
            .map_err(|error| error.to_string())?;
        let key = scope.resource_id().map_err(|error| error.to_string())?;
        let binding = control_binding;
        let observation = control_observation;
        if control_state_version == 0
            || binding == ComponentDigest::from_bytes([0; 32])
            || observation == ComponentDigest::from_bytes([0; 32])
        {
            return Err("native Root release spend Control anchor noncanonical".into());
        }
        let root = self.trusted_service(NativeSessionRole::DisplayProtection, started)?;
        let read = |expected_phase: u32| -> Result<
            (
                Vec<u8>,
                Vec<u8>,
                crate::NativeDisplayFinalizationReservation,
            ),
            String,
        > {
            window.require_current()?;
            let reply = self.call(
                &root.sender,
                "/org/linura/DisplayProtection1",
                "org.linura.DisplayProtection1",
                "ReadFinalization",
                &(key.as_str(),),
                started,
            )?;
            if reply
                .header()
                .sender()
                .is_none_or(|sender| sender.as_str() != root.sender)
                || !crate::bus::has_output_signature(&reply, "ayuay")
            {
                return Err("native release spend Root owner/readback substituted".into());
            }
            let (restoration, phase, native): (Vec<u8>, u32, Vec<u8>) = reply
                .body()
                .deserialize()
                .map_err(|_| "native release spend Root response malformed")?;
            let parent = crate::NativeDisplayRestorationReservation::decode(&restoration)?;
            let terminal = crate::NativeDisplayFinalizationReservation::decode(&native)?;
            terminal.validate_restoration(&parent)?;
            if phase != expected_phase
                || terminal.material() != material
                || terminal.binding().transaction_id != terminal_transaction
                || terminal.binding().dispatch_digest.to_hex() != terminal_dispatch
                || parent
                    .decoded_material()?
                    .recovery_scope()
                    .map_err(|error| error.to_string())?
                    != scope
            {
                return Err("native Root release spend original lineage changed".into());
            }
            Ok((restoration, native, terminal))
        };
        let (before_parent, before_native, terminal) = read(5)?;
        let record = crate::NativeDisplayRetirementPreparation::new(
            &terminal,
            control_state_version,
            binding,
            observation,
        )?;
        if self.trusted_service(NativeSessionRole::DisplayProtection, started)? != root
            || !window.live(crate::owner::unix_ms()?, Instant::now())
        {
            return Err("native release spend Root peer or original expiry changed".into());
        }
        // From here both Control's before-effect journal and Root's one-use
        // grant are spent even if the owner reply, Root ACK or process is lost.
        if self.dispatch_original_display_native_release(&record, window)? != 6 {
            return Err("native Root release spend outcome indeterminate; no retry".into());
        }
        if self.trusted_service(NativeSessionRole::DisplayProtection, started)? != root {
            return Err("native Root release spend lost original service".into());
        }
        let (after_parent, after_native, after_terminal) = read(6)?;
        if before_parent != after_parent
            || before_native != after_native
            || after_terminal.canonical_bytes() != terminal.canonical_bytes()
            || self.trusted_service(NativeSessionRole::DisplayProtection, started)? != root
            || !window.live(crate::owner::unix_ms()?, Instant::now())
        {
            return Err("native Root spend lacks fresh exact original ancestry".into());
        }
        Ok(()) // Attempt ACK only; physical proof and final retirement remain independent.
    }

    pub fn verify_display_protection(&self, dispatch: &ComponentDigest) -> Result<(), String> {
        self.display_protection_call("Verify", &(dispatch.to_hex(),))
    }

    /// Continue the already durably reserved operation once. The supplied
    /// digests correlate Control's retained decision; they grant no authority.
    pub fn handoff_display_continuation(
        &self,
        continuation: &crate::NativeDisplayContinuation,
    ) -> Result<u32, String> {
        self.require_role(NativeSessionRole::Control)?;
        continuation.validate_at(crate::owner::unix_ms()?)?;
        let started = Instant::now();
        let identity = self.trusted_service(NativeSessionRole::Executor, started)?;
        continuation.validate_at(crate::owner::unix_ms()?)?;
        let reply = self.call_with_budget(
            &identity.sender,
            "/org/linura/Executor/Session1",
            "org.linura.Executor.Session1",
            "ContinueDisplayLayout",
            &continuation.wire(),
            Duration::from_secs(10),
        )?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != identity.sender)
            || reply.body().signature().to_string() != "u"
        {
            return Err("display executor decision reply identity or signature differs".into());
        }
        let (phase,): (u32,) = reply
            .body()
            .deserialize()
            .map_err(|_| "display executor decision reply is malformed")?;
        if self.trusted_service(NativeSessionRole::Executor, Instant::now())? != identity
            || !(2..=6).contains(&phase)
        {
            return Err("display executor decision outcome is indeterminate; no retry".into());
        }
        Ok(phase)
    }

    pub(crate) fn trusted_service(
        &self,
        role: NativeSessionRole,
        started: Instant,
    ) -> Result<Identity, String> {
        self.attest_service(role, None, started)
    }

    fn attest_service(
        &self,
        role: NativeSessionRole,
        local: Option<NativeSessionRole>,
        started: Instant,
    ) -> Result<Identity, String> {
        let (unit, fragment, image, account) = match role {
            NativeSessionRole::Control => (
                "linura-authorityd.service",
                "/usr/lib/systemd/system/linura-authorityd.service",
                "/usr/lib/linura/linura-authorityd",
                "linura-authority",
            ),
            NativeSessionRole::Executor => (
                "linura-executor-session.service",
                "/usr/lib/systemd/system/linura-executor-session.service",
                "/usr/lib/linura/linura-executor-session",
                "root",
            ),
            NativeSessionRole::DisplayProtection => (
                "linura-display-protection.service",
                "/usr/lib/systemd/system/linura-display-protection.service",
                "/usr/lib/linura/linura-executor-session",
                "root",
            ),
        };
        let [sender, supervisor] = self.supervised_service_names(role, local, started)?;
        // Both identities are already pinned by unique name. Authenticate
        // each with the bus before sending anything to either connection.
        const BUS: &str = "org.freedesktop.DBus";
        let credentials = |method, name| {
            self.supervision_read(BUS, "/org/freedesktop/DBus", BUS, method, name, started)
        };
        let (target, manager) = async_io::block_on(futures_lite::future::try_zip(
            credentials("GetConnectionCredentials", sender.as_str()),
            credentials("GetConnectionUnixUser", supervisor.as_str()),
        ))?;
        let (uid, pid) =
            crate::owner::decode_credentials(target).map_err(crate::bus::NativeCallError::label)?;
        let expected_uid = match role {
            NativeSessionRole::Executor | NativeSessionRole::DisplayProtection => 0,
            NativeSessionRole::Control => {
                crate::account::local_service_uid(crate::account::LocalServiceAccount::Authority)?
            }
        };
        if uid != expected_uid || pid == 0 {
            return Err("native named service has the wrong kernel identity".into());
        }
        if !crate::bus::has_output_signature(&manager, "u")
            || manager.body().deserialize::<u32>().ok() != Some(0)
        {
            return Err("native supervisor is not root".into());
        }
        let (path, facts, service) = self.supervised_unit(&supervisor, unit, started)?;
        // This is a separate read after both property batches and the unit
        // lookup. A restart during the join still invalidates all three.
        let after = self.fixed_properties(
            &supervisor,
            path.as_str(),
            "org.freedesktop.systemd1.Unit",
            &["InvocationID"],
            started,
        )?;
        let invocation: Vec<u8> = array(&facts, "InvocationID")?;
        if array::<u8>(&after, "InvocationID")? != invocation {
            return Err("native service invocation changed during attestation".into());
        }
        let drop_ins: Vec<String> = array(&facts, "DropInPaths")?;
        let launches: Vec<ExecStart> = array(&service, "ExecStart")?;
        if field::<u32>(&service, "MainPID")? != pid
            || field::<&str>(&service, "User")? != account
            || field::<&str>(&facts, "FragmentPath")? != fragment
            || !drop_ins.is_empty()
            || field::<&str>(&facts, "ActiveState")? != "active"
            || field::<&str>(&facts, "SubState")? != "running"
            || invocation.len() != 16
            || invocation.iter().all(|b| *b == 0)
            || !live_launch(role, image, pid, &launches)
            || !crate::owner::immutable_file(std::path::Path::new(fragment), false)
            || !crate::owner::immutable_file(std::path::Path::new(image), true)
        {
            return Err("native service is not the exact immutable supervised invocation".into());
        }
        let [fresh_sender, fresh_supervisor] =
            self.supervised_service_names(role, None, started)?;
        if fresh_sender != sender || fresh_supervisor != supervisor {
            return Err("native service owner changed during attestation".into());
        }
        Ok(Identity {
            sender,
            uid,
            pid,
            invocation,
        })
    }

    /// Executor-only caller authentication. This is not policy approval; the
    /// service must separately authorize the fixed native executor action and
    /// validate the exact prepared binding before dispatch.
    pub fn require_trusted_control_sender(&self, sender: &str) -> Result<(), String> {
        self.require_role(NativeSessionRole::Executor)?;
        if sender.len() > 128
            || self
                .trusted_service(NativeSessionRole::Control, Instant::now())?
                .sender
                != sender
        {
            return Err("session executor caller is not the supervised Control owner".into());
        }
        Ok(())
    }

    /// The protection process accepts only the current independently supervised
    /// session executor. Root UID or possession of a dispatch digest is not
    /// sufficient. This admits a bounded mechanism, not a new effect path.
    pub fn require_trusted_display_executor_sender(&self, sender: &str) -> Result<(), String> {
        self.require_role(NativeSessionRole::DisplayProtection)?;
        if !crate::owner::unique_name(sender)
            || self
                .trusted_service(NativeSessionRole::Executor, Instant::now())?
                .sender
                != sender
        {
            return Err("display protection caller is not the supervised executor".into());
        }
        Ok(())
    }

    /// Private original-protection queries and prepared continuations admit
    /// the exact supervised Control invocation, never account identity alone.
    pub fn require_trusted_display_control_sender(&self, sender: &str) -> Result<(), String> {
        if !crate::owner::unique_name(sender)
            || self
                .attest_service(
                    NativeSessionRole::Control,
                    Some(NativeSessionRole::DisplayProtection),
                    Instant::now(),
                )?
                .sender
                != sender
        {
            return Err(
                "original display observation requires the supervised Control owner".into(),
            );
        }
        Ok(())
    }

    /// Control-only, single-attempt handoff. A failed/uncertain reply is never
    /// retried here. The managed lifecycle already persisted ambiguity before
    /// consuming its process-local permit and calling this adapter.
    pub fn handoff_prepared_lock(
        &self,
        lock: &SessionLockId,
        secure: bool,
        binding: &ExecutionBinding,
    ) -> Result<ExecutionOutcome, String> {
        self.require_role(NativeSessionRole::Control)?;
        let started = Instant::now();
        let identity = self.trusted_service(NativeSessionRole::Executor, started)?;
        let resource = lock.resource_id().map_err(|e| e.to_string())?;
        let reply = self.call(
            &identity.sender,
            "/org/linura/Executor/Session1",
            "org.linura.Executor.Session1",
            "SetSecure",
            &(
                resource.as_str(),
                secure,
                binding.transaction_id.as_str(),
                binding.generation,
                binding.state_version,
                binding.authority_binding_digest.to_hex(),
                binding.authority_use_digest.to_hex(),
                binding.effect_digest.to_hex(),
                binding.dispatch_digest.to_hex(),
            ),
            started,
        )?;
        self.decode_executor_outcome(&identity, reply, binding, started)
    }

    pub fn handoff_prepared_transition(
        &self,
        target: &SessionTransitionId,
        binding: &ExecutionBinding,
    ) -> Result<ExecutionOutcome, String> {
        self.require_role(NativeSessionRole::Control)?;
        let identity = self.trusted_service(NativeSessionRole::Executor, Instant::now())?;
        let resource = target.resource_id().map_err(|e| e.to_string())?;
        // Fixed aggregate mechanism budget, not a human interaction deadline.
        // The root service rechecks native preconditions and arms coverage;
        // any late/lost response remains durable ambiguity, never an OS retry.
        let reply = self.call_with_budget(
            &identity.sender,
            "/org/linura/Executor/Session1",
            "org.linura.Executor.Session1",
            "ExecuteTransition",
            &(
                resource.as_str(),
                binding.transaction_id.as_str(),
                binding.generation,
                binding.state_version,
                binding.authority_binding_digest.to_hex(),
                binding.authority_use_digest.to_hex(),
                binding.effect_digest.to_hex(),
                binding.dispatch_digest.to_hex(),
            ),
            Duration::from_secs(10),
        )?;
        self.decode_executor_outcome(&identity, reply, binding, Instant::now())
    }

    /// Single prepared full-layout handoff. Neither this adapter nor the root
    /// executor can manufacture a Control permit from the correlation binding.
    /// Native strict validation preserves its own original two-second sample.
    pub fn handoff_prepared_display(
        &self,
        material: &str,
        binding: &ExecutionBinding,
        deadline_unix_ms: u64,
        native_baseline_guard: &ComponentDigest,
    ) -> Result<ExecutionOutcome, String> {
        self.require_role(NativeSessionRole::Control)?;
        let effect = linura_provider_sdk::display_layout_effect(material)?;
        binding.validate_for(&effect).map_err(|e| e.to_string())?;
        let identity = self.trusted_service(NativeSessionRole::Executor, Instant::now())?;
        // Separate fixed mechanism budget, including root's service policy and
        // one native probe/dispatch. It cannot extend the human deadline or the
        // native sample's freshness. Fault/timeout never requests redelivery.
        let reply = self.call_with_budget(
            &identity.sender,
            "/org/linura/Executor/Session1",
            "org.linura.Executor.Session1",
            "ApplyDisplayLayout",
            &(
                material,
                deadline_unix_ms,
                binding.transaction_id.as_str(),
                binding.generation,
                binding.state_version,
                binding.authority_binding_digest.to_hex(),
                binding.authority_use_digest.to_hex(),
                binding.effect_digest.to_hex(),
                binding.dispatch_digest.to_hex(),
                native_baseline_guard.to_hex(),
            ),
            Duration::from_secs(10),
        )?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != identity.sender)
        {
            return Err(
                "prepared display executor result has a different authenticated sender".into(),
            );
        }
        self.decode_executor_outcome(&identity, reply, binding, Instant::now())
    }

    /// Fresh separately reviewed successor Apply with an exact retained parent.
    pub fn handoff_prepared_successor_display(
        &self,
        material: &str,
        binding: &ExecutionBinding,
        deadline_unix_ms: u64,
        native_baseline_guard: &ComponentDigest,
        predecessor: &linura_core::DisplayRecoveryScope,
    ) -> Result<ExecutionOutcome, String> {
        self.require_role(NativeSessionRole::Control)?;
        let effect = linura_provider_sdk::display_layout_effect(material)?;
        binding.validate_for(&effect).map_err(|e| e.to_string())?;
        let identity = self.trusted_service(NativeSessionRole::Executor, Instant::now())?;
        // Separate fixed mechanism budget, including root's service policy and
        // one native probe/dispatch. It cannot extend the human deadline or the
        // native sample's freshness. Fault/timeout never requests redelivery.
        let reply = self.call_with_budget(
            &identity.sender,
            "/org/linura/Executor/Session1",
            "org.linura.Executor.Session1",
            "ApplySuccessorDisplayLayout",
            &(
                material,
                predecessor
                    .resource_id()
                    .map_err(|e| e.to_string())?
                    .as_str(),
                deadline_unix_ms,
                binding.transaction_id.as_str(),
                binding.generation,
                binding.state_version,
                binding.authority_binding_digest.to_hex(),
                binding.authority_use_digest.to_hex(),
                binding.effect_digest.to_hex(),
                binding.dispatch_digest.to_hex(),
                native_baseline_guard.to_hex(),
            ),
            Duration::from_secs(10),
        )?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != identity.sender)
        {
            return Err(
                "prepared display executor result has a different authenticated sender".into(),
            );
        }
        self.decode_executor_outcome(&identity, reply, binding, Instant::now())
    }

    /// Fresh separately reviewed successor Apply with an exact retained parent.
    pub fn handoff_prepared_ordinary_successor_display(
        &self,
        material: &str,
        binding: &ExecutionBinding,
        deadline_unix_ms: u64,
        native_baseline_guard: &ComponentDigest,
        predecessor: &linura_core::DisplayOrdinaryReleaseScope,
    ) -> Result<ExecutionOutcome, String> {
        self.require_role(NativeSessionRole::Control)?;
        let effect = linura_provider_sdk::display_layout_effect(material)?;
        binding.validate_for(&effect).map_err(|e| e.to_string())?;
        let identity = self.trusted_service(NativeSessionRole::Executor, Instant::now())?;
        // Separate fixed mechanism budget, including root's service policy and
        // one native probe/dispatch. It cannot extend the human deadline or the
        // native sample's freshness. Fault/timeout never requests redelivery.
        let reply = self.call_with_budget(
            &identity.sender,
            "/org/linura/Executor/Session1",
            "org.linura.Executor.Session1",
            "ApplyOrdinarySuccessorDisplayLayout",
            &(
                material,
                predecessor
                    .resource_id()
                    .map_err(|e| e.to_string())?
                    .as_str(),
                deadline_unix_ms,
                binding.transaction_id.as_str(),
                binding.generation,
                binding.state_version,
                binding.authority_binding_digest.to_hex(),
                binding.authority_use_digest.to_hex(),
                binding.effect_digest.to_hex(),
                binding.dispatch_digest.to_hex(),
                native_baseline_guard.to_hex(),
            ),
            Duration::from_secs(10),
        )?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != identity.sender)
        {
            return Err(
                "prepared display executor result has a different authenticated sender".into(),
            );
        }
        self.decode_executor_outcome(&identity, reply, binding, Instant::now())
    }

    /// Fresh sealed Control handoff; historical Apply approvals cannot reach it.
    pub fn handoff_original_display_restoration(
        &self,
        material: &str,
        binding: &ExecutionBinding,
        deadline_unix_ms: u64,
    ) -> Result<ExecutionOutcome, String> {
        let effect = linura_provider_sdk::display_restoration_effect(material)?;
        self.handoff_display_preparation(
            "RestoreOriginalDisplayLayout",
            material,
            binding,
            deadline_unix_ms,
            &effect,
        )
    }

    pub fn handoff_kept_adoption(
        &self,
        material: &str,
        binding: &ExecutionBinding,
        deadline_unix_ms: u64,
    ) -> Result<ExecutionOutcome, String> {
        let effect = linura_provider_sdk::display_kept_adoption_effect(material)?;
        self.handoff_display_preparation(
            "AdoptKeptDisplayLayout",
            material,
            binding,
            deadline_unix_ms,
            &effect,
        )
    }

    fn handoff_display_preparation(
        &self,
        method: &'static str,
        material: &str,
        binding: &ExecutionBinding,
        deadline_unix_ms: u64,
        effect: &linura_provider_sdk::EffectDescriptor,
    ) -> Result<ExecutionOutcome, String> {
        self.require_role(NativeSessionRole::Control)?;
        binding.validate_for(effect).map_err(|e| e.to_string())?;
        let identity = self.trusted_service(NativeSessionRole::Executor, Instant::now())?;
        // Separate fixed mechanism budget, including root's service policy and
        // one native probe/dispatch. It cannot extend the human deadline or the
        // native sample's freshness. Fault/timeout never requests redelivery.
        let reply = self.call_with_budget(
            &identity.sender,
            "/org/linura/Executor/Session1",
            "org.linura.Executor.Session1",
            method,
            &(
                material,
                deadline_unix_ms,
                binding.transaction_id.as_str(),
                binding.generation,
                binding.state_version,
                binding.authority_binding_digest.to_hex(),
                binding.authority_use_digest.to_hex(),
                binding.effect_digest.to_hex(),
                binding.dispatch_digest.to_hex(),
            ),
            Duration::from_secs(10),
        )?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != identity.sender)
        {
            return Err("display executor result has a different authenticated sender".into());
        }
        self.decode_executor_outcome(&identity, reply, binding, Instant::now())
    }

    /// Separate managed ordinary-release preparation in the retained original
    /// Root process. An ACK is not a native grant or completion evidence.
    pub fn prepare_ordinary_display_release(
        &self,
        material: &str,
        binding: &ExecutionBinding,
        deadline_unix_ms: u64,
    ) -> Result<ExecutionOutcome, String> {
        self.reserve_ordinary_release_record(material, binding, deadline_unix_ms, Instant::now())?;
        ExecutionOutcome::new(
            ExecutionDisposition::Dispatched,
            binding.dispatch_digest,
            "original Root ordinary release preparation retained; physical handoff unverified",
        )
        .map_err(|e| e.to_string())
    }

    pub(crate) fn reserve_ordinary_release_record(
        &self,
        material: &str,
        binding: &ExecutionBinding,
        deadline_unix_ms: u64,
        started: Instant,
    ) -> Result<(crate::NativeDisplayOrdinaryReleasePreparation, Identity), String> {
        self.require_role(NativeSessionRole::Control)?;
        let effect = linura_provider_sdk::display_ordinary_release_effect(material)?;
        binding.validate_for(&effect).map_err(|e| e.to_string())?;
        let decoded = linura_core::DisplayOrdinaryReleaseMaterial::decode(material)
            .map_err(|e| e.to_string())?;
        let wall = crate::owner::unix_ms()?;
        let boot = crate::owner::boot_ms()?;
        let _ = writeln!(
            io::stderr(),
            "linura-s21-display: control-ordinary-producer-start"
        );
        if deadline_unix_ms <= wall
            || deadline_unix_ms - wall > 15_000
            || crate::owner::current_boot()? != *decoded.original().topology().session().boot()
        {
            return Err("ordinary release original deadline or boot differs".into());
        }
        let expires = wall
            .checked_add(2000)
            .ok_or("ordinary release clock overflow")?
            .min(deadline_unix_ms);
        let record = crate::NativeDisplayOrdinaryReleasePreparation::new(
            material,
            binding,
            linura_observation::DisplayNativeHandoffWindow {
                observed_unix_ms: wall,
                observed_boot_ms: boot,
                deadline_unix_ms: expires,
                deadline_boot_ms: boot
                    .checked_add(expires - wall)
                    .ok_or("ordinary release clock overflow")?,
            },
        )?;
        let identity = self.trusted_service(NativeSessionRole::DisplayProtection, started)?;
        let _ = writeln!(
            io::stderr(),
            "linura-s21-display: control-ordinary-producer-root-attested"
        );
        let reply = self.call(
            &identity.sender,
            "/org/linura/DisplayProtection1",
            "org.linura.DisplayProtection1",
            "ReserveOrdinaryRelease",
            &(record.canonical_bytes(),),
            started,
        )?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != identity.sender)
            || reply.body().signature().to_string() != "b"
            || reply.body().len() > 8
        {
            return Err("ordinary release preparation reply is substituted or malformed".into());
        }
        let (accepted,): (bool,) = reply
            .body()
            .deserialize()
            .map_err(|_| "ordinary release preparation reply is malformed")?;
        let end_identity = self.trusted_service(NativeSessionRole::DisplayProtection, started)?;
        let _ = writeln!(
            io::stderr(),
            "linura-s21-display: control-ordinary-producer-root-rechecked"
        );
        let end_clock = (crate::owner::unix_ms()?, crate::owner::boot_ms()?);
        if !accepted
            || end_identity != identity
            || crate::owner::current_boot()? != *decoded.original().topology().session().boot()
            || started.elapsed() >= Duration::from_secs(2)
            || end_clock.0 < wall
            || end_clock.0 >= expires
            || end_clock.1 < boot
            || end_clock.1 >= record.window().deadline_boot_ms
        {
            return Err(
                "ordinary release original preparation expired or Root changed; no replay".into(),
            );
        }
        Ok((record, identity))
    }

    /// Separately prepared terminal-purpose handoff; acknowledgement is not completion.
    pub fn handoff_original_display_finalization(
        &self,
        material: &str,
        binding: &ExecutionBinding,
        deadline_unix_ms: u64,
    ) -> Result<ExecutionOutcome, String> {
        self.require_role(NativeSessionRole::Control)?;
        let effect = linura_provider_sdk::display_finalization_effect(material)?;
        binding.validate_for(&effect).map_err(|e| e.to_string())?;
        let identity = self.trusted_service(NativeSessionRole::Executor, Instant::now())?;
        // Separate fixed mechanism budget, including root's service policy and
        // one native probe/dispatch. It cannot extend the human deadline or the
        // native sample's freshness. Fault/timeout never requests redelivery.
        let reply = self.call_with_budget(
            &identity.sender,
            "/org/linura/Executor/Session1",
            "org.linura.Executor.Session1",
            "QuiesceOriginalDisplayFinalization",
            &(
                material,
                deadline_unix_ms,
                binding.transaction_id.as_str(),
                binding.generation,
                binding.state_version,
                binding.authority_binding_digest.to_hex(),
                binding.authority_use_digest.to_hex(),
                binding.effect_digest.to_hex(),
                binding.dispatch_digest.to_hex(),
            ),
            Duration::from_secs(10),
        )?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != identity.sender)
        {
            return Err(
                "original restoration executor result has a different authenticated sender".into(),
            );
        }
        self.decode_executor_outcome(&identity, reply, binding, Instant::now())
    }

    fn decode_executor_outcome(
        &self,
        identity: &Identity,
        reply: zbus::Message,
        binding: &ExecutionBinding,
        started: Instant,
    ) -> Result<ExecutionOutcome, String> {
        let ((disposition, digest, detail),): ((String, String, String),) = reply
            .body()
            .deserialize()
            .map_err(|_| "native executor outcome is malformed".to_owned())?;
        if &self.trusted_service(NativeSessionRole::Executor, started)? != identity {
            return Err("native executor changed across dispatch; outcome is indeterminate".into());
        }
        let disposition = match disposition.as_str() {
            "dispatched" => ExecutionDisposition::Dispatched,
            "rejected-before-dispatch" => ExecutionDisposition::RejectedBeforeDispatch,
            "indeterminate" => ExecutionDisposition::Indeterminate,
            _ => return Err("native executor disposition is unknown".into()),
        };
        if detail.len() > 192
            || ComponentDigest::parse_hex(&digest).map_err(|e| e.to_string())?
                != binding.dispatch_digest
        {
            return Err("native executor substituted its exact handoff binding".into());
        }
        ExecutionOutcome::new(disposition, binding.dispatch_digest, detail)
            .map_err(|e| e.to_string())
    }
}

fn protection_invocation(
    bytes: &[u8],
) -> Result<linura_core::DisplayProtectionInvocationId, String> {
    let bytes: &[u8; 16] = bytes
        .try_into()
        .map_err(|_| "protection invocation has an invalid length")?;
    let text = bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    linura_core::DisplayProtectionInvocationId::new(format!(
        "{}-{}-{}-{}-{}",
        &text[..8],
        &text[8..12],
        &text[12..16],
        &text[16..20],
        &text[20..]
    ))
    .map_err(|_| "protection invocation is invalid".into())
}

pub(crate) fn field<'a, T: TryFrom<&'a OwnedValue>>(
    properties: &'a HashMap<String, OwnedValue>,
    name: &str,
) -> Result<T, String> {
    properties
        .get(name)
        .and_then(|v| T::try_from(v).ok())
        .ok_or_else(|| format!("native named service field {name} is absent or malformed"))
}
pub(crate) fn array<T>(
    properties: &HashMap<String, OwnedValue>,
    name: &str,
) -> Result<Vec<T>, String>
where
    for<'a> T: TryFrom<zbus::zvariant::Value<'a>>,
    for<'a> <T as TryFrom<zbus::zvariant::Value<'a>>>::Error: Into<zbus::zvariant::Error>,
{
    let value = properties
        .get(name)
        .ok_or("native service array field is absent")?
        .try_clone()
        .map_err(|_| "native service array field is unavailable".to_owned())?;
    Vec::<T>::try_from(value).map_err(|_| "native service array field has the wrong type".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn original_dispatch_and_readback_share_a_nonrenewable_transport_origin() -> Result<(), String>
    {
        let start = Instant::now();
        let window = OriginalReleaseWindow::at(start, 5_000, 6_200)?;
        let end = start + Duration::from_millis(1_200);
        assert_eq!(window.started + crate::bus::PROBE_BUDGET, end);
        let before = end - Duration::from_nanos(1);
        assert!(window.live(6_199, before));
        assert!(!window.live(6_200, before));
        assert!(!window.live(4_999, before));
        assert!(!window.live(5_001, end));
        for (wall, expiry) in [(0, 100), (5_000, 5_000), (5_000, 4_999), (5_000, 7_001)] {
            assert!(OriginalReleaseWindow::at(start, wall, expiry).is_err());
        }
        Ok(())
    }

    #[test]
    fn original_probes_share_the_remaining_transport_budget_without_redating_samples()
    -> Result<(), String> {
        let now = Instant::now();
        assert!(crate::bus::probe_started_before(now).is_err());
        let deadline = now + Duration::from_secs(1);
        let started = crate::bus::probe_started_before(deadline)?;
        assert_eq!(started + crate::bus::PROBE_BUDGET, deadline);
        // Probe admission and response consume the same clock, including the
        // final peer check. Neither fact is stamped from that shifted origin.
        let sample = |end, wall| original_display_timestamp(started, end, 100, wall, 120, 10_021);
        let last = deadline - Duration::from_nanos(1);
        assert_eq!(sample(last, None)?, 10_001);
        assert_eq!(sample(last, Some(10_000))?, 10_000);
        for wall in [None, Some(10_000)] {
            assert!(sample(deadline, wall).is_err());
            assert!(sample(deadline + Duration::from_millis(1), wall).is_err());
            assert!(original_display_timestamp(started, last, 121, wall, 120, 10_021).is_err());
            assert!(original_display_timestamp(started, last, 100, wall, 2100, 10_021).is_err());
        }
        assert!(sample(last, Some(10_022)).is_err());
        assert!(sample(last, Some(8_021)).is_err());
        assert!(original_display_timestamp(started, last, 100, None, 120, 20).is_err());
        Ok(())
    }

    #[test]
    fn protection_generation_decodes_exact_supervisor_bytes_without_transport_identity() {
        let bytes = [
            0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0x4d, 0xef, 0x81, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef,
        ];
        assert_eq!(
            protection_invocation(&bytes).map(|v| v.as_str().to_owned()),
            Ok("12345678-9abc-4def-8123-456789abcdef".into())
        );
        for length in [0, 1, 15, 17, 32] {
            assert!(protection_invocation(&vec![1; length]).is_err());
        }
        assert!(protection_invocation(&[0; 16]).is_err());
        let mut changed = bytes;
        changed[15] ^= 1;
        assert_ne!(
            protection_invocation(&bytes),
            protection_invocation(&changed)
        );
    }

    #[test]
    fn protection_mode_is_not_an_executor_or_control_launch() {
        let image = "/usr/lib/linura/linura-executor-session";
        let original: ExecStart = (
            image.into(),
            vec![image.into(), "--display-protection".into()],
            false,
            1,
            2,
            0,
            0,
            42,
            0,
            0,
        );
        assert!(live_launch(
            NativeSessionRole::DisplayProtection,
            image,
            42,
            std::slice::from_ref(&original)
        ));
        for role in [NativeSessionRole::Control, NativeSessionRole::Executor] {
            assert!(!live_launch(
                role,
                image,
                42,
                std::slice::from_ref(&original)
            ));
            let mut regular = original.clone();
            regular.1.pop();
            assert!(live_launch(role, image, 42, std::slice::from_ref(&regular)));
            assert!(!live_launch(
                NativeSessionRole::DisplayProtection,
                image,
                42,
                &[regular]
            ));
        }
        for change in 0..12 {
            let mut bad = original.clone();
            match change {
                0 => bad.0 = "/tmp/executor".into(),
                1 => bad.1[0] = "/tmp/executor".into(),
                2 => bad.1[1] = "--protect-before-sleep".into(),
                3 => bad.1.push("unexpected".into()),
                4 => bad.2 = true,
                5 => bad.3 = 0,
                6 => bad.4 = 0,
                7 => bad.5 = 3,
                8 => bad.6 = 4,
                9 => bad.7 = 43,
                10 => bad.8 = 1,
                11 => bad.9 = 1,
                _ => unreachable!(),
            }
            assert!(
                !live_launch(NativeSessionRole::DisplayProtection, image, 42, &[bad]),
                "field {change}"
            );
        }
        assert!(!live_launch(
            NativeSessionRole::DisplayProtection,
            image,
            42,
            &[]
        ));
        assert!(!live_launch(
            NativeSessionRole::DisplayProtection,
            image,
            42,
            &[original.clone(), original]
        ));
    }
}
