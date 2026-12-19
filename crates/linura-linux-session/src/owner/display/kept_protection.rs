//! One current protective lease read from the attested native owner. No native
//! admission, command, review, mutation, history repair or retry occurs here.
use super::*;
use linura_core::{DisplayProtectionInvocationId, DisplayTopologyId};
use linura_observation::{
    DISPLAY_KEPT_PROTECTION_CAPABILITY, DisplayKeptProtectionBasis, DisplayKeptProtectionFacts,
    ObservationAuthority,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireProtection {
    schema: u32,
    topology: String,
    lock: String,
    root_invocation: String,
    basis: String,
    source_guard: String,
    security_epoch: String,
    sampled_unix_ms: String,
    sampled_boot_ms: String,
}
#[allow(clippy::too_many_arguments)]
fn project(
    raw: &str,
    topology: &DisplayTopologyId,
    start_wall: u64,
    end_wall: u64,
    start_boot: u64,
    end_boot: u64,
    sequence: u64,
) -> Result<ObservationEnvelope, String> {
    let invalid = || "native kept protection evidence is incomplete or unsupported".to_owned();
    if raw.is_empty()
        || raw.len() > 2048
        || start_wall == 0
        || start_boot == 0
        || sequence == 0
        || end_wall
            .checked_sub(start_wall)
            .is_none_or(|age| age >= 2000)
        || end_boot
            .checked_sub(start_boot)
            .is_none_or(|age| age >= 2000)
    {
        return Err(invalid());
    }
    let wire: WireProtection = serde_json::from_str(raw).map_err(|_| invalid())?;
    let wall = number(&wire.sampled_unix_ms)?;
    let boot = number(&wire.sampled_boot_ms)?;
    if wire.schema != 1
        || wire.topology != topology.resource_id().map_err(|_| invalid())?.as_str()
        || wall < start_wall
        || wall > end_wall
        || boot < start_boot
        || boot > end_boot
    {
        return Err(invalid());
    }
    let basis = match wire.basis.as_str() {
        "startup-recovery" => DisplayKeptProtectionBasis::StartupRecovery,
        "replacement-recovery" => DisplayKeptProtectionBasis::ReplacementRecovery,
        _ => return Err(invalid()),
    };
    let facts = DisplayKeptProtectionFacts::new(
        topology.clone(),
        SessionLockId::from_resource(
            &linura_core::ResourceId::new(wire.lock).map_err(|_| invalid())?,
        )
        .map_err(|_| invalid())?,
        DisplayProtectionInvocationId::new(wire.root_invocation).map_err(|_| invalid())?,
        basis,
        wire.source_guard,
        number(&wire.security_epoch)?,
        boot,
    )
    .map_err(|_| invalid())?;
    let envelope = ObservationEnvelope {
        provider: ProviderId::new("session-locker").map_err(|_| invalid())?,
        capability: CapabilityId::new(DISPLAY_KEPT_PROTECTION_CAPABILITY).map_err(|_| invalid())?,
        resource: DisplayKeptProtectionFacts::resource(topology).map_err(|_| invalid())?,
        authority: ObservationAuthority::NativeApi,
        // Earlier adapter clocks narrow the producer's native window. Neither
        // reply arrival nor a successful decode starts another two seconds.
        observed_at_unix_ms: start_wall,
        valid_for_ms: 2000,
        sequence,
        attributes: facts.attributes(),
    };
    DisplayKeptProtectionFacts::from_envelope(&envelope, topology, end_wall)
        .map_err(|_| invalid())?;
    Ok(envelope)
}
impl NativeSessionChannel {
    pub fn observe_kept_display_protection(
        &self,
        topology: &DisplayTopologyId,
        sequence: u64,
    ) -> Result<ObservationEnvelope, String> {
        self.require_role(NativeSessionRole::Control)?;
        let started = Instant::now();
        let start_boot = boot_ms()?;
        let start_wall = unix_ms()?;
        let boot = current_boot()?;
        if topology.session().boot() != &boot {
            return Err("kept protection belongs to another boot".into());
        }
        let owner = self.discover(topology.session().uid(), started)?;
        let reply = self.call_with_budget(
            &owner.unique_name,
            ENDPOINT,
            INTERFACE,
            "ObserveKeptDisplayProtection",
            &(),
            owner_reply_budget(started.elapsed())?,
        )?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != owner.unique_name)
            || reply.body().signature().to_string() != "s"
            || reply.body().len() > 2048 + 8
        {
            return Err("native kept protection reply identity/shape differs".into());
        }
        let (raw,): (String,) = reply
            .body()
            .deserialize()
            .map_err(|_| "native kept protection codec differs")?;
        self.revalidate_observation(&owner, &boot, started)?;
        let result = project(
            &raw,
            topology,
            start_wall,
            unix_ms()?,
            start_boot,
            boot_ms()?,
            sequence,
        )?;
        let facts = DisplayKeptProtectionFacts::from_envelope(&result, topology, unix_ms()?)
            .map_err(|_| "native kept protection identity changed")?;
        if facts.lock().security_owner_invocation() != &owner.invocation
            || facts.lock().epoch().uid() != owner.uid
        {
            return Err("native kept protection belongs to another owner".into());
        }
        // The owner reports its local lease. Also require the exact attested
        // Root process to hold the other end for this compositor and login.
        self.corroborate_kept_adoption_lease(topology, facts.root(), started)?;
        self.revalidate_observation(&owner, &boot, started)?;
        if started.elapsed() >= crate::bus::PROBE_BUDGET
            || boot_ms()?
                .checked_sub(start_boot)
                .is_none_or(|age| age >= 2000)
            || DisplayKeptProtectionFacts::from_envelope(&result, topology, unix_ms()?).is_err()
        {
            return Err("native kept protection exceeded its original budget".into());
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn value<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|e| unreachable!("{e:?}"))
    }
    fn fixture() -> (DisplayTopologyId, serde_json::Value) {
        let material = value(linura_core::DisplayKeptAdoptionMaterial::decode(
            include_str!(
                "../../../../linura-core/src/display_recovery/fixtures/kept-adoption-root.txt"
            )
            .trim_end(),
        ));
        (
            material.current().topology().clone(),
            serde_json::json!({"schema": 1,
            "topology": value(material.current().topology().resource_id()).as_str(),
            "lock": value(material.current().lock().resource_id()).as_str(),
            "root_invocation": material.protection().as_str(), "basis": "replacement-recovery",
            "source_guard": material.current_source_guard(), "security_epoch": "7",
            "sampled_unix_ms": "1100", "sampled_boot_ms": "200"}),
        )
    }
    #[test]
    fn current_native_protection_keeps_the_original_aggregate_window() {
        let (topology, wire) = fixture();
        let sample = value(project(
            &wire.to_string(),
            &topology,
            1000,
            1200,
            100,
            300,
            1,
        ));
        assert_eq!(sample.observed_at_unix_ms, 1000);
        assert_eq!(sample.valid_for_ms, 2000);
        let facts = value(DisplayKeptProtectionFacts::from_envelope(
            &sample, &topology, 1200,
        ));
        assert_eq!(facts.sampled_boot_ms(), 200);
        assert_eq!(
            facts.basis(),
            DisplayKeptProtectionBasis::ReplacementRecovery
        );
        for (start_wall, end_wall, start_boot, end_boot) in [
            (0, 1200, 100, 300),
            (1000, 3000, 100, 300),
            (1000, 1200, 100, 2100),
            (1200, 1100, 100, 300),
            (1000, 1200, 300, 200),
            (1000, 1050, 100, 300),
            (1000, 1200, 100, 150),
        ] {
            assert!(
                project(
                    &wire.to_string(),
                    &topology,
                    start_wall,
                    end_wall,
                    start_boot,
                    end_boot,
                    1
                )
                .is_err()
            );
        }
    }
    #[test]
    fn unknown_old_ordinary_foreign_and_malformed_protection_cannot_be_projected() {
        let (topology, wire) = fixture();
        for (field, replacement) in [
            ("schema", serde_json::json!(2)),
            ("topology", serde_json::json!("display:topology:current")),
            (
                "root_invocation",
                serde_json::json!("00000000-0000-0000-0000-000000000000"),
            ),
            ("basis", serde_json::json!("ordinary")),
            ("source_guard", serde_json::json!("0".repeat(64))),
            ("security_epoch", serde_json::json!("07")),
            ("sampled_unix_ms", serde_json::json!("999")),
            ("sampled_boot_ms", serde_json::json!("99")),
            ("unknown", serde_json::json!(true)),
        ] {
            let mut changed = wire.clone();
            changed[field] = replacement;
            assert!(
                project(&changed.to_string(), &topology, 1000, 1200, 100, 300, 1).is_err(),
                "{field}"
            );
        }
        assert!(project(&"x".repeat(2049), &topology, 1000, 1200, 100, 300, 1).is_err());
        assert!(project(&wire.to_string(), &topology, 1000, 1200, 100, 300, 0).is_err());
    }
}
