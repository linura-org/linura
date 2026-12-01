//! Physical comparison from the actual protected compositor path, separate
//! from the executor's dispatch acknowledgement and Root's spend record.
use super::*;
use linura_provider_sdk::ComponentDigest;
use std::collections::BTreeSet;

type Head = (u64, u64, u32, u32, u32, u32, u64);

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    schema: u32,
    dispatch: String,
    reservation: String,
    retained_predecessor: String,
    predecessor_retirement: String,
    finished: bool,
    sampled_unix_ms: u64,
    sampled_boot_ms: u64,
    security_epoch: u64,
    post_write_epoch: u64,
    heads: Vec<Head>,
}

/// Fresh physically completed protected frames. It does not transfer current
/// ownership or authorize a terminal transition.
#[derive(Debug)]
pub struct KeptAdoptionPresentation {
    reservation: ComponentDigest,
    retained_predecessor: Option<ComponentDigest>,
    predecessor_retirement: Option<ComponentDigest>,
    finished: bool,
    proof: ComponentDigest,
    sampled_unix_ms: u64,
    sampled_boot_ms: u64,
    heads: Vec<Head>,
}

impl KeptAdoptionPresentation {
    pub const fn reservation(&self) -> ComponentDigest {
        self.reservation
    }

    pub const fn retained_predecessor(&self) -> Option<ComponentDigest> {
        self.retained_predecessor
    }

    pub const fn predecessor_retirement(&self) -> Option<ComponentDigest> {
        self.predecessor_retirement
    }

    pub const fn finished(&self) -> bool {
        self.finished
    }

    pub const fn proof(&self) -> ComponentDigest {
        self.proof
    }

    pub fn require_current_layout(
        &self,
        baseline: &DisplayLayout,
        layout: &DisplayLayout,
        after_unix_ms: u64,
        now_unix_ms: u64,
    ) -> Result<(), String> {
        let invalid = || "kept adoption frame and current layout differ".to_owned();
        if self.sampled_unix_ms <= after_unix_ms
            || now_unix_ms
                .checked_sub(self.sampled_unix_ms)
                .is_none_or(|age| age >= 2000)
            || boot_ms()?
                .checked_sub(self.sampled_boot_ms)
                .is_none_or(|age| age >= 2000)
            || self.heads.len() != layout.outputs().len()
            || baseline.topology() != layout.topology()
        {
            return Err(invalid());
        }
        for output in layout.outputs() {
            let row = self
                .heads
                .iter()
                .find(|row| {
                    row.0 == output.output().handle() && row.1 == output.output().generation()
                })
                .ok_or_else(invalid)?;
            if output.enabled() != (row.5 != 0) {
                return Err(invalid());
            }
            if row.6 == 0
                && baseline
                    .outputs()
                    .iter()
                    .find(|old| old.output() == output.output())
                    .is_none_or(DisplayOutputLayout::enabled)
            {
                return Err(invalid());
            }
        }
        Ok(())
    }
}

impl NativeSessionChannel {
    pub fn finish_kept_adoption(
        &self,
        text: &str,
        transaction: &str,
        dispatch: ComponentDigest,
        deadline_unix_ms: u64,
    ) -> Result<(), String> {
        let started = Instant::now();
        self.require_role(NativeSessionRole::Control)?;
        let material = linura_core::DisplayKeptAdoptionMaterial::decode(text)
            .map_err(|error| error.to_string())?;
        let effect = linura_provider_sdk::display_kept_adoption_effect(text)?;
        let lock = material.current().lock();
        let invalid = || "kept adoption terminal acknowledgement unavailable".to_owned();
        let boot = current_boot()?;
        let owner = self.discover(lock.epoch().uid(), started)?;
        if lock.epoch().boot() != &boot
            || lock.security_owner_invocation() != &owner.invocation
            || unix_ms()? >= deadline_unix_ms
        {
            return Err(invalid());
        }
        let reply = self.call_with_budget(
            &owner.unique_name,
            ENDPOINT,
            INTERFACE,
            "FinishKeptAdoption",
            &((
                text,
                transaction,
                effect.digest().to_hex(),
                dispatch.to_hex(),
                deadline_unix_ms,
            ),),
            owner_reply_budget(started.elapsed())?,
        )?;
        if reply.header().sender().map(|sender| sender.as_str()) != Some(owner.unique_name.as_str())
            || reply.body().signature().to_string() != "u"
            || reply.body().len() != 4
            || reply.body().deserialize::<u32>().map_err(|_| invalid())? != 4
        {
            return Err(invalid());
        }
        self.revalidate_observation(&owner, &boot, started)
    }

    pub fn retire_kept_predecessor(
        &self,
        text: &str,
        transaction: &str,
        adoption: ComponentDigest,
        adoption_deadline: u64,
        [retirement, comparison]: [ComponentDigest; 2],
        retirement_deadline: u64,
    ) -> Result<(), String> {
        let started = Instant::now();
        self.require_role(NativeSessionRole::Control)?;
        let material = linura_core::DisplayKeptAdoptionMaterial::decode(text)
            .map_err(|error| error.to_string())?;
        let effect = linura_provider_sdk::display_kept_adoption_effect(text)?;
        let lock = material.current().lock();
        let invalid = || "kept predecessor retirement acknowledgement unavailable".to_owned();
        let boot = current_boot()?;
        let owner = self.discover(lock.epoch().uid(), started)?;
        if lock.epoch().boot() != &boot
            || lock.security_owner_invocation() != &owner.invocation
            || unix_ms()? >= retirement_deadline
        {
            return Err(invalid());
        }
        let reply = self.call_with_budget(
            &owner.unique_name,
            ENDPOINT,
            INTERFACE,
            "RetireKeptPredecessor",
            &(
                (
                    text,
                    transaction,
                    effect.digest().to_hex(),
                    adoption.to_hex(),
                    adoption_deadline,
                ),
                retirement.to_hex(),
                comparison.to_hex(),
            ),
            owner_reply_budget(started.elapsed())?,
        )?;
        if reply.header().sender().map(|sender| sender.as_str()) != Some(owner.unique_name.as_str())
            || reply.body().signature().to_string() != "u"
            || reply.body().len() != 4
            || reply.body().deserialize::<u32>().map_err(|_| invalid())? != 4
        {
            return Err(invalid());
        }
        self.revalidate_observation(&owner, &boot, started)
    }

    pub fn observe_kept_adoption_presentation(
        &self,
        lock: &SessionLockId,
        dispatch: &ComponentDigest,
    ) -> Result<KeptAdoptionPresentation, String> {
        self.require_role(NativeSessionRole::Control)?;
        let started = Instant::now();
        let first_wall = unix_ms()?;
        let first_boot = boot_ms()?;
        let invalid = || "kept adoption native presentation unavailable".to_owned();
        let boot = current_boot()?;
        if lock.epoch().boot() != &boot {
            return Err(invalid());
        }
        let owner = self.discover(lock.epoch().uid(), started)?;
        if lock.security_owner_invocation() != &owner.invocation {
            return Err(invalid());
        }
        let reply = self.call_with_budget(
            &owner.unique_name,
            ENDPOINT,
            INTERFACE,
            "ObserveKeptAdoptionPresentation",
            &(),
            owner_reply_budget(started.elapsed())?,
        )?;
        if reply.header().sender().map(|sender| sender.as_str()) != Some(owner.unique_name.as_str())
            || reply.body().signature().to_string() != "s"
            || reply.body().len() > 16 * 1024 + 5
        {
            return Err(invalid());
        }
        let raw = reply
            .body()
            .deserialize::<String>()
            .map_err(|_| invalid())?;
        let wire: Wire = serde_json::from_str(&raw).map_err(|_| invalid())?;
        self.revalidate_observation(&owner, &boot, started)?;
        let now_wall = unix_ms()?;
        let now_boot = boot_ms()?;
        if wire.schema != 1
            || wire.dispatch != dispatch.to_hex()
            || wire.heads.is_empty()
            || wire.heads.len() > 16
            || wire.post_write_epoch == 0
            || wire.security_epoch == 0
            || !(first_wall..=now_wall).contains(&wire.sampled_unix_ms)
            || !(first_boot..=now_boot).contains(&wire.sampled_boot_ms)
            || now_wall - first_wall >= 2000
            || now_boot - first_boot >= 2000
            || started.elapsed() >= crate::bus::PROBE_BUDGET
        {
            return Err(invalid());
        }
        let mut outputs = BTreeSet::new();
        let mut connectors = BTreeSet::new();
        if wire.heads.iter().any(
            |&(handle, generation, connector, crtc, plane, framebuffer, commit)| {
                handle == 0
                    || generation == 0
                    || connector == 0
                    || (framebuffer != 0 && commit == 0)
                    || !outputs.insert((handle, generation))
                    || !connectors.insert(connector)
                    || (framebuffer == 0 && (crtc != 0 || plane != 0))
                    || (framebuffer != 0 && (crtc == 0 || plane == 0))
            },
        ) {
            return Err(invalid());
        }
        let reservation = ComponentDigest::parse_hex(&wire.reservation).map_err(|_| invalid())?;
        if reservation.to_hex() != wire.reservation
            || reservation == ComponentDigest::from_bytes([0; 32])
        {
            return Err(invalid());
        }
        let retained_predecessor = decode_retained_predecessor(&wire.retained_predecessor)?;
        let predecessor_retirement = decode_retained_predecessor(&wire.predecessor_retirement)?;
        if predecessor_retirement.is_some() && (!wire.finished || retained_predecessor.is_some()) {
            return Err(invalid());
        }
        Ok(KeptAdoptionPresentation {
            reservation,
            retained_predecessor,
            predecessor_retirement,
            finished: wire.finished,
            proof: ComponentDigest::from_bytes(Sha256::digest(raw.as_bytes()).into()),
            sampled_unix_ms: wire.sampled_unix_ms,
            sampled_boot_ms: wire.sampled_boot_ms,
            heads: wire.heads,
        })
    }
}

fn decode_retained_predecessor(raw: &str) -> Result<Option<ComponentDigest>, String> {
    if raw == "none" {
        return Ok(None);
    }
    let invalid = || "kept adoption predecessor reference is malformed".to_owned();
    let digest = ComponentDigest::parse_hex(raw).map_err(|_| invalid())?;
    if digest.to_hex() != raw || digest == ComponentDigest::from_bytes([0; 32]) {
        return Err(invalid());
    }
    Ok(Some(digest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_predecessor_requires_explicit_absence_or_a_canonical_dispatch() {
        assert_eq!(decode_retained_predecessor("none"), Ok(None));
        assert_eq!(
            decode_retained_predecessor(&"ab".repeat(32)),
            Ok(Some(ComponentDigest::from_bytes([0xab; 32])))
        );
        for raw in ["".into(), "None".into(), "0".repeat(64), "AB".repeat(32)] {
            assert!(decode_retained_predecessor(&raw).is_err());
        }
    }
}
